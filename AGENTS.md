# AGENTS.md — AgentBaseline Level 2 MicroVM Software Factory (macOS)

## Project Overview
A pure-Go control plane and guest daemon implementing **Level 2 (Workflow-Orchestrated)** of *The Secure Software Factory* (`agentbaseline.org`) on Apple Silicon (`darwin/arm64`). It isolates untrusted polyglot coding agents (Go, TypeScript/Bun, Python/`uv`) inside networkless Linux microVMs (`Code-Hex/vz/v4`), brokers all egress over `AF_VSOCK` through a host HTTPS `CONNECT` MITM proxy with SSRF/DNS-rebinding lockdown, manages a two-phase Cedar policy lifecycle (**scoped default-allow discovery** -> **default-deny enforcement** with approval-gated, lease-scoped timed baseline expansion), injects scoped real credentials only on the host, persists control-plane state in `var/state.db`, meters LLM tokens/costs, records every boundary event in an HMAC-signed, tamper-evident SQLite hash chain with an external witness tip, and emits wide-event OpenTelemetry traces/logs to Honeycomb.

## Toolchain & Commands (`mise`)
All tasks, tool versions (`go = "1.27.5"`), `PATH` additions (`~/go/bin`), and host-side secrets are managed via `mise.toml`.

- **Local development (`mise run dev`):** Starts a persistent, loopback-bound local standalone Temporal server (`--ip 127.0.0.1 --port 7233 --namespace agent-baseline --db-filename var/temporal.db --headless`) and the signed `./bin/sandboxd` control plane, with clean signal/trap teardown. Even in local dev mode, the host MITM proxy, SSRF-safe dialer, and Cedar `forbid` rules unconditionally block all loopback, private, and Temporal egress from sandboxes (including during discovery and baseline expansion).
- **Staging / production Temporal authz:** Standard mTLS certificate-based authorization over TLS 1.3 via `TEMPORAL_TLS_CA_PATH`, `TEMPORAL_TLS_CERT_PATH`, `TEMPORAL_TLS_KEY_PATH`, `TEMPORAL_TLS_SERVER_NAME`, and `TEMPORAL_REQUIRE_MTLS=true` (fails closed on missing/invalid certs; also enables `RequireApprovalIdentity` and `RequireSeparateApprover`).

Never invoke `go run ./cmd/sandboxd` to boot VMs directly without `codesign` (macOS terminates unsigned `Virtualization.framework` binaries; CLI subcommands `audit`, `policy`, and `ca` exit before initializing `vz`, and `cmd/sandboxd/daemon_other.go` (`//go:build !darwin`) allows cross-OS build/vet/CLI testing on Linux).

- `mise run doctor` — Check host OS/arch (`darwin/arm64`), `go`, `temporal` (via `~/go/bin`), `codesign`, optional `overmind`, `e2fsprogs` (`mkfs.ext4`), `go.mod`, `vz.entitlements`, `.env.local` secrets (`REAL_OPENAI_API_KEY`, `REAL_GITHUB_TOKEN`, `REAL_ANTHROPIC_API_KEY`, `HONEYCOMB_API_KEY`), MITM Root CA presence & expiry, VM artifacts, `bin/sandboxd` signature, strict Cedar validation (`policy/egress.cedar` & `policy/baseline_allow_all.cedar`), and audit ledger verification if present.
- `mise run bootstrap` — First-time setup in order: `fetch-kernel`, `build`, `ca-init` (`sandboxd ca init --dir var/sandboxes`), and `rootfs`.
- `mise run fetch-kernel` — Download, SHA-256 verify, and extract Alpine ARM64 `virt` `vmlinux` and `initrd.img`.
- `mise run build` — Cross-compile `linux/arm64` static `bin/guest-agent` and `darwin/arm64` `bin/sandboxd`, then ad-hoc sign `bin/sandboxd` with `vz.entitlements`.
- `mise run ca-init` — Mint (or load) the persistent 30-day constrained ECDSA P-256 MITM Root CA (`IsCA: true`, `MaxPathLen: 0`, key mode `0600`) under `SANDBOX_WORK_DIR`. Rotate via `rm var/sandboxes/sandbox-root-ca*.pem && mise run ca-init rootfs`.
- `mise run rootfs` — Build `rootfs.img` (Alpine ARM64 ext4 with `/init` invoking `/sbin/guest-agent` as PID 1, `nobody` 65534:65534 ownership, read-only rootfs remount + tmpfs `/workspace` & `/tmp`, `go`/`bun`/`uv` runtimes, and the MITM Root CA in `/etc/ssl/certs/ca-certificates.crt`).
- `mise run test` — Run all unit, mTLS, polyglot workflow, policy governance, baseliner, and Temporal `testsuite` tests (`go test -race -count=1 -v ./...`) without booting VMs.
- `mise run audit-verify` — Verify SHA-256 chain integrity, HMAC-SHA256 signatures, and witness tip of `var/audit.db` (`sandboxd audit verify --db var/audit.db`).
- `mise run policy-validate` — Strictly validate BOTH `policy/egress.cedar` and `policy/baseline_allow_all.cedar` against `SandboxSchema` AND mandatory hard `forbid` guardrails (`sandboxd policy validate --all`).
- `mise run policy-synthesize` — Synthesize candidate `.cedar` rules from recorded observations/violations (`sandboxd policy synthesize`).
- `PROFILE=<name> mise run policy-govern` — Trigger `AdminPolicyGovernanceWorkflow` for an explicit workload `PROFILE` (wildcard `*` is rejected by default).
- `mise run policy-reload` — Hot-reload updated `policy/egress.cedar` into a running `sandboxd` daemon via `SIGHUP`.
- `mise run example-standalone` — Trigger Example 1 (single Go rate-limiter sandbox run) on `--namespace $TEMPORAL_NAMESPACE`.
- `mise run example-polyglot` — Trigger Example 2 (3-microservice Go + Bun/TS + Python/`uv` pipeline) on `--namespace $TEMPORAL_NAMESPACE`.
- `mise run demo` — Start the pure-Go DataStar v1 multi-page presenter deck & live SSE verification server on `http://127.0.0.1:8765` (walkthrough in `PRESENTER.md`).

## Strict Architectural & Coding Conventions
1. **Stdlib-First & Minimal Dependencies:** Prefer Go 1.27 + stdlib. Should be CGO-free (ask if there is no other option); leverage modern testing options like `testing/synctest` to avoid unnecessary mocking.
2. **Zero Network Devices on Guests & Hardened Guest Execution:** Never call `SetNetworkDevicesVirtualMachineConfiguration`. All guest I/O must traverse `VirtioSocketDevice` (`vsock` port `8080` for egress proxy; `vsock` port `9000` for host-to-guest command execution over the framed `SBX2` binary protocol with per-exec random `nonce`, bounded output caps, and `__sbx_ping__` readiness probing). Guest commands drop privileges to `nobody` (`65534:65534`) with `PR_SET_NO_NEW_PRIVS` inside a read-only rootfs (`READONLY_ROOTFS=true`) and ephemeral tmpfs `/workspace` & `/tmp`.
3. **Host-Bound Identity & Host-Generated Sandbox IDs:** Derive `sandboxID` exclusively from the hypervisor `VirtioSocketDevice` instance (`WarmVM.boundID`) on egress connections, and mint collision-free `SandboxID`s on the host during spawn so untrusted callers cannot overwrite active sandboxes. Retries use `ClaimIdempotent` keyed by `ActivityToken` and startup runs `ReconcileOnStartup` against `var/state.db`.
4. **Secretless Guests & Scoped Credential Broker:** Guests receive only per-run dummy tokens (`sbx_dummy_oai_...`, `sbx_dummy_gh_...`, `sbx_dummy_ant_...`) via sanitized `ExecRequest.Env`. Real API keys (`REAL_OPENAI_API_KEY`, `REAL_GITHUB_TOKEN`, `REAL_ANTHROPIC_API_KEY`, `HONEYCOMB_API_KEY`) exist only on the macOS host and are swapped strictly within scoped fail-closed broker rules (OpenAI `POST /v1/chat/completions` & `/v1/responses`, GitHub `GET`, Anthropic `POST /v1/messages` via `x-api-key`).
5. **Two-Phase Policy Lifecycle, SSRF Lockdown & Host-Enforced Guardrails:**
   - **Scoped Discovery (`policy/baseline_allow_all.cedar`):** Default-allow outbound HTTPS only to approved discovery endpoints (LLM providers, official package registries, GitHub HTTPS) while hard `forbid` guardrails and SSRF/dialer IP+DNS-rebinding lockdown always block loopback, private/link-local/CGNAT/IMDS/non-canonical IPs, Temporal, and `DELETE`.
   - **Enforce Phase (`policy/egress.cedar`):** Default-deny. Only promoted `permit` rules pass (`enforce_deny` otherwise).
   - **Strict Validation (`ValidatePolicyFileStrict`):** Every CLI validation, startup check, reload, and rule promotion enforces strict `SandboxSchema` conformance AND mandatory hard `forbid` guardrails.
   - **Timed Baseline Expansion & Host `GovernancePolicy`:** Enforced workloads may temporarily allow & record new egress (`baseline_expand`) inside an approval-gated, lease-scoped TTL window (`GrantBaselineWindowWithLease` / `RevokeBaselineWindowLease`) via `AdminPolicyGovernanceWorkflow`. Host policy (never untrusted workflow inputs) pins the active policy file path (`SetAllowedPolicyPath`), rejects unapproved windows and global promotions (`AllowGlobalPromotion=false` + explicit `ConfirmGlobalPromotion`), rejects wildcard windows by default, and requires separate approver identity in mTLS/staging/prod mode.
6. **Tamper-Evident Audit Ledger (`audit_log` schema):**
   - `audit_log` (`var/audit.db`, WAL mode, `0700` dir / `0600` file) stores `(seq, ts, run_id, sandbox_id, trace_id, span_id, boundary, profile, method, host, path, model, package_name, decision, reason, tokens_in, tokens_out, cost_micro_usd, prev_hash, hash, signature)`.
   - `Seq` is included in the canonical SHA-256 hash chain, each record carries an HMAC-SHA256 `signature`, and an external HMAC-signed `<db>.witness` file tracks the latest tip (`VerifyChainWithTip`). Runtime control-plane state (`sandboxes`, `grants`, `budgets`, `baseline_windows`) lives separately in `var/state.db` (`0600`).
7. **Generics & Anonymous Function Hooks for Testability:**
   - Use generic `Store[K comparable, V any]` for typed registries.
   - Define activity dependencies as anonymous struct function fields (`AuthorizeAndSpawnFn`, `ExecAgentLoopFn`, `DestroySandboxFn`, `GrantBaselineWindowFn`, `RevokeBaselineWindowFn`, `CollectCandidateRulesFn`, `ApplyAndReloadRulesFn`, `RecordWorkflowAuditFn`) so `go.temporal.io/sdk/testsuite` tests swap hypervisor/filesystem calls inline.

## Honeycomb Observability & Structured Logging Standards
Follow the local Honeycomb Agent Skills checked into this repository under `.agents/skills/`:
- `.agents/skills/observability-fundamentals/SKILL.md`
- `.agents/skills/otel-instrumentation/SKILL.md`
- `.agents/skills/otel-genai-instrumentation/SKILL.md`

1. **Wide Events Over Scattered Log Lines (`observability-fundamentals`):**
   - Emit **one canonical wide structured event** per unit of work (per MITM proxy HTTP request, per VM claim/teardown, per Temporal activity execution) via `log/slog` (`internal/telemetry/honeycomb.go`) carrying `trace_id`, `span_id`, `run_id`, `sandbox_id`, `boundary`, `policy.profile`, `policy.decision`, `audit.seq`, and `audit.hash`.
2. **OTLP Export Configuration & Sampling (`otel-instrumentation`):**
   - Export traces and structured logs from `cmd/sandboxd` to `https://api.honeycomb.io` over HTTP/Protobuf (`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`) with `OTEL_TRACES_SAMPLER` (default `always_on`, configurable via `OTEL_TRACES_SAMPLER_ARG`). Falls back gracefully to a local `TracerProvider` + redacted stdout JSON `slog` when `HONEYCOMB_API_KEY` / `OTEL_EXPORTER_OTLP_HEADERS` are unset.
   - Propagate W3C `traceparent` into `ExecRequest.Env` (`TRACEPARENT`) via `telemetry.InjectTraceEnv` and across Temporal workflows/activities via `NewTraceContextPropagator` + `NewTemporalTracingInterceptor` without exposing `HONEYCOMB_API_KEY` inside the guest.
3. **GenAI Semantic Conventions, Privacy & Secret Redaction (`otel-genai-instrumentation`):**
   - Opt in to `OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental` and wrap LLM calls with `telemetry.StartGenAISpan` / `telemetry.FinishGenAISpan` (`chat {model}`, `gen_ai.conversation.id = run_id`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `agentbaseline.cost_micro_usd`).
   - **No-Prompt-Capture Privacy Policy:** GenAI spans intentionally NEVER capture prompt or completion message bodies (`gen_ai.input.messages` / `gen_ai.output.messages`).
   - **Secret Redaction:** Never attach `Authorization`, `x-api-key`, `REAL_*`, `sbx_dummy_*`, or secret URL query values to span attributes or `slog` fields (`NewRedactingSpanProcessor`, `redactingHandler`, `RedactURLPath`, and `RedactString` enforce `[REDACTED]` scrubbing).
