# AGENTS.md — AgentBaseline Level 2 MicroVM Software Factory (macOS)

## Project Overview
A pure-Go control plane and guest daemon implementing **Level 2 (Workflow-Orchestrated)** of *The Secure Software Factory* (`agentbaseline.org`) on Apple Silicon (`darwin/arm64`). It isolates untrusted polyglot coding agents (Go, TypeScript/Bun, Python/`uv`) inside networkless Linux microVMs (`Code-Hex/vz/v4`), brokers all egress over `AF_VSOCK` through a host HTTPS `CONNECT` MITM proxy, manages a two-phase Cedar policy lifecycle (**default-allow discovery** -> **default-deny enforcement** with approval-gated timed baseline expansion), injects real credentials only on the host, meters LLM tokens/costs, logs every boundary event in a tamper-evident SQLite hash chain, and emits wide-event OpenTelemetry traces/logs to Honeycomb.

## Toolchain & Commands (`mise`)
All tasks, tool versions, and host-side secrets are managed via `mise.toml`. 

For dev environment; leverage Overmind + Procfile to spin up all the needed services.  Temporal standalone binary (in-memory storage) is used for local development. Look in ~/go/bin for binaries.

Never invoke `go run` directly on `cmd/sandboxd` to boot VMs without `codesign` (macOS terminates unsigned `Virtualization.framework` binaries; CLI subcommands `audit` and `policy` exit before initializing `vz`).

- `mise run doctor` — Check host OS/arch (`darwin/arm64`), `go`, `temporal`, `codesign`, `e2fsprogs` (`mkfs.ext4`), `go.mod`, `vz.entitlements`, `.env.local` secrets (`REAL_OPENAI_API_KEY`, `REAL_GITHUB_TOKEN`, `HONEYCOMB_API_KEY`), VM artifacts, entitlements on `bin/sandboxd`, and Cedar schema validity.
- `mise run bootstrap` — First-time setup: run `fetch-kernel`, `build`, and `rootfs`.
- `mise run fetch-kernel` — Download and decompress Alpine ARM64 `virt` `vmlinux` and `initrd.img`.
- `mise run build` — Cross-compile `linux/arm64` static `bin/guest-agent` and `darwin/arm64` `bin/sandboxd`, then ad-hoc sign `bin/sandboxd` with `vz.entitlements`.
- `mise run rootfs` — Build `rootfs.img` (Alpine ARM64 ext4 with `/sbin/guest-agent` as PID 1 `/init`, `go`/`bun`/`uv` runtimes, and the ephemeral MITM Root CA in `/etc/ssl/certs/ca-certificates.crt`).
- `mise run test` — Run all unit, polyglot workflow, policy governance, baseliner, and Temporal `testsuite` tests (`go test -race -v ./...`) without booting VMs.
- `mise run audit-verify` — Verify SHA-256 chain integrity of `var/audit.db` (`sandboxd audit verify`).
- `mise run policy-validate` — Validate `policy/egress.cedar` and `policy/baseline_allow_all.cedar` against `SandboxSchema`.
- `mise run policy-synthesize` — Synthesize candidate `.cedar` rules from recorded observations/violations (`sandboxd policy synthesize`).
- `mise run policy-govern` — Trigger `AdminPolicyGovernanceWorkflow` for timed baseline expansion and selective rule promotion.
- `mise run policy-reload` — Hot-reload updated `policy/egress.cedar` into a running `sandboxd` daemon via `SIGHUP`.
- `mise run example-standalone` — Trigger Example 1 (single Go rate-limiter sandbox run).
- `mise run example-polyglot` — Trigger Example 2 (3-microservice Go + Bun/TS + Python/`uv` pipeline).
- `mise run dev` — Start local Temporal dev server + signed `bin/sandboxd`.

## Strict Architectural & Coding Conventions
1. **Stdlib-First & Minimal Dependencies:** Prefer Go 1.27 + stdlib. Show be CGO-free (ask if no other option); leverage modern test options like syntest to avoid mocking.
2. **Zero Network Devices on Guests:** Never call `SetNetworkDevicesVirtualMachineConfiguration`. All guest I/O must traverse `VirtioSocketDevice` (`vsock` port `8080` for egress proxy; `vsock` port `9000` for host-to-guest command execution).
3. **Host-Bound Identity (No Trust in Guest Headers):** Derive `sandboxID` exclusively from the hypervisor `VirtioSocketDevice` instance (`WarmVM.boundID`). Never trust guest-supplied tenant IDs.
4. **Secretless Guests:** Guests receive only per-run dummy tokens (`sbx_dummy_...`) via `ExecRequest.Env`. Real API keys (`REAL_OPENAI_API_KEY`, `REAL_GITHUB_TOKEN`, `HONEYCOMB_API_KEY`) exist only on the macOS host.
5. **Two-Phase Policy Lifecycle & Guardrails:**
   - **Discovery Phase (`policy/baseline_allow_all.cedar`):** Default-allow outbound TLS/HTTP calls so new workloads run with low friction while `MITMProxy` records every call into SQLite (`baseline_allow`).
   - **Enforce Phase (`policy/egress.cedar`):** Default-deny. Only promoted `permit` rules pass (`enforce_deny` otherwise).
   - **Timed Baseline Expansion:** Enforced workloads may only temporarily allow & record new egress (`baseline_expand`) inside a TTL-bounded `PolicyRuntime.GrantBaselineWindow` approved via `AdminPolicyGovernanceWorkflow` (`approve-baseline-window` signal), with guaranteed `defer` revocation back to default-deny.
   - **Hard `forbid` Guardrails:** Explicit Cedar `forbid` rules (e.g., `169.254.169.254`, `Action::"DELETE"`) always block, even during discovery or timed baseline expansion.
6. **Generics & Anonymous Function Hooks for Testability:**
   - Use generic `Store[K comparable, V any]` for typed registries.
   - Define activity dependencies as anonymous struct function fields (`AuthorizeAndSpawnFn`, `ExecAgentLoopFn`, `DestroySandboxFn`, `GrantBaselineWindowFn`, `ApplyAndReloadRulesFn`) so `go.temporal.io/sdk/testsuite` tests swap hypervisor/filesystem calls inline.

## Honeycomb Observability & Structured Logging Standards
Follow the Honeycomb Agent Skills (`observability-fundamentals`, `otel-instrumentation`, `otel-genai-instrumentation`) for all host-side telemetry:

1. **Wide Events Over Scattered Log Lines (`observability-fundamentals`):**
   - Emit **one canonical wide structured event** per unit of work (per MITM proxy HTTP request, per VM lifecycle transition, per Temporal activity execution) via `log/slog` (`internal/telemetry/honeycomb.go`) carrying `trace_id`, `span_id`, `run_id`, `sandbox_id`, `boundary`, `policy.profile`, `policy.decision` (`permitted`, `baseline_allow`, `baseline_expand`, `enforce_deny`, `enforce_forbid`), `audit.seq`, and `audit.hash`.
2. **OTLP Export Configuration (`otel-instrumentation`):**
   - Export traces and structured logs from `cmd/sandboxd` directly to Honeycomb over HTTP/Protobuf (`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`) using `sdktrace.AlwaysSample()`.
   - Propagate W3C `traceparent` into `ExecRequest.Env` (`TRACEPARENT`) via `telemetry.InjectTraceEnv` without exposing `HONEYCOMB_API_KEY` inside the guest.
3. **GenAI Semantic Conventions & Secret Redaction (`otel-genai-instrumentation`):**
   - Wrap LLM calls with `telemetry.StartGenAISpan` / `telemetry.FinishGenAISpan` (`chat {model}`, `gen_ai.conversation.id = run_id`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `agentbaseline.cost_micro_usd`).
   - Never attach `Authorization`, `x-api-key`, `REAL_*`, or `sbx_dummy_*` values to span attributes or `slog` fields (`otelSlogHandler` enforces `[REDACTED]` scrubbing).

