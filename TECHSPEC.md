# TECHSPEC — AgentBaseline Level 2 `vz/v4` MicroVM Runtime

## 1. Repository Layout
```text
go-temporal-agent-baseline/
├── AGENTS.md                              # Conventions, toolchain, observability & guardrails
├── PRD.md                                 # Requirements & acceptance criteria
├── README.md                              # Operator quickstart & staging/prod mTLS guide
├── TECHSPEC.md                            # Technical specification
├── Makefile                               # Clean build / test / doctor / clean targets
├── mise.toml                              # Go 1.27.5 pin, ~/go/bin PATH, env, doctor/dev/bootstrap/policy tasks
├── go.mod                                 # Go 1.27.5
├── vz.entitlements                        # com.apple.security.virtualization
├── .env.local.example                     # Host-only secrets, Temporal mTLS & OTel template
├── .agents/skills/                         # Portable Agent Skills (open standard, .agents/skills/)
│   ├── observability-fundamentals/SKILL.md
│   ├── otel-instrumentation/SKILL.md
│   └── otel-genai-instrumentation/SKILL.md
├── observability/
│   └── honeycomb-board.json               # Honeycomb Board & SLI/SLO definition
├── policy/
│   ├── baseline_allow_all.cedar           # Phase 1: Scoped discovery allow + mandatory forbid guardrails
│   └── egress.cedar                       # Phase 2: Default-deny enforced policy + mandatory forbid guardrails
├── scripts/
│   ├── fetch_kernel.sh                    # SHA-256 verified Alpine ARM64 virt kernel/initrd fetcher
│   └── build_rootfs.sh                    # Hardened Alpine ARM64 ext4 rootfs (nobody 65534, ro, Root CA, go/bun/uv)
├── cmd/
│   ├── guest-agent/                       # Linux ARM64 PID 1 vsock bridge + hardened SBX2 exec daemon
│   │   ├── main_linux.go / main_other.go
│   │   └── exec_handler.go / exec_handler_test.go
│   └── sandboxd/
│       ├── main.go                        # CLI dispatch, Temporal wiring, pure config/governance validators
│       ├── main_test.go                   # Cross-platform CLI, startup, governance, and egress-lockdown tests
│       ├── daemon.go                      # darwin/arm64 control plane daemon, activities & workflow registration
│       ├── daemon_other.go                # !darwin stub so Linux builds & vets cleanly
│       ├── temporal_tls.go                # Cross-platform TemporalConfig, mTLS TLS 1.3 builder & blocked-addrs helper
│       ├── temporal_tls_test.go           # Ephemeral PKI mTLS & Temporal egress lockdown tests
│       ├── ca_cli.go                      # `sandboxd ca init [--dir PATH] [--rotate]`
│       ├── audit_cli.go                   # `sandboxd audit verify --db PATH [--key PATH] [--require-witness]`
│       └── policy_cli.go                  # `sandboxd policy validate [--all] | synthesize`
├── internal/
│   ├── audit/sqlite_ledger.go             # Pure-Go SQLite SHA-256 + HMAC-signed ledger with witness tip
│   ├── exec/
│   │   ├── protocol.go                    # SBX2 framed binary protocol, env/workdir validators, nonces
│   │   └── vsock_runner.go                 # Host -> Guest vsock:9000 SBX2 runner & ProbeVsock readiness check
│   ├── policy/
│   │   ├── schema.go                      # Cedar schema, strict validator & mandatory forbid guardrail probes
│   │   └── baseliner.go                   # SQLite observation/violation recorder & strict Cedar synthesizer
│   ├── pool/
│   │   ├── warm_pool.go                   # darwin/arm64 pre-booted vz/v4 pool (readiness-gated, ClaimIdempotent)
│   │   ├── warm_pool_other.go             # !darwin stub matching WarmPool API surface
│   │   └── manager.go                     # Cross-platform PoolCore, idempotency, audit/telemetry & ReconcileState
│   ├── proxy/
│   │   ├── certs.go                       # Persistent 30-day constrained ECDSA P-256 Root CA + bounded leaf cache
│   │   ├── broker.go                      # Scoped fail-closed dummy->real CredentialBroker
│   │   ├── ssrf.go                        # CONNECT validator, blocked-IP/addr parser & DNS-rebinding-safe dialer
│   │   ├── metering.go                    # Bounded SSE/JSON token & cost meter + persistent BudgetTracker
│   │   ├── mitm.go                        # HTTP/1.1 CONNECT MITM + SSRF + Cedar + scoped cred swap
│   │   └── mitm_baselining.go             # Atomic PolicyRuntime (hot-reload, grants, multi-lease baseline windows)
│   ├── state/store.go                     # Durable SQLite state store (sandboxes, grants, budgets, baseline windows)
│   ├── storage/cow.go                     # APFS unix.Clonefile ephemeral disk allocator + orphan disk cleanup
│   ├── telemetry/
│   │   ├── honeycomb.go                   # OTLP HTTP/Protobuf (https://api.honeycomb.io), GenAI spans, wide events
│   │   ├── propagation.go                 # W3C TraceContext Temporal ContextPropagator & TracingInterceptor
│   │   └── redaction.go                   # Log/span/URL secret redaction
│   └── workflow/
│       ├── factory.go                     # Generic Store[K,V], anonymous hooks, SoftwareFactoryLevel2Workflow
│       └── admin_policy_workflow.go       # Hardened AdminPolicyGovernanceWorkflow
└── examples/
    ├── 01-standalone-service/             # Single Go service + factory_run.json
    └── 02-polyglot-3-services/            # Go + Bun/TS + Python/uv PEP 723 services & PolyglotFactoryWorkflow
```

## 2. Core Data Contracts & Wire Protocols

### 2.1 Guest Execution Protocol (`SBX2` over Host → Guest Vsock Port `9000`)
- **Transport:** `VirtioSocketDevice.ConnectContext(ctx, 9000)` on host; `vsock.Listen(9000, nil)` on guest PID 1 (`guest-agent`).
- **Guest Privilege & Filesystem Confinement:** `guest-agent` enforces `AllowedWorkdirPrefix = "/workspace"` (lexical + symlink-resolved containment), strips dangerous loader/interpreter env keys (`LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`, etc.) and caller proxy overrides, unconditionally sets `HTTP_PROXY`/`HTTPS_PROXY` to `http://127.0.0.1:8080`, spawns commands in an isolated process group (`Setpgid: true` with process-group `SIGKILL` on cancel/exit), and drops privileges to `nobody` (`65534:65534`) with `PR_SET_NO_NEW_PRIVS=1` via `prctl`. The rootfs is remounted read-only (`READONLY_ROOTFS=true`) with bounded `nosuid,nodev` tmpfs mounts on `/workspace` and `/tmp`.
- **Request (single newline-delimited JSON line, bounded to 64 KiB):**
  ```json
  {
    "run_id": "run-standalone-001",
    "command": ["uv", "run", "--no-progress", "score.py", "--self-test"],
    "env": {
      "OPENAI_API_KEY": "sbx_dummy_oai_...",
      "GITHUB_TOKEN": "sbx_dummy_gh_...",
      "ANTHROPIC_API_KEY": "sbx_dummy_ant_...",
      "TRACEPARENT": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    },
    "workdir": "/workspace/services/fraud-inference",
    "nonce": "<32-char-random-hex>",
    "max_output_bytes": 4194304
  }
  ```
- **Response (`SBX2` Spoof-Proof Framed Binary Stream):**
  Every response frame carries a 9-byte header (`4-byte magic "SBX2"` + `1-byte frame type` + `4-byte big-endian uint32 payload length`, max payload `64 KiB`):
  - `1 = FrameStdout`: raw child stdout bytes (host caps combined output at `4 MiB`, guest caps at `16 MiB` or tighter `req.MaxOutputBytes`).
  - `2 = FrameStderr`: raw child stderr bytes.
  - `3 = FrameExit`: JSON `{"nonce":"...","exit_code":0,"truncated":false}` — host verifies `nonce` matches the per-exec random nonce (prevents stream spoofing or silent truncation).
  - `4 = FrameError`: JSON `{"nonce":"...","error":"..."}` for policy/validation/execution errors.
  - `5 = FrameReady`: JSON `{"ready":true,"pid":1,"nonce":"..."}` returned for readiness ping command `["__sbx_ping__"]`, polled by `WarmPool` (`ReadinessTimeout`, default `15s`) before any VM enters the idle pool.

### 2.2 Temporal Authorization (Local Dev Isolation vs. Staging/Prod mTLS)
- **Local Dev Mode (`TEMPORAL_REQUIRE_MTLS=false` and no `TEMPORAL_TLS_*` cert paths):**
  - Connects to local standalone Temporal bound strictly to loopback (`127.0.0.1:7233`, namespace `agent-baseline`, persisted at `var/temporal.db`).
  - **Guaranteed Sandbox Egress Lockdown:** `daemon.go` unconditionally registers `127.0.0.1:7233`, `localhost:7233`, `[::1]:7233`, and configured `TEMPORAL_ADDRESS` in `MITMProxy.SetBlockedAddrs(...)`, wraps the upstream dialer to reject configured DNS Temporal hostnames, restricts CONNECT ports to `443`, blocks loopback/private/IMDS IPs at CONNECT and dial time (`NewSafeDialer`), and enforces Cedar `forbid-loopback-temporal`. Sandboxes can NEVER reach standalone Temporal in discovery, baseline expansion, or enforce mode.
- **Staging / Prod Mode (Standard mTLS Certificate Authorization):**
  - Enabled when `TEMPORAL_REQUIRE_MTLS=true` (or when any of `TEMPORAL_TLS_CA_PATH`, `TEMPORAL_TLS_CERT_PATH`, `TEMPORAL_TLS_KEY_PATH` is configured).
  - Loads custom CA PEM strictly into `x509.CertPool` (or system roots when unset) and loads the client keypair via `tls.LoadX509KeyPair` (validating certificate validity window), enforcing `tls.Config{RootCAs, Certificates, ServerName, MinVersion: tls.VersionTLS13}`.
  - Fails closed if `RequireMTLS=true` and client cert or key is missing, or if any cert/key/CA file is unreadable, corrupt, mismatched, or expired. When `RequireMTLS=true`, daemon governance automatically enables `RequireApprovalIdentity` and `RequireSeparateApprover`.

### 2.3 Egress Proxy, SSRF Lockdown, Scoped Credential Broker & Policy Lifecycle
1. **Host-Bound Identity:** `WarmPool` accepts vsock connections on `wvm.Egress` (`vsock:8080`) and derives `sandboxID := wvm.BoundID()`. Unbound or empty IDs close immediately.
2. **Pre-`200` CONNECT Validation & TLS Termination:** Before sending `200 Connection Established` or minting any leaf certificate, `ServeConnWithID` validates `CONNECT` target & matching `Host` header against `DefaultAllowedPorts` (`443` only) and SSRF/extra blocked targets (rejecting loopback, RFC1918 private, link-local, CGNAT `100.64.0.0/10`, IMDS, non-canonical numeric/hex/octal IPs). TLS terminates with TLS 1.2+ `NextProtos: []string{"http/1.1"}` using a cached ECDSA P-256 leaf cert (20h TTL, bounded 256-entry LRU) signed by the persistent 30-day constrained Root CA (`IsCA: true`, `MaxPathLen: 0`).
3. **DNS-Rebinding-Safe Upstream Dialer (`NewSafeDialer`):** Resolves every hostname (5s timeout), rejects if ANY resolved IP is blocked by `IsBlockedIP` + extra blocked CIDRs, and dials the validated IP directly.
4. **Pre-Flight & Cedar Policy Evaluation (`PolicyRuntime.EvaluateAndRecord`):**
   - Verifies active, non-expired `Grant` and `BudgetTracker` reservation (`ReserveRequest` / `CommitReservation` for LLM calls, with durable persistence in `var/state.db`).
   - Always blocks SSRF/metadata/loopback hosts before Cedar (`BlockedHostReason`).
   - Evaluates `cedar.Authorize(ps, entities, req)`:
     - **Cedar evaluation errors:** Fail closed (`403`, `enforce_deny`), even inside baseline windows.
     - **Explicit `forbid` (`decision == cedar.Deny && len(diag.Reasons) > 0`):** Always block (`403`, `enforce_forbid`), even during discovery or timed baseline expansion.
     - **`cedar.Allow` (scoped discovery `baseline_allow_all.cedar` or promoted `egress.cedar` rules):** Allow (`permitted`, or `baseline_allow` when inside an active approved baseline window) and record observations to SQLite `egress_violations`.
     - **Default-Deny:** Allowed only if `profile` has an active approved lease in `baseline_windows` (`baseline_expand`); otherwise blocked (`403`, `enforce_deny`).
5. **Scoped Fail-Closed Credential Broker (`CredentialBroker.VerifyAndSwap`):**
   - **OpenAI (`REAL_OPENAI_API_KEY`):** `api.openai.com`, `POST` on `/v1/chat/completions` and `/v1/responses`, header `Authorization: Bearer <key>`.
   - **GitHub (`REAL_GITHUB_TOKEN`):** `api.github.com`, `GET`, header `Authorization: Bearer <token>`.
   - **Anthropic (`REAL_ANTHROPIC_API_KEY`):** `api.anthropic.com`, `POST` on `/v1/messages`, header `x-api-key: <key>`.
   - Enforces HTTP method and path prefix (rejecting `..` traversal), requires the guest to present the exact `DummyToken` in the bound header (failing closed with `identity_deny` audit record on mismatch), removes duplicate headers, and rewrites the header with the real secret.
6. **GenAI Tracing, Metering & Audit:** Starts `telemetry.StartGenAISpan` for LLM requests, sanitizes hop-by-hop/forwarding/`Accept-Encoding` headers and bounds response sizes (`64 MiB`), meters SSE/JSON `usage` fields via `MeteringReadCloser`, commits budget usage, appends an `audit.Record` with `TraceID`/`SpanID`, and emits one wide `slog` event.

### 2.4 Cedar Schema & Strict Guardrails (`internal/policy/schema.go`)
- Strict Cedar schema validates `Sandbox` (`run_id`, `profile`, `expires_at`, in `[SandboxGroup]`), `Endpoint` (`category`), and actions `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` with context `{host, path, tls, now, model?, package_name?}`.
- `ValidatePolicyFileStrict(path)` enforces strict schema conformance AND runs live Cedar authorization probes (`HasRequiredGuardrails`) verifying explicit `forbid` rules always block IMDS (`169.254.169.254`, trailing dot), cloud metadata (`metadata.google.internal`), loopback/Temporal (`localhost`, `127.0.0.1`), and `DELETE`.

### 2.5 SQLite Schemas (`var/audit.db` & `var/state.db`)
- **`audit_log` (`internal/audit/sqlite_ledger.go`, `var/audit.db`, dir `0700` / file `0600`):**
  - `PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; db.SetMaxOpenConns(1)`.
  - Columns: `seq`, `ts`, `run_id`, `sandbox_id`, `trace_id`, `span_id`, `boundary`, `profile`, `method`, `host`, `path`, `model`, `package_name`, `decision`, `reason`, `tokens_in`, `tokens_out`, `cost_micro_usd`, `prev_hash`, `hash`, `signature`.
  - Canonical hash formula: `SHA256(json.Marshal(Record))` with `Hash` and `Signature` cleared and **`Seq` preserved** (detects sequence renumbering). Each record is signed with HMAC-SHA256 (`signature`), and every append atomically updates an external HMAC-signed `<db>.witness` tip file `(seq, hash, sig)`. `VerifyChain` / `VerifyChainWithTip` verify sequence continuity, `prev_hash` linkage, record hashes, per-record HMAC signatures, and witness tip integrity.
- **`egress_violations` (`internal/policy/baseliner.go`, `var/audit.db`):**
  - Columns: `id`, `ts`, `run_id`, `sandbox_id`, `profile`, `method`, `host`, `path`, `query`, `model`, `package_name`, `reason`, `mode`.
  - `Candidates` / `CandidatesSince(ctx, profile, since)` synthesize strictly schema-valid, host/path-sanitized `permit` rules (excluding forbidden hosts), and `PromoteRules` deduplicates rules while preserving and re-injecting mandatory hard `forbid` guardrails.
- **`var/state.db` (`internal/state/store.go`, dir `0700` / file `0600`):**
  - Isolated from `audit.db`; persists `sandboxes` (including `activity_token` index, `vmid`, `disk_path`, `status`, `created_at`, `expires_at`), `grants`, `budgets`, and multi-lease `baseline_windows` keyed by `(profile, lease_id)`.

### 2.6 Honeycomb Structured Logging & GenAI Telemetry (`internal/telemetry/`)
- **Exporters & Sampling:** `InitHoneycomb` configures `otlptracehttp` and `otlploghttp` targeting `https://api.honeycomb.io` (`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`, `OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental`, `OTEL_TRACES_SAMPLER=always_on` default, configurable). When `HONEYCOMB_API_KEY` and `OTEL_EXPORTER_OTLP_HEADERS` are unset, falls back cleanly to a local `TracerProvider` + redacted stdout JSON `slog` while preserving W3C trace propagation.
- **Secret Redaction & Privacy:** `NewRedactingSpanProcessor`, `redactingHandler`, `RedactURLPath`, and `RedactString` scrub credentials, `Authorization`, `x-api-key`, `REAL_*`, `sbx_dummy_*`, and secret URL query params to `[REDACTED]` while preserving token/cost counts (`tokens_in`, `tokens_out`, `gen_ai.usage.*`). GenAI spans NEVER capture prompt or completion bodies (`gen_ai.input.messages` / `gen_ai.output.messages`).
- **Temporal Propagation:** `NewTraceContextPropagator` and `NewTemporalTracingInterceptor` propagate W3C `traceparent` / `tracestate` across Temporal client, workflow, and activity boundaries.

## 3. Temporal Workflows & Hardened Governance
- **Workflow Registration (`daemon.RegisterWorkflows`):** Registers all three workflows — `SoftwareFactoryLevel2Workflow`, `AdminPolicyGovernanceWorkflow`, and `PolyglotFactoryWorkflow` — plus all configured activities.
- **Single-Service Workflow (`SoftwareFactoryLevel2Workflow`):** Claims a host-minted collision-free sandbox via `ClaimIdempotent`, executes commands via `SBX2` exec, destroys the VM/credentials/grant immediately in a disconnected `defer` upon command completion (never holding RAM/secrets across the 24h approval timer), then awaits `"pr-approval"` (structured `PRApprovalSignal` or plain bool when permitted by host policy).
- **Polyglot 3-Service Workflow (`PolyglotFactoryWorkflow`):** Spawns separate host-minted microVMs per service (`profile-go-api`, `profile-bun-ts`, `profile-python-uv`), destroys each immediately after verification, runs an offline integration sandbox (`profile-integration-offline`), and awaits `"pr-approval"`.
- **Admin Policy Governance Workflow (`AdminPolicyGovernanceWorkflow`):**
  1. Enforces host-injected `GovernancePolicy` (`AllowUnapprovedWindow=false`, `AllowGlobalPromotion=false`, `RequireApprovalIdentity`, `RequireSeparateApprover`, `MaxGrantTTL=4h`, `MaxObservationWin=1h`).
  2. Gate 1 requires non-empty `Approver` via `"approve-baseline-window"` (`WindowApprovalSignal`; enforces separate approver when configured). Rejects unapproved windows unless host `SANDBOX_ALLOW_UNAPPROVED_WINDOW=true`, and rejects wildcard `*` unless `SANDBOX_ALLOW_WILDCARD_WINDOW=true`.
  3. Opens a lease-scoped baseline expansion window (`GrantBaselineWindowWithLease(profile, leaseID, ...)`), revokes that lease immediately after the observation window completes (and in disconnected `defer` on error/cancel), and collects window-scoped candidates via `CollectCandidateRules(profile, since)`.
  4. Gate 2 exposes `"pending-candidates"` query, requires `"policy-selection"` (`PolicySelectionSignal`), rejects arbitrary `TargetFile` paths (pinned to host `d.policyPath`), requires `ConfirmGlobalPromotion=true` + host `AllowGlobalPromotion=true` for global promotion, strictly validates with mandatory guardrails, writes atomically, hot-reloads `PolicyRuntime`, and audits every `policy` boundary decision.

## 4. Build, Rootfs & Security Requirements
- **macOS Threading & Cross-OS Builds:** `cmd/sandboxd/main.go` calls `runtime.LockOSThread()` only when running the daemon (not for CLI subcommands `audit`/`policy`/`ca`). `cmd/sandboxd/daemon_other.go` (`//go:build !darwin`) provides a clean stub so `GOOS=linux go build ./cmd/sandboxd` and `GOOS=linux go vet ./cmd/sandboxd` succeed without CGO.
- **Entitlements (`vz.entitlements`):** `com.apple.security.virtualization = true`.
- **Rootfs Integrity (`scripts/fetch_kernel.sh`, `scripts/build_rootfs.sh`):** Verifies SHA-256 checksums for Alpine ISO, minirootfs, Alpine APK packages (RSA-4096 + SHA-1 + SHA-256), and `go`/`bun`/`uv` archives; hardens ext4 ownership via `debugfs` (`0:0` system files, `65534:65534` nobody-writable `/workspace`, `/tmp`, `/var/tmp`); bakes the persistent 30-day constrained Root CA into `/etc/ssl/certs/ca-certificates.crt`.
- **Startup Fail-Fast & Crash Recovery:** `sandboxd` validates `VMLINUX_PATH`, `INITRD_PATH`, `ROOTFS_PATH` (overridable via `SANDBOX_SKIP_VM_CHECK=true` for dry-run) and strictly validates the active Cedar policy before initializing; calls `warmPool.ReconcileOnStartup(ctx)` to purge orphaned CoW disks and stale `sandboxes` rows; and fails startup if `warmPool.Fill(ctx)` returns an error or `0` booted VMs.
