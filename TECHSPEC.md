# TECHSPEC — AgentBaseline Level 2 `vz/v4` MicroVM Runtime

## 1. Repository Layout
```text
agent-sandbox/
├── AGENTS.md
├── PRD.md
├── TECHSPEC.md
├── mise.toml                              # Toolchain, env, doctor/bootstrap/build/test/audit/policy tasks
├── go.mod                                 # Go 1.26+
├── vz.entitlements                        # com.apple.security.virtualization
├── .env.local.example                     # Host-only secret & Honeycomb OTLP template
├── observability/
│   └── honeycomb-board.json               # Honeycomb Board & SLI/SLO definition
├── policy/
│   ├── baseline_allow_all.cedar           # Phase 1: Default-allow discovery + hard forbid guardrails
│   └── egress.cedar                       # Phase 2: Default-deny enforced policy + promoted rules
├── scripts/
│   ├── fetch_kernel.sh                    # Downloads & decompresses Alpine ARM64 virt kernel/initrd
│   └── build_rootfs.sh                    # Builds Alpine ARM64 ext4 rootfs.img + Root CA + go/bun/uv
├── cmd/
│   ├── guest-agent/main.go                # Linux ARM64 PID 1 vsock proxy bridge + exec runner
│   └── sandboxd/
│       ├── main.go                        # Host control plane, SIGHUP reloader & Temporal worker
│       ├── audit_cli.go                   # `sandboxd audit verify` subcommand
│       └── policy_cli.go                  # `sandboxd policy <validate|synthesize>` subcommands
├── internal/
│   ├── audit/sqlite_ledger.go             # Pure-Go SQLite SHA-256 hash-chained ledger
│   ├── exec/vsock_runner.go               # Host -> Guest vsock:9000 JSON command streamer
│   ├── policy/
│   │   ├── schema.go                      # Cedar schema & startup/reload validation
│   │   └── baseliner.go                   # SQLite observation/violation recorder & rule synthesizer
│   ├── pool/warm_pool.go                  # Pre-booted vz/v4 pool with atomic sandbox binding
│   ├── proxy/
│   │   ├── certs.go                       # Ephemeral ECDSA Root CA + cached host leaf signer
│   │   ├── metering.go                    # Stdlib io.ReadCloser SSE/JSON token & cost meter
│   │   ├── mitm.go                        # HTTP/1.1 CONNECT MITM + Cedar check + secret swap
│   │   └── mitm_baselining.go             # Atomic PolicyRuntime (hot-reload + timed baseline windows)
│   ├── storage/cow.go                     # APFS unix.Clonefile ephemeral disk allocator
│   ├── telemetry/
│   │   └── honeycomb.go                   # OTLP HTTP/Protobuf trace+log provider, slog bridge & GenAI spans
│   └── workflow/
│       ├── factory.go                     # Generic Store[K,V], anonymous hooks, Level 2 run workflow
│       ├── factory_test.go                # Standalone Temporal testsuite + audit verification
│       ├── admin_policy_workflow.go       # Two-gate AdminPolicyGovernanceWorkflow
│       └── admin_policy_test.go           # Testsuite for timed expansion & selective rule promotion
└── examples/
    ├── 01-standalone-service/             # Single Go service + factory_run.json
    └── 02-polyglot-3-services/            # Go + Bun/TS + Python/uv PEP 723 services & workflow
        ├── services/
        │   ├── checkout-api/              # Go HTTP API + contract tests
        │   ├── risk-gateway/              # TypeScript + Bun HTTP gateway (`bun test`)
        │   └── fraud-inference/           # Python standalone `uv` PEP 723 script (`score.py`)
        └── workflow/
            ├── polyglot_workflow.go       # Multi-sandbox per-service + offline e2e workflow
            └── polyglot_test.go           # Temporal testsuite + baseliner synthesis test
```

## 2. Core Data Contracts & Wire Protocols

### 2.1 Guest Execution Protocol (Host → Guest Vsock Port `9000`)
- **Transport:** `VirtioSocketDevice.Connect(9000)` on host; `vsock.Listen(9000, nil)` on guest.
- **Request:** Single newline-delimited JSON object (with `TRACEPARENT` injected by `telemetry.InjectTraceEnv`):
  ```json
  {
    "run_id": "run-101",
    "command": ["uv", "run", "--no-progress", "score.py", "--self-test"],
    "env": {
      "HTTP_PROXY": "http://127.0.0.1:8080",
      "HTTPS_PROXY": "http://127.0.0.1:8080",
      "OPENAI_API_KEY": "sbx_dummy_oai_...",
      "GITHUB_TOKEN": "sbx_dummy_gh_...",
      "TRACEPARENT": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    },
    "workdir": "/workspace/services/fraud-inference"
  }
  ```
- **Response:** Raw combined `stdout` + `stderr` byte stream until guest process exit closes the vsock stream.

### 2.2 Egress Proxy, Two-Phase Policy & Timed Baseline Windows (Guest `127.0.0.1:8080` → Host Vsock `8080`)
1. **Identity Resolution:** `WarmPool` accepts vsock connection on `wvm.Listener` and reads `sandboxID := wvm.boundID.Load()`. If `nil`, close immediately.
2. **TLS Termination:** On `CONNECT host:443`, respond `200 Connection Established`, wrap in `tls.Server` with `NextProtos: []string{"http/1.1"}` and cached ECDSA leaf cert from `CertAuthority.LeafForHost(host)`.
3. **Pre-Flight Checks & Policy Evaluation (`PolicyRuntime.EvaluateAndRecord`):**
   - Verify `time.Now().Before(grant.ExpiresAt)` and `BudgetTracker.AllowRequest(sandboxID)`.
   - Extract `model` (from JSON `{"model": "..."}`) or `package_name` (from PyPI/npm/Go proxy URL path).
   - Evaluate `cedar.Authorize(ps, entities, req)`:
     - **Explicit `forbid` (`decision == cedar.Deny && len(diag.Reasons) > 0`):** Always block (`403`) and record `enforce_forbid`, even during baseline windows.
     - **`cedar.Allow` (e.g., `baseline_allow_all.cedar` or promoted rules):** Allow; if `profile` is in an active baseline window, record `baseline_allow` into SQLite for rule synthesis.
     - **Default-Deny (`cedar.Deny` with no `forbid` reason):** If `profile` has an active approved timed expansion (`baselineWindows[profile] > now`), allow and record `baseline_expand`; otherwise block (`403`) and record `enforce_deny`.
4. **Credential Swap:** Lookup `SecretBinding` for `(sandboxID, host)`. Verify incoming header contains `DummyToken`; overwrite header with `HeaderVal` (`Bearer <REAL_KEY>`).
5. **GenAI Tracing, Metering & Audit:** Start `telemetry.StartGenAISpan` for LLM requests, wrap `resp.Body` in `MeteringReadCloser` to accumulate `TokensIn`, `TokensOut`, and `CostMicroUSD`, finish the GenAI span, emit one wide `slog` event, and append `audit.Record` to `SQLiteLedger`.
6. **Live Policy Update:** `SIGHUP` handler in `cmd/sandboxd/main.go` reads `SANDBOX_POLICY_PATH`, validates against `SandboxSchema`, and atomically swaps `PolicyRuntime.policies`.

### 2.3 Cedar Schema (`internal/policy/schema.go`)
```cedar
entity SandboxGroup;
entity Sandbox in [SandboxGroup] = {
    run_id: String,
    profile: String,
    expires_at: Long,
};
entity Endpoint = {
    category: String,
};
action "GET", "POST", "PUT", "DELETE" appliesTo {
    principal: [Sandbox],
    resource: [Endpoint],
    context: {
        host: String,
        path: String,
        tls: Bool,
        now: Long,
        model?: String,
        package_name?: String,
    }
};
```

### 2.4 SQLite Schemas (`audit_log` & `egress_violations`)
- **`audit_log` (`internal/audit/sqlite_ledger.go`):**
  - `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; db.SetMaxOpenConns(1)`.
  - Hash Formula: `SHA256(json.Marshal(Record{Seq: 0, Hash: "", PrevHash: prevHash, ...}))`.
  - `VerifyChain(ctx)` streams `ORDER BY seq ASC`, asserting `r.PrevHash == expectedPrev` and `r.Hash == computeRecordHash(r)`.
- **`egress_violations` (`internal/policy/baseliner.go`):**
  - Stores `(id, ts, run_id, sandbox_id, profile, method, host, path, model, package_name, reason, mode)` where `mode` is one of `baseline_allow`, `baseline_expand`, `enforce_deny`, or `enforce_forbid`.
  - `SynthesizeCedar(ctx, profile)` groups distinct observations into schema-valid `permit` candidate blocks.

### 2.5 Honeycomb Structured Logging & GenAI Telemetry (`internal/telemetry/honeycomb.go`)
- **Exporters & Sampling:** `InitHoneycomb` configures `otlptracehttp` and `otlploghttp` targeting `https://honeycomb.io` (`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`) with `sdktrace.AlwaysSample()`. Falls back gracefully to stdout JSON `slog` when `HONEYCOMB_API_KEY` / `OTEL_EXPORTER_OTLP_ENDPOINT` are unset.
- **Wide-Event `slog` Bridge:** `spanContextHandler` injects `trace_id` and `span_id` into every `slog.Record`; `otelSlogHandler` forwards records to the OTel LoggerProvider while redacting `authorization`, `api_key`, `secret`, and non-count `token` keys.
- **GenAI Semantic Conventions:** `StartGenAISpan` / `FinishGenAISpan` wrap LLM proxy calls with `chat {model}` span names, `gen_ai.conversation.id = run_id`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `agentbaseline.cost_micro_usd`, and `policy.decision`.

## 3. Temporal Workflows & Polyglot Isolation Design
- **Single-Service Workflow (`SoftwareFactoryLevel2Workflow`):** Claims `WarmVM`, runs agent via `vsock:9000`, waits on `"pr-approval"` signal (`24h` timeout), and tears down VM in disconnected `defer`.
- **Polyglot 3-Service Workflow (`PolyglotFactoryWorkflow`):** Spawns separate microVMs per service (`profile-python-uv`, `profile-bun-ts`, `profile-go-api`), destroys each after verification, then runs an offline integration sandbox (`profile-integration-offline`) before `"pr-approval"`.
- **Admin Policy Governance Workflow (`AdminPolicyGovernanceWorkflow`):**
  1. When `RequireWindowApprove == true` (enforced workload expansion), waits on `"approve-baseline-window"` signal (`WindowApprovalSignal`).
  2. Grants timed window via `GrantBaselineWindow(targetProfile, observationWin)` with guaranteed `defer` `RevokeBaselineWindow`.
  3. Collects candidate rules (`CollectCandidateRules`) and exposes them via `"pending-candidates"` Temporal query.
  4. Waits on "policy-selection" signal (PolicySelectionSignal) to cherry-pick ApprovedRuleIDs (optionally rewriting to SandboxGroup::"all-workers" when PromoteGlobal == true), validates against SandboxSchema, writes to egress.cedar, and hot-reloads PolicyRuntime.

## 4. Build, Rootfs & Security Requirements

• macOS Threading: cmd/sandboxd/main.go must call runtime.LockOSThread() in init() for Code-Hex/vz/v4 compatibility.
• Entitlements (vz.entitlements): com.apple.security.virtualization = true.
• Rootfs CA & Polyglot Runtimes (scripts/build_rootfs.sh): Install ARM64 go, bun, and uv into /usr/local/bin, append var/sandboxes/sandbox-root-ca.pem into /etc/ssl/certs/ca-certificates.crt, and export SSL_CERT_FILE, REQUESTS_CA_BUNDLE, NODE_EXTRA_CA_CERTS, and UV_NATIVE_TLS=true in /init and /etc/profile.



