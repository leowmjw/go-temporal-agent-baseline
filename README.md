# go-temporal-agent-baseline

Reference implementation of [Agent Baseline Level 2](https://agentbaseline.org/reference-architecture/software-factory): a pure-Go control plane that runs untrusted polyglot coding agents inside **networkless Linux microVMs** on Apple Silicon (`darwin/arm64`), with Temporal orchestration (loopback local dev + TLS 1.3 mTLS cert authz for staging/prod), Cedar policy-gated egress with SSRF/DNS-rebinding lockdown, host-only scoped credentials (OpenAI, GitHub, Anthropic), durable state (`var/state.db`) and HMAC-signed tamper-evident audit logging (`var/audit.db`), and Honeycomb observability.

All guest I/O crosses exactly two vsock ports: `8080` (egress, MITM'd on the host) and `9000` (host-to-guest command execution over the framed `SBX2` binary protocol). Guests have **zero network devices**, run commands as unprivileged `nobody` (`65534:65534`) with `PR_SET_NO_NEW_PRIVS` on a read-only rootfs, and only ever see per-run `sbx_dummy_*` placeholders; the host proxy verifies scope and swaps them for real credentials on approved HTTPS calls.

---

## Interactive DataStar Presenter Deck & Step-by-Step Guide

- **Step-by-step presenter runbook:** see [`PRESENTER.md`](./PRESENTER.md) (Page 0 through Page 8 walkthrough, audience talking points, terminal commands, Q&A cheat sheet, and 5-minute vs. 20-minute pacing).
- **Run the multi-page DataStar HTML deck (offline-ready, with live SSE verification buttons):**

```bash
mise run demo   # serves Page 0–8 DataStar presentation + live SSE actions on http://127.0.0.1:8765
```

Use `←` / `→` to step through each concept page and `N` to toggle presenter notes. All tests, strict Cedar validation, policy synthesis, and audit verification run live via DataStar Server-Sent Events without requiring pre-booted VMs.

---

## Quickstart Demo: real microVMs, end to end

### Prerequisites

- macOS on Apple Silicon (`darwin/arm64`) — `Virtualization.framework` requirement
- [mise](https://mise.jdx.dev) (`brew install mise`)
- Homebrew packages and Temporal CLI:

```bash
brew install e2fsprogs curl unzip
go install go.temporal.io/server/cmd/temporal@latest   # installs temporal into ~/go/bin (added to PATH by mise.toml)
mise install                                           # installs Go 1.27.5 per mise.toml
```

`e2fsprogs` provides `mkfs.ext4`, needed to pack `rootfs.img`.

### Step 1 — Configure host secrets

```bash
cp .env.local.example .env.local
# edit .env.local:
#   REAL_OPENAI_API_KEY=sk-...        (host-side only; scoped to POST /v1/chat/completions & /v1/responses)
#   REAL_GITHUB_TOKEN=ghp_...         (host-side only; scoped to GET api.github.com)
#   REAL_ANTHROPIC_API_KEY=sk-ant-... (host-side only; scoped to POST /v1/messages via x-api-key)
#   HONEYCOMB_API_KEY=...             (optional for local demo; OTLP traces/logs -> https://api.honeycomb.io)
```

These secrets never enter a guest. The guest only receives per-run `sbx_dummy_*` tokens.

### Step 2 — Bootstrap the VM artifacts

```bash
mise run bootstrap
```

This runs four tasks in order:

1. `fetch-kernel` — downloads, SHA-256 verifies, and extracts Alpine `alpine-virt` ARM64 `vmlinux` + `initrd.img`.
2. `build` — cross-compiles `bin/guest-agent` (static `linux/arm64`, runs as PID 1 `/init` in the guest) and `bin/sandboxd` (`darwin/arm64`), then signs `sandboxd` with `com.apple.security.virtualization`.
3. `ca-init` — mints (or loads) the persistent 30-day constrained ECDSA P-256 MITM Root CA at `var/sandboxes/sandbox-root-ca.pem` (`IsCA: true`, `MaxPathLen: 0`, key mode `0600`). The CA survives daemon restarts so the baked rootfs stays valid.
4. `rootfs` — builds hardened `rootfs.img`: Alpine minirootfs + `guest-agent` + `nobody` (65534:65534) permissions + read-only rootfs remount with tmpfs `/workspace` & `/tmp` + pinned `go`/`bun`/`uv` + baked Root CA in `/etc/ssl/certs/ca-certificates.crt`.

To rotate the CA later:

```bash
rm var/sandboxes/sandbox-root-ca*.pem && mise run ca-init && mise run rootfs
```

### Step 3 — Verify the environment

```bash
mise run doctor
```

Expect `0 failed` (warnings only indicate unset optional secrets, missing VM artifacts before bootstrap, or an unused optional `overmind` CLI). `doctor` verifies host platform, `go`, `temporal` (with `~/go/bin` on `PATH`), `codesign`, `e2fsprogs`, `go.mod`, `vz.entitlements`, host secrets, Root CA expiry, VM artifacts, `bin/sandboxd` signature, strict Cedar validation (`policy/egress.cedar` & `policy/baseline_allow_all.cedar` including mandatory `forbid` guardrails), and audit ledger verification if present.

### Step 4 — Start Temporal + the daemon

```bash
mise run dev
```

This starts:
- A **persistent, loopback-bound local standalone Temporal server** (`--ip 127.0.0.1 --port 7233 --namespace agent-baseline --db-filename var/temporal.db --headless`), cleaned up automatically on exit; and
- The signed `./bin/sandboxd`, which fails fast if required VM artifacts or strict Cedar guardrails are missing, reconciles orphaned disks/records in `var/state.db`, blocks all loopback/Temporal egress (`127.0.0.1:7233`, `localhost:7233`, `[::1]:7233`, and `TEMPORAL_ADDRESS`) in the MITM proxy + SSRF dialer + Cedar `forbid` rules, boots `WARM_POOL_SIZE` (default `2`) readiness-gated read-only microVMs, and serves egress.

> **Why local dev Temporal is isolated from sandboxes:** In local dev, Temporal listens on `127.0.0.1:7233` (`TEMPORAL_NAMESPACE=agent-baseline`), while `sandboxd` unconditionally blocks all loopback, private, and Temporal egress from sandboxes via `MITMProxy.SetBlockedAddrs`, `NewSafeDialer`, port `443` allowlisting, and Cedar `forbid-loopback-temporal` — even during discovery or timed baseline expansion. See **Staging / Production mTLS** below for non-loopback deployments.

Leave `mise run dev` running and open a second terminal.

### Step 5 — Trigger a sandbox run

```bash
mise run example-standalone     # Example 1: Go rate-limiter service (namespace: agent-baseline)
# or
mise run example-polyglot       # Example 2: Go + Bun/TS + Python/uv pipeline (namespace: agent-baseline)
```

Both workflows (`SoftwareFactoryLevel2Workflow`, `PolyglotFactoryWorkflow`, and `AdminPolicyGovernanceWorkflow`) are registered in `sandboxd`. Each claims a host-minted collision-free sandbox ID, runs commands inside it over `SBX2` vsock:9000, meters LLM usage, tears down the VM and CoW disk, and awaits `pr-approval`.

Watch it live:

```bash
temporal workflow list --namespace agent-baseline
temporal workflow show --namespace agent-baseline -w run-standalone-001
```

### Step 6 — Inspect the security artifacts

```bash
mise run audit-verify            # SHA-256 chain + HMAC signature + witness tip verification of var/audit.db
mise run policy-synthesize       # candidate Cedar rules from recorded egress
sqlite3 var/audit.db 'select seq, ts, boundary, profile, host, decision, reason from audit_log;'
```

Every sandbox lifecycle transition, credential binding, policy decision, and denied/expanded outbound call is recorded in `audit_log` with `seq`, `prev_hash`, `hash`, and HMAC `signature`.

### Step 7 — Demo the policy lifecycle (optional)

1. Trigger governance for an **explicit** workload profile (`PROFILE` is required; wildcard `*` is rejected):

   ```bash
   PROFILE=level2-coding-workers mise run policy-govern
   ```

2. Approve the timed baseline expansion window and select candidate rules via Temporal signals (in namespace `agent-baseline`):

   ```bash
   temporal workflow signal --namespace agent-baseline -w <workflow-id> -n approve-baseline-window \
     --input '{"approved":true,"approver":"ops@example.com"}'
   temporal workflow signal --namespace agent-baseline -w <workflow-id> -n policy-selection \
     --input '{"approved_rule_ids":["<id>"],"approver":"ops@example.com"}'
   ```

3. Edit `policy/egress.cedar` by hand, strictly validate (schema + mandatory hard `forbid` guardrails), and hot-reload without restarting:

   ```bash
   mise run policy-validate --all
   mise run policy-reload          # SIGHUP -> atomic validated swap
   ```

---

## Staging / Production Temporal mTLS Configuration

In staging and production environments, configure standard **TLS 1.3 mTLS certificate-based authorization** in `.env.local` (or the service environment):

```bash
TEMPORAL_ADDRESS=temporal.prod.internal:7233
TEMPORAL_NAMESPACE=agent-baseline
TEMPORAL_REQUIRE_MTLS=true
TEMPORAL_TLS_CA_PATH=/etc/agentbaseline/temporal-ca.pem
TEMPORAL_TLS_CERT_PATH=/etc/agentbaseline/temporal-client.pem
TEMPORAL_TLS_KEY_PATH=/etc/agentbaseline/temporal-client.key
TEMPORAL_TLS_SERVER_NAME=temporal.prod.internal
```

When `TEMPORAL_REQUIRE_MTLS=true`:
- `BuildTemporalClientOptions` loads the CA bundle and client cert/key pair strictly and **fails closed** if either `TEMPORAL_TLS_CERT_PATH` or `TEMPORAL_TLS_KEY_PATH` is missing, unreadable, invalid, or expired.
- `sandboxd` automatically tightens governance defaults: `RequireApprovalIdentity=true` and `RequireSeparateApprover=true`.
- `TEMPORAL_API_KEY` may be set instead when connecting to Temporal Cloud over TLS.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `sandboxd` exits immediately / VMs killed | Re-sign: `mise run build-host` (entitlement required) |
| `sandboxd` fails startup with missing artifact | Run `mise run bootstrap` (or set `SANDBOX_SKIP_VM_CHECK=true` for dry-run diagnostics) |
| `sandboxd` fails startup with policy validation error | Run `mise run policy-validate` — every policy must pass strict `SandboxSchema` and mandatory hard `forbid` guardrails |
| TLS verify errors inside guest | CA rotated after bake or expired: `rm var/sandboxes/sandbox-root-ca*.pem && mise run ca-init && mise run rootfs` |
| `mkfs.ext4` missing | `brew install e2fsprogs` (scripts add `/opt/homebrew/opt/e2fsprogs/sbin` itself) |
| `no idle VM` in workflow | Pool is booting; retry, or raise `WARM_POOL_SIZE` |
| `mise run policy-govern` exits 2 | Set an explicit non-wildcard profile: `PROFILE=level2-coding-workers mise run policy-govern` |
| Everything `enforce_deny`ed | Expected in enforce mode — run `PROFILE=<name> mise run policy-govern` or use `SANDBOX_POLICY_PATH=policy/baseline_allow_all.cedar` for scoped discovery (note: loopback/IMDS/Temporal/DELETE are always blocked) |

### Cleanup / reset

```bash
# Stop: Ctrl-C on `mise run dev` (drains worker, warm pool, and flushes telemetry)
rm -f vmlinux initrd.img rootfs.img   # re-fetch/re-bake from scratch
rm -rf var/                            # wipe audit.db, state.db, temporal.db, CoW disks, CA
```

## Tests & Cross-OS Verification (no VMs required)

```bash
mise run test                       # go test -race -count=1 -v ./...
GOOS=linux go build ./cmd/sandboxd # cross-OS build check (!darwin stub + CLIs)
GOOS=linux go vet ./cmd/sandboxd
```

All unit, mTLS, egress-lockdown, CLI, workflow-testsuite, policy, metering, SBX2 exec, and HMAC ledger tests run without booting a VM — the `vz` and hypervisor paths are behind `darwin` build tags and swappable hooks.

## Layout

```text
cmd/sandboxd/       host daemon (darwin/arm64 + !darwin stub), Temporal mTLS, audit/policy/ca CLIs
cmd/guest-agent/    PID-1 guest daemon (linux/arm64, static, SBX2 exec + nobody privilege drop)
internal/pool/      readiness-gated warm VM pool (vz/v4, ClaimIdempotent, ReconcileOnStartup)
internal/proxy/     vsock MITM proxy: SSRF/DNS-rebinding dialer, scoped credential broker, Cedar, metering
internal/policy/    Cedar schema, strict guardrail validator, baseliner, candidate-rule synthesis
internal/state/     durable SQLite state store (sandboxes, grants, budgets, baseline windows)
internal/audit/     SQLite hash-chained + HMAC-signed ledger with external witness tip
internal/exec/      vsock:9000 framed SBX2 binary protocol + readiness probe
internal/storage/   APFS CoW disk clone allocator + orphan disk cleanup
internal/workflow/  Temporal workflows (Level 2, AdminPolicyGovernance, Polyglot) + activity hooks
internal/telemetry/ OTel traces/logs -> Honeycomb (https://api.honeycomb.io), redaction, GenAI spans
examples/           standalone + polyglot factory runs
policy/             baseline_allow_all.cedar (scoped discovery), egress.cedar (enforce)
```
