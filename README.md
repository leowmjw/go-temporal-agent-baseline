# go-temporal-agent-baseline

Reference implementation of [Agent Baseline Level 2](https://agentbaseline.org/reference-architecture/software-factory): a pure-Go control plane that runs untrusted polyglot coding agents inside **networkless Linux microVMs** on Apple Silicon, with Temporal orchestration, Cedar policy-gated egress, host-only credentials, token/cost metering, a tamper-evident audit ledger, and Honeycomb observability.

All guest I/O crosses exactly two vsock ports: `8080` (egress, MITM'd on the host) and `9000` (host-to-guest command execution). Guests have **zero network devices** and only ever see per-run dummy tokens; the host proxy swaps them for real credentials on approved connections.

---

## Demo: real microVMs, end to end

### Prerequisites

- macOS on Apple Silicon (`darwin/arm64`) — `Virtualization.framework` requirement
- [mise](https://mise.jdx.dev) (`brew install mise`)
- Homebrew packages:

```bash
brew install e2fsprogs curl unzip
mise install            # installs Go per mise.toml
```

`e2fsprogs` provides `mkfs.ext4`, needed to pack the guest image.

### Step 1 — Configure host secrets

```bash
cp .env.local.example .env.local
# edit .env.local:
#   REAL_OPENAI_API_KEY=sk-...      (injected host-side for api.openai.com)
#   REAL_GITHUB_TOKEN=ghp_...       (injected host-side for api.github.com)
#   HONEYCOMB_API_KEY=...           (OTLP export; optional for the demo)
```

These never enter a guest. The guest only receives `sbx_dummy_*` tokens minted per run.

### Step 2 — Bootstrap the VM artifacts

```bash
mise run bootstrap
```

This runs three tasks in order:

1. `fetch-kernel` — downloads the latest Alpine `alpine-virt` ARM64 ISO and extracts `vmlinux` + `initrd.img` (the guest kernel/initrd the hypervisor boots).
2. `build` — cross-compiles `bin/guest-agent` (static `linux/arm64`, runs as PID 1 `/init` in the guest) and `bin/sandboxd` (`darwin/arm64`), then ad-hoc signs `sandboxd` with the `com.apple.security.virtualization` entitlement.
3. `ca-init` — mints the persistent MITM Root CA at `var/sandboxes/sandbox-root-ca.pem` (idempotent; the CA survives daemon restarts so the baked rootfs stays valid).
4. `rootfs` — builds `rootfs.img`: Alpine minirootfs (busybox/sh) + `guest-agent` + pinned `go`/`bun`/`uv` + the sandbox Root CA in `/etc/ssl/certs`.

To rotate the CA later: `rm var/sandboxes/sandbox-root-ca*.pem && mise run ca-init rootfs`.

### Step 3 — Verify the environment

```bash
mise run doctor
```

Expect ~12 `[OK]`s and no `[FAIL]`s. Warnings only mean secrets or artifacts are still missing.

### Step 4 — Start Temporal + the daemon

```bash
mise run dev
```

This starts a local Temporal dev server (in-memory, `--headless`) and runs the signed `bin/sandboxd`, which:

- opens `var/audit.db` (hash-chained ledger),
- loads `policy/egress.cedar` (default-deny) into the Cedar runtime,
- boots `WARM_POOL_SIZE` (default 2) networkless microVMs and keeps them warm.

You should see a "warm pool ready; serving egress" log line. Leave this running and open a second terminal.

### Step 5 — Trigger a sandbox run

```bash
mise run example-standalone     # Example 1: Go rate-limiter service
# or
mise run example-polyglot       # Example 2: Go + Bun/TS + Python/uv pipeline
```

Each starts a Temporal workflow on task queue `agent-factory-level2` that claims a warm VM, executes the command list inside it (over vsock:9000), meters LLM usage, then destroys the VM and its CoW disk.

Watch it live:

```bash
temporal workflow list
temporal workflow show -w run-standalone-001
```

### Step 6 — Inspect the security artifacts

```bash
mise run audit-verify            # SHA-256 chain integrity of var/audit.db
mise run policy-synthesize       # candidate Cedar rules from recorded egress
sqlite3 var/audit.db 'select seq, boundary, host, decision, reason from records;'
```

Every denied/expanded outbound call shows up as an audit row + a baseliner observation.

### Step 7 — Demo the policy lifecycle (optional)

1. Trigger governance to open a timed, approval-gated baseline window:

   ```bash
   mise run policy-govern
   ```

2. Approve the window and select candidate rules via Temporal signals:

   ```bash
   temporal workflow signal -w <workflow-id> -n approve-baseline-window
   temporal workflow signal -w <workflow-id> -n policy-selection --input '{"approved_rule_ids":["<id>"]}'
   ```

3. Or edit `policy/egress.cedar` by hand and hot-reload without a restart:

   ```bash
   mise run policy-reload          # SIGHUP -> atomic policy swap
   mise run policy-validate        # schema-check the file first
   ```

### Troubleshooting

| Symptom | Fix |
|---|---|
| `sandboxd` exits immediately / VMs killed | Re-sign: `mise run build-host` (entitlement required) |
| TLS verify errors inside guest | CA rotated after bake: `rm var/sandboxes/sandbox-root-ca*.pem`, restart daemon once, `mise run rootfs`, restart |
| `mkfs.ext4 missing` | `brew install e2fsprogs` (script adds `/opt/homebrew/opt/e2fsprogs/sbin` itself) |
| `no idle VM` in workflow | Pool is booting; retry, or raise `WARM_POOL_SIZE` in `mise.toml` |
| Alpine URL 404 | Scripts auto-resolve the latest release; pin `ALPINE_VERSION=x.y.z` to force |
| Everything `enforce_deny`ed | That's the point in enforce mode — run `policy-govern` or use `policy/baseline_allow_all.cedar` via `SANDBOX_POLICY_PATH` for discovery |

### Cleanup / reset

```bash
# Stop: Ctrl-C on `mise run dev` (kills Temporal + drains the pool)
rm -f vmlinux initrd.img rootfs.img   # re-fetch/re-bake from scratch
rm -rf var/                            # wipe audit DB, CoW disks, CA
```

## Tests (no VMs required)

```bash
mise run test      # go test -race -v ./...
```

All unit, workflow-testsuite, policy, metering, and ledger tests run without booting a VM — the `vz` and hypervisor paths are behind build tags / swappable activity hooks.

## Layout

```
cmd/sandboxd        host daemon + audit/policy CLI (darwin/arm64, signed)
cmd/guest-agent     PID-1 guest daemon (linux/arm64, static)
internal/pool       warm VM pool (vz/v4, zero network devices)
internal/proxy      vsock MITM proxy: Cedar policy, cred swap, metering
internal/policy     Cedar schema, baseliner, candidate-rule synthesis
internal/audit      SQLite hash-chained tamper-evident ledger
internal/exec       vsock:9000 NDJSON exec protocol
internal/storage    APFS CoW disk clones
internal/workflow   Temporal workflows + anonymous activity hooks
internal/telemetry  OTel traces/logs -> Honeycomb, secret redaction
examples/           standalone + polyglot factory runs
policy/             baseline_allow_all.cedar (discovery), egress.cedar (enforce)
```
