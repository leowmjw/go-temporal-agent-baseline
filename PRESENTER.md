# AgentBaseline Level 2 Secure Software Factory — Live Presenter Playbook

A practical, step-by-step runbook for presenting **AgentBaseline Level 2** live to executives, platform engineers, and security architects.

- **Interactive DataStar Deck:** `http://127.0.0.1:8765` (launch with `mise run demo`)
- **Keyboard Controls:** `←` / `→` flips pages (`Page 0` through `Page 8`) · `N` toggles the built-in **Presenter Notes** drawer
- **Two Demo Modes Supported:**
  - **Zero-VM Fast Demo (default, ready in seconds):** All 9 DataStar pages, interactive simulators, and live SSE actions (`doctor`, `-race` test suites, strict Cedar policy validation, policy synthesis, and audit verification) run immediately without booting microVMs.
  - **Full Live MicroVM Demo (Apple Silicon `darwin/arm64`):** Adds real booted networkless Linux microVMs, live Temporal workflows, and live two-gate policy governance signals.

---

## 1. Demo Formats & Timing

Pick the format that matches your audience and time slot. Both align 1:1 with the 9-page DataStar deck (`Page 0` – `Page 8`).

| Format | Duration | Mode | Target Audience | Pacing & Coverage |
|---|---|---|---|---|
| **Quick Executive Cut** | **5 min** | Zero-VM Fast Demo | CTO, CISO, Eng Leadership | **Page 0** (40s) → **Page 1** (40s) → **Page 2** (50s) → **Page 3** (40s) → **Page 4 & 5** (35s) → **Page 6 & 7** (50s) → **Page 8** live `-race` + `audit verify` punchline (35s) → Q&A. Focus on punchlines and 2–3 live button clicks. |
| **Standard Technical Walkthrough** | **15–20 min** | Zero-VM Fast Demo | Platform & Security Engineers | Full **Page 0 → Page 8** arc (~1.5–2 min per page). Click every interactive widget, trigger the live SSE verification button on each page, and drop key one-liners into Terminal 2. |
| **Extended Live Cluster Demo** | **25–30 min** | Full Live MicroVM Demo | Deep Technical / Architecture Review | Standard Walkthrough (**Page 0 → Page 8**) **plus** **Section 5: Live MicroVMs Side-by-Side** (`mise run dev`, live `example-standalone` & `example-polyglot`, `pr-approval`, and live `AdminPolicyGovernanceWorkflow` signals). |

> **Stage Rule of Thumb:** Never run `mise run bootstrap` in front of a live audience. Either present in **Zero-VM Fast Demo** mode (100% live code + real `-race` tests in seconds) or pre-bake microVMs at `T-15 min` for the **Full Live MicroVM Demo**.

---

## 2. Pre-Demo Checklist (`T-15 min`)

### Track A — Zero-VM Fast Demo (Default · Ready in Seconds)

Use this track whenever you want zero boot latency, works on any laptop, and still proves every security control with real Go `-race` tests, strict Cedar validation, policy synthesis, and audit verification.

- [ ] **Verify you are in the repository root:**
  ```bash
  cd /Users/leow/GOMOD/go-temporal-agent-baseline
  ```
- [ ] **Run the host doctor check (expect `0 failed`):**
  ```bash
  mise run doctor
  ```
  *Expected:* `[OK]` for platform, `go`, `temporal`, `codesign`, `vz.entitlements`, Go modules, and strict Cedar policy validation (`policy/egress.cedar`, `policy/baseline_allow_all.cedar`). `[WARN]` lines for missing VM images, unset `.env.local` secrets, or not-yet-created `var/audit.db` are normal and safe in Zero-VM mode.
- [ ] **Confirm strict Cedar policy validation passes:**
  ```bash
  mise run policy-validate
  ```
  *Expected:* `policy valid (strict + guardrails)` for both `policy/egress.cedar` and `policy/baseline_allow_all.cedar`.
- [ ] **Start the DataStar presenter server:**
  ```bash
  mise run demo
  ```
- [ ] **Open the deck in your browser:** Navigate to `http://127.0.0.1:8765`, enter full screen (`⌘⇧F` on macOS), press `→` once and `←` once to confirm keyboard navigation, and press `N` once to verify the Presenter Notes drawer toggles cleanly.
- [ ] **Optional offline check:** Turn off Wi-Fi or reload `http://127.0.0.1:8765` — confirm the deck loads instantly (`demo/assets/datastar.js` is vendored locally).

### Track B — Full Live MicroVM Demo (`darwin/arm64` Apple Silicon · `T-15 min`)

Use this track when you also want to show real Apple Silicon `Virtualization.framework` microVMs booting and executing Temporal workflows side-by-side.

- [ ] **Install prerequisites ahead of time (`README.md`):**
  ```bash
  brew install e2fsprogs curl unzip
  go install go.temporal.io/server/cmd/temporal@latest
  mise install
  ```
- [ ] **Configure host-only secrets (optional for local offline runs; required for real API / Honeycomb calls):**
  ```bash
  cp .env.local.example .env.local
  # Optionally set REAL_OPENAI_API_KEY, REAL_GITHUB_TOKEN,
  # REAL_ANTHROPIC_API_KEY, and HONEYCOMB_API_KEY
  ```
- [ ] **Bootstrap kernel, signed binaries, Root CA, and hardened `rootfs.img` BEFORE the talk:**
  ```bash
  mise run bootstrap
  ```
  *(Runs `fetch-kernel` → `build` + `codesign --entitlements vz.entitlements` → `ca-init` → `rootfs`.)*
- [ ] **Verify full readiness (expect `0 failed`, and VM images + `bin/sandboxd` entitlement `[OK]`):**
  ```bash
  mise run doctor
  ```
- [ ] **Pre-start Temporal + `sandboxd` in Terminal 1 (`T-5 min`):**
  ```bash
  mise run dev
  ```
  Wait until Terminal 1 logs `sandboxd starting` and the `WARM_POOL_SIZE` (default `2`) readiness-gated microVMs finish booting.
- [ ] **Launch the DataStar deck in Terminal 3 (or split Terminal 1):**
  ```bash
  mise run demo
  ```
- [ ] **Verify Terminal 2 has `temporal` on `PATH` and can see the namespace:**
  ```bash
  temporal operator namespace describe agent-baseline --address 127.0.0.1:7233
  ```

---

## 3. Recommended Screen / Terminal Layout

Set up your screen layout before the audience walks in so you never fumble windows mid-sentence:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│  PRIMARY / PROJECTED DISPLAY (Full Screen Browser, 125% Zoom)           │
│  http://127.0.0.1:8765  —  DataStar 9-Page Interactive Deck             │
│  Keys: [←] / [→] flip pages   |   [N] toggle Presenter Notes drawer    │
└─────────────────────────────────────────────────────────────────────────┘
┌───────────────────────────────────┬─────────────────────────────────────┐
│  TERMINAL 1 (Left / Half Screen)  │  TERMINAL 2 (Right / Half Screen)   │
│  • Zero-VM mode: `mise run demo`  │  • Audience CLI Driver              │
│  • Live VM mode: `mise run dev`   │  • Repo root, 16–18pt font          │
│    (shows Temporal + sandboxd     │  • Ready for `doctor`, `go test`,   │
│     wide JSON slog + warm pool)   │    `policy-*`, `audit-verify`,      │
│                                   │    `sqlite3`, `temporal workflow`   │
└───────────────────────────────────┴─────────────────────────────────────┘
```

- **Single-screen stage tip:** Keep the DataStar deck full-screen on the projector and use macOS Mission Control / `⌘Tab` (or split-screen only on Pages 0, 3, 7, and 8 when you want terminal proof visible right beside the slide). If `←` / `→` ever stops responding after clicking a checkbox on Page 8, click neutral whitespace on the slide once to unfocus the input.
- **Two-screen stage tip (ideal):** Put the full-screen DataStar deck on the projector, and keep Terminal 1, Terminal 2, and this playbook open on your laptop display.

---

## 4. Step-by-Step Walkthrough — Page by Page (`Page 0` – `Page 8`)

Every page follows the exact same rhythm: **Concept & Hook** (30–45s) → **Show on Screen** (DataStar page) → **Run in Terminal** (real verified command) → **Audience Punchline** (one memorable line).

---

### Page 0 (`/`) — Executive Overview & 4-Boundary Architecture Map

#### Concept & Hook
"AI coding agents write real code and run untrusted shell commands—but giving an agent your host network, OS user, and API keys is an incident waiting to happen. AgentBaseline Level 2 isolates polyglot agents—Go, Bun/TS, and Python/`uv`—inside networkless Apple Silicon Linux microVMs across four host-enforced boundaries: **1. Sandbox**, **2. Network & Policy**, **3. Supply Chain & Spend**, and **4. Identity & Audit**, orchestrated durably by Temporal and recorded in a tamper-evident audit ledger."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/` (`Page 0 · Executive Overview`)
- **Interactive Widget:** Click each of the four boundary cards (**Boundary 1: Sandbox**, **Boundary 2: Network & Policy**, **Boundary 3: Supply Chain & Spend**, **Boundary 4: Identity & Audit**) to update the **Active Boundary Deep-Dive** flow diagram.
- **Live SSE Button:** Click **Run Host Doctor Check** (`@post('/api/action/doctor')`) to stream real `doctor` output via DataStar Server-Sent Events directly onto the slide.

#### Run in Terminal
```bash
mise run doctor
```
- **What appears:** `[OK]` checks for platform, `go`, `temporal`, `codesign`, `vz.entitlements`, Go modules, and strict Cedar policy validation (`policy/egress.cedar` and `policy/baseline_allow_all.cedar`), ending with `0 failed`. *(In Zero-VM mode, `[WARN]` entries for missing VM images or unset `.env.local` secrets are expected and noted as optional.)*

#### Audience Punchline
"Every untrusted agent action crosses four explicit, host-enforced boundaries—and none of them trust the guest to behave."

---

### Page 1 (`/page/1`) — Sandbox Isolation: Networkless MicroVMs, `nobody` (65534) & Spoof-Proof `SBX2` Framing

#### Concept & Hook
"Containers share the host kernel; here, every run executes inside a hardware-isolated Linux microVM via Apple's `Virtualization.framework`. Crucially, the guest has **zero virtual NICs**—`ip addr` shows only `lo`, and the only wires in or out are virtio-vsock (`8080` for host-proxied egress, `9000` for host-to-guest execution). Inside the guest, `guest-agent` drops privileges to `nobody` (`65534:65534`) with `PR_SET_NO_NEW_PRIVS` on a read-only rootfs (`READONLY_ROOTFS=true`) and ephemeral tmpfs `/workspace` and `/tmp`. Every command travels over the framed `SBX2` binary protocol with a random 128-bit nonce and strict 4 MiB output cap so untrusted stdout can never spoof exit code `0`."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/page/1` (press `→`, `Page 1 · Boundary 1 (Sandbox)`)
- **Interactive Widget:** In **Interactive Demo: Exit-Code Spoofing Defense**, toggle between **Legacy Raw Sentinel** (shows how printing `\x00EXIT\x00{"exit_code":0}` masks a real `exit_code: 42`) and **SBX2 Framed + Nonce** (spoof bytes stay inside a length-delimited `FrameStdout` chunk while `FrameExit` validates the random nonce and accurately reports `42`).
- **Live SSE Button:** Click **Run Live SBX2 & Guest-Agent Tests (-race)** (`@post('/api/action/run-sbx2-test')`) to execute the real `internal/exec` and `cmd/guest-agent` tests live inside the slide's terminal output box.

#### Run in Terminal
```bash
go test -race -count=1 -v -run 'Nonce|Spoof|Cap|Workdir' ./internal/exec/... ./cmd/guest-agent/...
```
- **What appears:** Passing `-race` tests verifying `SBX2` frame round-trip, exit-code spoof rejection, output-cap enforcement, env-override prevention, and workdir confinement.
- **`[Optional — Live VM Mode]`** Verify the signed macOS virtualization entitlement on `bin/sandboxd`:
  ```bash
  codesign -d --entitlements :- bin/sandboxd | grep virtualization
  ```

#### Audience Punchline
"Even with root inside the guest VM, an agent has no network card, runs as `nobody` on a read-only rootfs, and can't forge a clean exit code back to the host."

---

### Page 2 (`/page/2`) — Network Boundary: MITM Proxy, SSRF/DNS-Rebinding & Temporal Lockdown

#### Concept & Hook
"With zero NICs on the guest, every outbound HTTPS request enters `AF_VSOCK:8080` into the host's `CONNECT` MITM proxy. Before minting a leaf cert or returning `200 Connection Established`, four controls fire: port `443` allowlisting, host/IP validation, Cedar policy evaluation, and `NewSafeDialer` SSRF/DNS-rebinding lockdown. It resolves DNS once, validates every returned IP, and dials that exact IP—unconditionally blocking loopback, private RFC 1918 ranges, CGNAT/IMDS (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`), non-canonical IPs, and **Temporal (`127.0.0.1:7233`, `localhost:7233`, `[::1]:7233`, and `TEMPORAL_ADDRESS`)** even during discovery or baseline expansion."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/page/2` (press `→`, `Page 2 · Boundary 2 (Network & SSRF)`)
- **Interactive Widgets:**
  1. In **Interactive SSRF & Temporal Probe Simulator**, click through `127.0.0.1:7233 (Temporal)`, `169.254.169.254.`, `rebind.evil→127.0.0.1`, `10.0.0.5:443`, `pypi.org:8443`, and `pypi.org:443` to see the exact pre-200 / dialer / Cedar verdict for each probe.
  2. In **Temporal Architecture: Local Dev vs. Staging / Prod**, toggle **Local Dev (Standalone Temporal)** vs. **Staging / Prod (mTLS Cert Authz)** to contrast loopback isolation against TLS 1.3 mTLS + DNS hostname blocking.
- **Live SSE Button:** Click **Run Live SSRF & Temporal Lockdown Tests** (`@post('/api/action/run-ssrf-tests')`) to stream the real SSRF, DNS-rebinding, and loopback Temporal egress-blocking tests.

#### Run in Terminal
```bash
go test -race -count=1 -v -run 'SSRF|Blocked|LoopbackTemporal' ./internal/proxy/... ./cmd/sandboxd/...
```
- **What appears:** Passing `-race` runs of `TestBlockedHostReason`, `TestIsBlockedIP`, `TestValidateConnectHostAndPort`, `TestNewSafeDialer_BlocksSSRFAndTemporal`, `TestMITMProxyBlocksLoopbackTemporalCONNECTBefore200`, and `TestBlockedEgressAddrs_AndProxyLockdown`.

#### Audience Punchline
"A sandbox can never reach cloud metadata, can't pull off DNS rebinding, and can never touch the Temporal control plane—not even in local dev or during an approved discovery window."

---

### Page 3 (`/page/3`) — Two-Phase Cedar Policy Lifecycle & Mandatory Hard Guardrails

#### Concept & Hook
"Locking agent egress down on day one breaks real builds; leaving it open invites exfiltration. We run a **two-phase Cedar lifecycle**. Phase 1 is **Scoped Discovery** (`policy/baseline_allow_all.cedar`): HTTPS is allowed only to explicit discovery endpoints—LLM providers, official Go/npm/PyPI registries, and GitHub—while hard `forbid` guardrails always block IMDS, cloud metadata, loopback/Temporal, and `DELETE`. Phase 2 is **Default-Deny Enforce** (`policy/egress.cedar`): strict default-deny (`enforce_deny`), permitting only least-privilege profile-scoped rules like `profile-go-api` calling `proxy.golang.org` + `sum.golang.org` or `level2-coding-workers` calling OpenAI `/v1/chat/completions` and Anthropic `/v1/messages`."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/page/3` (press `→`, `Page 3 · Boundary 2 (Policy Lifecycle)`)
- **Interactive Widget:** In **Interactive Cedar Decision Matrix**, switch **Active Phase** (`1. Scoped Discovery`, `2. Default-Deny Enforce`, `3. Timed Baseline Expand`) and click each **Test Request** (`profile-go-api GET sum.golang.org`, `GET evil.attacker.com`, `GET 169.254.169.254`, `DELETE api.github.com`). Watch `ALLOW`, `DENY — enforce_deny`, `ALLOW (TEMPORARY LEASE) — baseline_expand`, and `HARD FORBID — enforce_forbid` update immediately.
- **Live SSE Buttons:** Click **Run Strict Policy Validate (--all)** (`@post('/api/action/policy-validate')`) and **Run Live Cedar & Baseliner Tests** (`@post('/api/action/run-policy-tests')`) to validate both real `.cedar` files and run the policy/baseliner test suite live over SSE.

#### Run in Terminal
```bash
mise run policy-validate
```
- **What appears:**
  ```text
  policy valid (strict + guardrails): policy/egress.cedar
  policy valid (strict + guardrails): policy/baseline_allow_all.cedar
  ```
- **Optional proof that stripped guardrails fail validation:**
  ```bash
  go test -race -count=1 -v -run 'Strict|Guardrail|LeastPrivilege' ./internal/policy/... ./cmd/sandboxd/...
  ```

#### Audience Punchline
"Enforce mode is default-deny by profile, and live Cedar probes run on startup, reload, and promotion so nobody can strip a mandatory `forbid` guardrail."

---

### Page 4 (`/page/4`) — Identity & Access: Secretless Guests & Fail-Closed Credential Broker

#### Concept & Hook
"Coding agents need to call OpenAI, Anthropic, and GitHub—yet putting real keys inside an untrusted guest means one prompt injection exfiltrates your company credentials. Here, real keys (`REAL_OPENAI_API_KEY`, `REAL_GITHUB_TOKEN`, `REAL_ANTHROPIC_API_KEY`) stay strictly on the macOS host in `.env.local`. Guests only receive per-run random `sbx_dummy_*` tokens via sanitized `ExecRequest.Env`. When an approved HTTPS request hits the host proxy, `CredentialBroker` reads the hypervisor-bound `sandboxID`, verifies the exact dummy token—failing closed with an `identity` audit record on mismatch—and swaps in the real secret **only** within strict method and path scope."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/page/4` (press `→`, `Page 4 · Boundary 4 (Identity & Secrets)`)
- **Interactive Widget:** Click through all four scenarios in **Interactive Credential Broker Simulator** (for sandbox `sbx-run-9a1f`):
  1. `POST api.openai.com/v1/chat/completions + valid dummy` → **200 SWAP PERMITTED (`boundary=identity`)**
  2. `Missing / wrong dummy token` → **403 FAIL-CLOSED (`identity_deny` + audit record)**
  3. `POST api.github.com/graphql` → **403 SCOPE DENIED (`ErrCredentialScopeDenied`; GitHub is `GET`-only)**
  4. `POST api.anthropic.com/v1/messages (x-api-key)` → **200 SWAP PERMITTED (`REAL_ANTHROPIC_API_KEY`)**
- **Live SSE Button:** Click **Run Live Credential Broker & Proxy Tests** (`@post('/api/action/run-proxy-tests')`) to verify scoped swapping, fail-closed dummy mismatch, and secret redaction live over SSE.

#### Run in Terminal
```bash
go test -race -count=1 -v -run 'CredentialBroker|DummySecret' ./internal/proxy/... ./cmd/sandboxd/...
```
- **What appears:** Passing `-race` tests proving fail-closed dummy-token verification, method/path scoping across OpenAI, GitHub, and Anthropic (`x-api-key`), and header sanitization in logs and audit records.

#### Audience Punchline
"An attacker who dumps every environment variable inside the guest gets a scoped `sbx_dummy_*` string that dies at teardown—and can't even hit an unapproved path on an allowed API."

---

### Page 5 (`/page/5`) — Supply Chain Integrity & Durable LLM Token/Cost Metering

#### Concept & Hook
"Supply chain security starts at build time and runs through runtime spend. `fetch_kernel.sh` and `build_rootfs.sh` enforce fail-closed SHA-256 verification on the kernel, Alpine minirootfs, and Go/Bun/`uv` binaries, plus RSA-4096 + SHA verification of all Alpine APKs, and scoped registry egress pins transitive checksum hosts (`sum.golang.org`, `files.pythonhosted.org`). At runtime, per-sandbox LLM token and micro-USD ceilings are reserved atomically across concurrent streaming calls and persisted in `var/state.db`."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/page/5` (press `→`, `Page 5 · Boundary 3 (Supply Chain & Spend)`)
- **Interactive Widget:** In **Interactive LLM Budget Reservation & Metering Demo** (`45,000 / 120,000` tokens), click **+28k Tokens (LLM Call)** and **+50k Anthropic SSE** until the bar fills and turns red (`403 FORBIDDEN: token/cost budget exceeded (blocked before upstream!)`), then click **Reset** to show persistence from `var/state.db`.
- **Live SSE Button:** Click **Run Live State & Storage Tests (-race)** (`@post('/api/action/run-state-tests')`) to verify persistent SQLite budgets, multi-lease baseline windows, and APFS CoW orphan cleanup live over SSE.

#### Run in Terminal
```bash
go test -race -count=1 -v -run 'Metering|BudgetTracker|Store' ./internal/proxy/... ./internal/state/...
```
- **What appears:** Passing `-race` tests covering SSE/JSON/Anthropic/Responses usage parsing, concurrent in-flight reservation enforcement (`ReserveRequest`), bounded line-buffer safety, and concurrent WAL SQLite persistence.
- **`[Optional — Live VM Mode]`** Inspect persisted budgets after a live workflow run:
  ```bash
  sqlite3 var/state.db 'SELECT sandbox_id, profile, token_limit, tokens_spent, cost_spent FROM budgets;'
  ```

#### Audience Punchline
"Parallel agent calls streaming OpenAI or Anthropic SSE responses can't overshoot a budget ceiling, and a host crash recovers cleanly from `var/state.db` without leaking orphan VMs."

---

### Page 6 (`/page/6`) — Durable Temporal Orchestration, Timed Baseline Expansion & Staging/Prod mTLS Authz

#### Concept & Hook
"Level 2 uses Temporal for durable orchestration across `SoftwareFactoryLevel2Workflow`, `PolyglotFactoryWorkflow`, and `AdminPolicyGovernanceWorkflow`. Two architectural details matter to platform teams: first, once a sandbox finishes running tests and builds, **the microVM, credentials, and CoW disk are destroyed immediately**—before the workflow waits up to 24 hours for human `pr-approval`—so idle approvals never hold compute or live secrets. Second, policy expansion uses a **two-gate Temporal workflow**: Gate 1 requires explicit approval (`approve-baseline-window` with a named approver and non-wildcard `PROFILE`) to open a lease-scoped TTL window; when the timer fires, the lease is **revoked immediately** before waiting for Gate 2 (`policy-selection`, with global promotion blocked by default). And in staging/prod (`TEMPORAL_REQUIRE_MTLS=true`), Temporal enforces fail-closed **TLS 1.3 mTLS** and separate approver identity."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/page/6` (press `→`, `Page 6 · Workflows & Governance`)
- **Interactive Widget:** Step through all four stages in **Interactive Two-Gate Policy Governance Walkthrough**:
  1. `1. Gate 1: Admin Approval` (`approve-baseline-window`, explicit non-wildcard profile + approver identity)
  2. `2. Timed Lease Window` (`GrantBaselineWindowWithLease`, distinct lease IDs in `var/state.db`, 1h cap)
  3. `3. Immediate Revoke` (`RevokeBaselineWindowLease` invoked the instant observation completes, before Gate 2 wait)
  4. `4. Gate 2: Cherry-Pick` (`pending-candidates` query + `policy-selection`, pinned `egress.cedar` path, gated global promotion, atomic write & hot reload)
- **Live SSE Button:** Click **Run Live Temporal Workflow & mTLS Tests (-race)** (`@post('/api/action/run-workflow-mtls-tests')`) to verify pre-approval VM teardown, two-gate governance, polyglot isolation, and ephemeral-PKI mTLS fail-closed checks live over SSE.

#### Run in Terminal
```bash
go test -race -count=1 -v -run 'AdminPolicyGovernance|SoftwareFactoryLevel2|RequireMTLS|ValidMTLS' ./internal/workflow/... ./cmd/sandboxd/...
```
- **What appears:** Passing `-race` tests proving destroy-before-approval-wait, unapproved-window rejection, immediate lease revocation, global-promotion confirmation guard, and TLS 1.3 mTLS fail-closed validation.

#### Audience Punchline
"Workflows survive crashes without pinning microVMs or secrets during 24-hour PR reviews, and in production every Temporal client and governance gate is locked down by fail-closed mTLS and separation of duties."

---

### Page 7 (`/page/7`) — Tamper-Evident HMAC Audit Ledger & Honeycomb Wide-Event Observability

#### Concept & Hook
"An audit log someone can quietly edit—or quietly truncate from the tail—is theater. Every boundary decision across `sandbox`, `network`, `supply_chain`, `identity`, and `policy` is written to `var/audit.db` (`audit_log`, WAL mode, `0700` dir / `0600` file) with a canonical SHA-256 hash chain that **includes `Seq`** (catching renumbering), an HMAC-SHA256 `signature` (catching forged chains without the `0600` key), and an external HMAC-signed `<db>.witness` file tracking the latest tip (catching tail truncation). Meanwhile, OpenTelemetry exports one canonical wide event per boundary action plus GenAI spans to Honeycomb—with layered `[REDACTED]` secret scrubbing across `slog` and OTel spans and **zero prompt or completion body capture**."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/page/7` (press `→`, `Page 7 · Audit & Observability`)
- **Interactive Widget:** Click through all four attack modes in **Interactive Tamper-Evident Ledger Simulator**:
  1. `Untampered Chain` → **VERIFIED (exit 0)**
  2. `Edit Row #2 Host` → **CAUGHT — Hash Mismatch at seq 2 (exit 1)**
  3. `Truncate Tail Row #3` → **CAUGHT — Witness Tip Mismatch (`var/audit.db.witness`)**
  4. `Rewrite Whole Table (No Key)` → **CAUGHT — Invalid HMAC Signature**
- **Live SSE Buttons:** Click **Verify Live var/audit.db** (`@post('/api/action/audit-verify')`), **Run Live Tamper-Detection Tests** (`@post('/api/action/audit-tamper-demo')`), and **Run Audit & Telemetry Tests** (`@post('/api/action/run-audit-tel-tests')`) to verify the ledger, prove real tamper detection, and check redaction + privacy over SSE.

#### Run in Terminal
```bash
mise run audit-verify
```
- **What appears:** `audit chain verified: <N> records OK`.
- **Inspect ledger rows and run tamper + telemetry privacy tests:**
  ```bash
  sqlite3 var/audit.db 'SELECT seq, boundary, profile, host, decision, reason FROM audit_log;'
  go test -race -count=1 -v -run 'Tamper|Witness|Forged|Privacy|Redact' ./internal/audit/... ./internal/telemetry/...
  ```

#### Audience Punchline
"Modify a byte, renumber a sequence, truncate the tail, or rebuild a clean-looking chain without the HMAC key—and verification catches every single attack, while Honeycomb gets full trace visibility with zero secret or prompt leakage."

---

### Page 8 (`/page/8`) — Live End-to-End Control Center, Policy Synthesis & Wrap-Up

#### Concept & Hook
"We've walked all four boundaries and verified each control in isolation—now let's prove the whole control plane end-to-end right before Q&A. Everything you just ran executed real Go code with the `-race` detector against strict Cedar validation and a cryptographically verified audit ledger. That's what Level 2 Secure Software Factory gives you: zero-NIC microVMs, least-privilege policy, secretless guests, durable orchestration, and tamper-evident proof in pure Go."

#### Show on Screen (DataStar Page)
- **URL:** `http://127.0.0.1:8765/page/8` (press `→`, `Page 8 · Live Walkthrough & Wrap-Up`)
- **Interactive Widget:** Tick through the 6 items in **Interactive Presenter Checklist (Click as You Demo)** to show `6 / 6 demo milestones completed`, and briefly point to **How to Leverage This Baseline in Your Org** (4 concrete adoption steps: Bring Your Workloads, Controlled Policy Promotion, Production mTLS, SIEM/Honeycomb Pipelines).
- **Live SSE Buttons:** Click **Run Live policy synthesize** (`@post('/api/action/policy-synthesize')`), **Verify Live var/audit.db** (`@post('/api/action/audit-verify')`), and **Run Full Race Test Suite** (`@post('/api/action/run-all-tests')`) for the live grand finale right before Q&A.

#### Run in Terminal
```bash
mise run policy-validate
mise run policy-synthesize
mise run audit-verify
```
- **What appears:**
  - `mise run policy-validate` → validates both `.cedar` policies (`strict + guardrails`).
  - `mise run policy-synthesize` → prints synthesized candidate `.cedar` permits for `level2-coding-workers`.
    - *Zero-VM mode note:* If no sandbox egress observations have been recorded in `var/audit.db` yet, **Run Live policy synthesize** displays a helpful `WARN` note explaining why no observations exist yet alongside a sample synthesized `synth-example-openai-chat` permit, and `mise run policy-synthesize` prints the validated `// Synthesized candidate permits for profile level2-coding-workers` header. Call that out naturally ("once a live workload runs, real recorded egress turns into real candidate rules")!
    - *Live VM mode:* After running `mise run example-standalone` or `mise run example-polyglot`, real recorded observations synthesize real `permit(...)` blocks directly from `var/audit.db`.
  - `mise run audit-verify` → `audit chain verified: <N> records OK`.
- **Optional full verbose suite in Terminal 2 (if not already streaming in the Page 8 SSE panel):**
  ```bash
  mise run test
  ```
- **`[Optional — Live VM Mode]`** Show the populated live audit table right before Q&A:
  ```bash
  sqlite3 var/audit.db 'SELECT seq, boundary, profile, host, decision, reason FROM audit_log;'
  ```

#### Audience Punchline
"AgentBaseline Level 2 proves you don't have to choose between developer velocity and airtight security—you get both, verifiable live in pure Go in seconds."

---

## 5. Demoing Live MicroVMs Side-by-Side (Optional Live Cluster Segment)

Run this 5–8 minute segment **after Page 8** (or weave it between Pages 6 and 8) if you prepared **Track B (`mise run bootstrap`)** on an Apple Silicon `darwin/arm64` Mac.

### Step 1 — Terminal 1: Start Loopback Temporal + Signed `sandboxd`
```bash
mise run dev
```
- **What appears:** Starts standalone Temporal on loopback (`127.0.0.1:7233`, `--namespace agent-baseline`, `var/temporal.db`), then starts signed `./bin/sandboxd`, which reconciles `var/state.db`, verifies strict `policy/egress.cedar`, blocks all loopback/Temporal egress from sandboxes, boots `WARM_POOL_SIZE` (default `2`) readiness-gated microVMs, and listens on task queue `agent-factory-level2`.

### Step 2 — Terminal 2: Trigger Live MicroVM Factory Runs

**Example 1 — Standalone Go rate-limiter service:**
```bash
mise run example-standalone
# If you already ran this ID earlier in the demo, pass a fresh WORKFLOW_ID:
WORKFLOW_ID=run-standalone-$(date +%s) mise run example-standalone
```
Inspect the live workflow and watch Terminal 1 logs show VM claim → `SBX2` exec → immediate VM & CoW disk teardown → parked awaiting `pr-approval`:
```bash
temporal workflow list --namespace agent-baseline
temporal workflow show --namespace agent-baseline -w <workflow-id>
```

**Example 2 — 3-Service Polyglot Pipeline (Go + Bun/TS + Python/`uv`):**
```bash
WORKFLOW_ID=run-poly-$(date +%s) mise run example-polyglot
temporal workflow show --namespace agent-baseline -w <workflow-id>
```

### Step 3 — Approve the Human PR Gate (`pr-approval` Signal)
```bash
temporal workflow signal --namespace agent-baseline -w <workflow-id> -n pr-approval \
  --input '{"approved":true,"approver":"ops@example.com","commit_sha":"demo-sha-001"}'
```
Confirm the workflow closes cleanly:
```bash
temporal workflow show --namespace agent-baseline -w <workflow-id>
```

### Step 4 — Demo Live Two-Gate Policy Governance & Hot Reload

1. *(Optional crowd-pleaser)* Show wildcard `*` profiles are rejected at the CLI boundary:
   ```bash
   mise run policy-govern
   ```
   *(Exits with code 2: `PROFILE must be explicitly provided ...; wildcard '*' is rejected.`)*

2. Start `AdminPolicyGovernanceWorkflow` for an explicit profile (`level2-coding-workers`):
   ```bash
   PROFILE=level2-coding-workers mise run policy-govern
   ```
   Copy the printed `<govern-workflow-id>` (`policy-govern-level2-coding-workers-<timestamp>`).

3. **Gate 1 — Approve the timed baseline expansion window:**
   ```bash
   temporal workflow signal --namespace agent-baseline -w <govern-workflow-id> -n approve-baseline-window \
     --input '{"approved":true,"approver":"ops@example.com"}'
   ```
   *(Opens a lease-scoped, TTL-bounded baseline expansion window for `level2-coding-workers`; note that in `mise.toml` the default `observation_win` is `15m`, after which the lease is immediately revoked before collecting candidates for Gate 2.)*

4. **Gate 2 — Approve selected candidate rules (once candidates are collected):**
   ```bash
   temporal workflow signal --namespace agent-baseline -w <govern-workflow-id> -n policy-selection \
     --input '{"approved_rule_ids":["<id>"],"approver":"ops@example.com"}'
   ```

5. **Validate & hot-reload `policy/egress.cedar` into running `sandboxd` without restarting:**
   ```bash
   mise run policy-validate
   mise run policy-reload
   ```
   *(Sends `SIGHUP` to `sandboxd` → strict schema + mandatory `forbid` guardrail re-check → atomic in-memory policy swap.)*

### Step 5 — Inspect Live Security Artifacts
```bash
mise run audit-verify
mise run policy-synthesize
sqlite3 var/audit.db 'SELECT seq, boundary, profile, host, decision, reason FROM audit_log;'
```

> **Staging / Production mTLS Contrast (mention verbally or show in a snippet):**
> In staging and prod, `.env.local` (or service env) configures fail-closed TLS 1.3 mTLS:
> ```bash
> TEMPORAL_ADDRESS=temporal.prod.internal:7233
> TEMPORAL_NAMESPACE=agent-baseline
> TEMPORAL_REQUIRE_MTLS=true
> TEMPORAL_TLS_CA_PATH=/etc/agentbaseline/temporal-ca.pem
> TEMPORAL_TLS_CERT_PATH=/etc/agentbaseline/temporal-client.pem
> TEMPORAL_TLS_KEY_PATH=/etc/agentbaseline/temporal-client.key
> TEMPORAL_TLS_SERVER_NAME=temporal.prod.internal
> ```
> With `TEMPORAL_REQUIRE_MTLS=true`, `sandboxd` fails closed on missing/invalid/expired client certs and automatically enforces `RequireApprovalIdentity=true` and `RequireSeparateApprover=true` (`approver != initiator`). Meanwhile, in local dev, loopback Temporal (`127.0.0.1:7233`) is unconditionally blocked from sandboxes even during discovery or timed baseline expansion.

---

## 6. Q&A Cheat Sheet

Concise, technically accurate answers to the six toughest audience questions:

1. **Why zero NICs?**
   Without a virtual network interface (`SetNetworkDevicesVirtualMachineConfiguration` is never called), an untrusted guest cannot open raw sockets, ARP spoof, scan the host LAN, hit localhost/IMDS directly, or exfiltrate over UDP/ICMP/DNS. Every byte out must cross a single Apple `VirtioSocketDevice` (`AF_VSOCK` port `8080`) straight into the host MITM proxy, where TLS inspection, Cedar policy, SSRF/DNS-rebinding checks, scoped credential swapping, and token/cost metering are enforced at one choke point.

2. **How is Temporal protected locally vs. prod?**
   - **Local dev (`mise run dev`):** Temporal binds strictly to loopback `127.0.0.1:7233` (`--namespace agent-baseline`, `var/temporal.db`). Guests have no NICs, and the host MITM proxy (`SetBlockedAddrs`), `NewSafeDialer`, port `443` allowlist, and Cedar `forbid-loopback-temporal` rule unconditionally block `127.0.0.1:7233`, `localhost:7233`, `[::1]:7233`, and `TEMPORAL_ADDRESS` from sandboxes—even in discovery or timed baseline expansion windows.
   - **Staging / Production:** Standard TLS 1.3 mTLS certificate-based authorization via `TEMPORAL_REQUIRE_MTLS=true`, `TEMPORAL_TLS_CA_PATH`, `TEMPORAL_TLS_CERT_PATH`, `TEMPORAL_TLS_KEY_PATH`, and `TEMPORAL_TLS_SERVER_NAME`. `BuildTemporalClientOptions` fails closed on missing, corrupt, or expired certs and automatically turns on `RequireApprovalIdentity=true` and `RequireSeparateApprover=true` (`approver != initiator`). (`TEMPORAL_API_KEY` is also supported for Temporal Cloud over TLS.)

3. **Why HMAC + witness file on SQLite instead of just hashes?**
   A plain SHA-256 hash chain catches in-place edits, **but** an attacker with write access to `var/audit.db` can recompute a brand-new self-consistent hash chain from row 1, renumber `seq`, or quietly delete the last N rows (tail truncation). Including `Seq` in the canonical hash detects renumbering, HMAC-SHA256 signing every record with a host key detects forged self-consistent chains, and writing an external HMAC-signed `<db>.witness` file `(seq, hash, sig)` catches tail truncation (`VerifyChainWithTip`).

4. **How does discovery avoid exfiltrating to evil domains?**
   Phase 1 discovery (`policy/baseline_allow_all.cedar`) is **scoped discovery**, never allow-all. It permits HTTPS (`context.tls == true`, port `443`) only to an explicit set of approved endpoints: LLM APIs (`api.openai.com`, `api.anthropic.com`), official registries (`proxy.golang.org`, `sum.golang.org`, `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`), and GitHub HTTPS (`github.com`, `objects.githubusercontent.com`). Every other domain is denied, hard `forbid` guardrails (IMDS, cloud metadata, loopback/Temporal, `DELETE`) and SSRF/DNS-rebinding IP checks remain unconditionally active, and switching to `policy/egress.cedar` restores default-deny unless an admin approves a lease-scoped, TTL-bounded window for a specific non-wildcard profile.

5. **How do credentials stay out of the guest?**
   Real secrets (`REAL_OPENAI_API_KEY`, `REAL_GITHUB_TOKEN`, `REAL_ANTHROPIC_API_KEY`, `HONEYCOMB_API_KEY`) live only on the macOS host and never enter `ExecRequest.Env`. The guest only receives per-run `sbx_dummy_*` placeholders. On approved HTTPS egress, `CredentialBroker` derives `sandboxID` strictly from the hypervisor `VirtioSocketDevice` (`WarmVM.boundID`)—never from a guest-supplied header—verifies the exact expected dummy token (failing closed on mismatch), and swaps in the real header strictly within allowed methods and path prefixes (OpenAI `POST /v1/chat/completions` & `/v1/responses`, GitHub `GET`, Anthropic `POST /v1/messages` via `x-api-key`). Bindings are unbound immediately on teardown.

6. **Does Honeycomb capture prompts?**
   **No.** GenAI spans (`StartGenAISpan` / `FinishGenAISpan`, `OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental`) record metadata—`gen_ai.conversation.id = run_id`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `agentbaseline.cost_micro_usd`, plus trace/span/run/sandbox/policy/audit wide-event fields—and intentionally **never capture prompt or completion message bodies** (`gen_ai.input.messages` / `gen_ai.output.messages`). In addition, `NewRedactingSpanProcessor`, `redactingHandler`, `RedactURLPath`, and `RedactString` scrub `Authorization`, `x-api-key`, `REAL_*`, `sbx_dummy_*`, and secret URL query values to `[REDACTED]`, and `HONEYCOMB_API_KEY` never enters the guest (which receives only `TRACEPARENT`).

---

## 7. Quick Recovery / Troubleshooting

Fast rescues for common live-demo hiccups:

| Issue on Stage | Instant Fix |
|---|---|
| **Wi-Fi / conference network drops** | **Keep going without blinking.** DataStar is vendored locally in `demo/assets/datastar.js`, so `http://127.0.0.1:8765` works 100% offline. All 9 pages, interactive simulators, SSE live buttons (`doctor`, `-race` tests, `policy validate --all`, `audit verify`, tamper demo), Cedar validation, and audit verification execute entirely locally. (Honeycomb telemetry also falls back gracefully to local `TracerProvider` + redacted stdout JSON `slog` when offline/unset.) |
| **`sandboxd` lacks `codesign` / VMs killed immediately on macOS** | Never boot VMs via raw `go run ./cmd/sandboxd` — `Virtualization.framework` requires the entitlement. Re-sign immediately: `mise run build-host` (or `mise run build`), then verify with `mise run doctor`. *(Note: `audit verify`, `policy validate`, and `policy synthesize` CLI subcommands run safely without `codesign`.)* |
| **Workflow ID already used (`WorkflowExecutionAlreadyStarted`)** | `mise run example-standalone` defaults to `run-standalone-001` and `mise run example-polyglot` defaults to `run-poly-001`. Generate a unique ID on the fly: `WORKFLOW_ID=run-standalone-$(date +%s) mise run example-standalone` (or `WORKFLOW_ID=run-poly-$(date +%s) mise run example-polyglot`). |
| **`sandboxd` fails startup with missing VM artifact** | Pivot to **Zero-VM Fast Demo** (`mise run demo` needs no VM images), run dry-run diagnostics with `SANDBOX_SKIP_VM_CHECK=true`, or run `mise run bootstrap` before a future demo. |
| **`no idle VM` during live workflow** | Warm pool is still booting (`WARM_POOL_SIZE`, default `2`). Wait a few seconds and re-trigger, or restart with `WARM_POOL_SIZE=4 mise run dev`. |
| **`mise run policy-govern` exits with code 2** | Wildcard `*` profiles are rejected by design. Always specify a profile explicitly: `PROFILE=level2-coding-workers mise run policy-govern`. |
| **Live agent requests return `enforce_deny`** | Expected in default-deny enforce mode (`policy/egress.cedar`). Trigger `PROFILE=<name> mise run policy-govern` to open an approved baseline window (note: loopback, IMDS, Temporal, and `DELETE` stay blocked unconditionally). |
| **TLS certificate verify error inside live guest** | MITM Root CA was rotated after `rootfs.img` was baked or expired. Rotate and rebake ahead of time: `rm -f var/sandboxes/sandbox-root-ca*.pem && mise run ca-init && mise run rootfs`. |
