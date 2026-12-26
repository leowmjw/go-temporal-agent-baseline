# PRD — Secure Software Factory (AgentBaseline Level 2)

## 1. Problem & Objective
Autonomous coding agents executing multi-language builds (`go`, `bun`, `uv`), shell commands, and integration tests risk credential exfiltration, unauthorized network lateral movement, supply-chain poisoning, and runaway LLM spend—while overly rigid static policies slow down onboarding new workloads.

**Objective:** Build a local/shared-service macOS microVM execution runtime that enforces **AgentBaseline Level 2 (Workflow-Orchestrated)** controls across all four architectural boundaries—**Sandbox**, **Network**, **Supply Chain**, and **Identity & Access**—with <10 ms VM claim latency, low-friction **default-allow discovery**, strict **default-deny enforcement**, **approval-gated timed baseline expansion** for enforced workloads, and full OpenTelemetry/Honeycomb observability.

## 2. Target Architecture & Boundaries

| Boundary | Requirement | Enforcement Mechanism |
| :--- | :--- | :--- |
| **1. Sandbox** | Ephemeral, disposable compute per workflow run/service with zero host filesystem or L2/L3 network access. | `Code-Hex/vz/v4` Linux microVM without NICs; APFS `clonefile` CoW disk wiped on teardown. |
| **2. Network** | Low-friction default-allow discovery; strict default-deny enforcement; approval-gated timed baseline expansion for enforced workloads. | Loopback `127.0.0.1:8080` → `AF_VSOCK:8080` bridge into host TLS `CONNECT` MITM proxy (`baseline_allow_all.cedar` vs. `egress.cedar`) with `SIGHUP` hot-reload. |
| **3. Supply Chain & Model Gateway** | Restrict package registries (`proxy.golang.org`, `registry.npmjs.org`, `pypi.org`), git remotes, LLM models, and per-run token/cost spend. | Payload/URL inspection in MITM proxy + per-service Cedar profiles + real-time SSE/JSON token/cost metering. |
| **4. Identity & Access** | Time-bounded task delegation; zero real secrets inside guest; human approval before high-impact merges and baseline expansions. | Host-side dummy-to-real token swap bound to `VirtioSocketDevice`; Temporal `pr-approval`, `approve-baseline-window`, and `policy-selection` signal gates. |

## 3. Functional Requirements
- **FR-1 Warm MicroVM Pool:** Pre-boot `N` idle Linux ARM64 microVMs on APFS CoW clones. Claim an idle VM for a `run_id` in <10 ms; replenish asynchronously.
- **FR-2 Polyglot Guest Vsock Agent:** Static Linux ARM64 PID 1 daemon (`guest-agent`) bridging TCP `127.0.0.1:8080` to host vsock `8080` and executing host `ExecRequest` commands (`go`, `bun`, `uv`) received on vsock `9000`.
- **FR-3 MITM Credential & Hot-Reloadable Policy Proxy:** Terminate TLS via an ephemeral ECDSA Root CA trusted by the guest image, force `HTTP/1.1` ALPN, evaluate Cedar policies via atomic `PolicyRuntime`, verify/swap dummy tokens, and reload policies live on `SIGHUP`.
- **FR-4 Two-Phase Policy Lifecycle & Approval-Gated Expansion:**
  - **Discovery (`baseline_allow_all.cedar`):** Default-allow outbound calls (minus explicit `forbid` guardrails) while logging all observations (`baseline_allow`) to SQLite.
  - **Enforce (`egress.cedar`):** Default-deny all unpermitted calls (`enforce_deny`).
  - **Timed Expansion (`AdminPolicyGovernanceWorkflow`):** Require admin approval (`approve-baseline-window` signal) before granting a per-profile TTL window (`baseline_expand`) on an enforced workload, automatically revoke on expiry/defer, expose candidate rules via `pending-candidates` query, and promote operator-selected rules (`policy-selection` signal) per-workload or globally (`SandboxGroup::"all-workers"`).
- **FR-5 Token & Cost Metering:** Parse OpenAI/Anthropic JSON and SSE (`data:`) `usage` frames in flight; block further requests if `TokenBudget` or `CostMicroLimit` is exceeded.
- **FR-6 Durable Level 2 Workflows & Reference Examples:**
  - Single-service workflow (`SoftwareFactoryLevel2Workflow`) + standalone Go example (`examples/01-standalone-service`).
  - Multi-service workflow (`PolyglotFactoryWorkflow`) + 3-service Go + TypeScript/Bun + Python/`uv` PEP 723 pipeline (`examples/02-polyglot-3-services`) with per-service least-privilege Cedar profiles and an offline integration sandbox.
- **FR-7 Tamper-Evident Audit Ledger & Doctor Diagnostics:** Persist every boundary decision and token delta to SQLite (`WAL` mode) with a SHA-256 hash chain (`prev_hash` → `hash`), verify via `sandboxd audit verify`, and validate host prerequisites via `mise run doctor`.
- **FR-8 Honeycomb Wide-Event & GenAI Observability:** Emit wide structured `log/slog` events and 100%-sampled (`AlwaysSample`) OTLP HTTP/Protobuf traces/logs to Honeycomb using OpenTelemetry GenAI semantic conventions, propagating `TRACEPARENT` into guest tasks without exposing `HONEYCOMB_API_KEY`.

## 4. Non-Goals (Out of Scope for Level 2)
- Level 3 autonomous task decomposition / sub-agent spawning by an orchestrator agent.
- Multi-node Linux Firecracker/KVM scheduling (macOS Apple Silicon `VZ` only).
- Raw TCP/UDP non-HTTP egress from inside the guest.

## 5. Acceptance Criteria
1. `mise run doctor` verifies host architecture, CLI tools, `mkfs.ext4`, entitlements, VM images, and Cedar schema validity for both `baseline_allow_all.cedar` and `egress.cedar`.
2. Guest VM has no `eth0` interface (`ip addr` shows only `lo`) and cannot reach external IPs directly.
3. Initial discovery runs under `baseline_allow_all.cedar` succeed without friction while recording every endpoint/model/package into SQLite, and `AdminPolicyGovernanceWorkflow` promotes selected rules into default-deny `egress.cedar`.
4. Enforced workloads block unpermitted egress (`403`) unless an operator approves a timed baseline expansion window (`approve-baseline-window`), which automatically reverts to default-deny upon TTL expiry.
5. Explicit `forbid` rules (e.g., `169.254.169.254`, `DELETE`) block even during discovery and timed baseline expansion windows.
6. `mise run test` passes 100% of standalone, polyglot, admin policy governance, baseliner, and SQLite hash-chain tamper tests without macOS hypervisor entitlements.
7. `mise run audit-verify` exits `0` on valid logs and exits `1` if any column in `audit_log` is modified.
8. Every MITM proxy call, Cedar policy decision, VM admission/teardown, and LLM token delta emits a wide structured event to Honeycomb with correlated `trace_id`/`span_id`, GenAI attributes, and redacted secret headers.

