# Observability (Honeycomb + OpenTelemetry)

This directory contains the Honeycomb observability design specification for the
AgentBaseline Level 2 `vz/v4` microVM control plane (`cmd/sandboxd`).

> **Design spec notice:** `observability/honeycomb-board.json` is a **design
> specification** describing the board queries, breakdowns, filters, and SLOs
> over emitted telemetry. Its schema and operator names are illustrative and do
> **not** map 1:1 to a machine-importable Honeycomb board export format —
> recreate the queries in the Honeycomb UI or adapt them via the Honeycomb API
> using the column names documented below.

## Required Environment Variables

Configure these host-side environment variables (see `mise.toml` and `.env.local.example`)
to export OpenTelemetry traces and structured logs from `cmd/sandboxd` directly to Honeycomb:

| Variable | Recommended Value | Purpose |
|---|---|---|
| `OTEL_SERVICE_NAME` | `agentbaseline-sandboxd` | Service name resource attribute (`service.name`); Honeycomb routes traces to this service dataset |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `https://api.honeycomb.io` | Base OTLP HTTP endpoint (`/v1/traces` and `/v1/logs` are appended automatically unless signal-specific endpoints are set) |
| `OTEL_EXPORTER_OTLP_HEADERS` | `x-honeycomb-team=<HONEYCOMB_API_KEY>` | OTLP authentication header for Honeycomb (note: `sandboxd` also reads `HONEYCOMB_API_KEY` directly and populates `x-honeycomb-team` if this header is not already set) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` | Wire protocol for Honeycomb OTLP export (`http/protobuf` recommended) |
| `OTEL_SEMCONV_STABILITY_OPT_IN` | `gen_ai_latest_experimental` | Opts into latest OpenTelemetry GenAI semantic conventions (`gen_ai.*`); `internal/telemetry` defaults this automatically if unset |
| `OTEL_TRACES_SAMPLER` | `always_on` | Trace head sampler (`always_on`, `always_off`, `traceidratio`, `parentbased_traceidratio`; pair with `OTEL_TRACES_SAMPLER_ARG` for ratio samplers) |

### Example Configuration

```bash
export OTEL_SERVICE_NAME=agentbaseline-sandboxd
export OTEL_EXPORTER_OTLP_ENDPOINT=https://api.honeycomb.io
export OTEL_EXPORTER_OTLP_HEADERS="x-honeycomb-team=${HONEYCOMB_API_KEY}"
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
export OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental
export OTEL_TRACES_SAMPLER=always_on
```

Optional signal-specific overrides supported by `internal/telemetry/honeycomb.go`:
- `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (default `${OTEL_EXPORTER_OTLP_ENDPOINT}/v1/traces`)
- `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` (default `${OTEL_EXPORTER_OTLP_ENDPOINT}/v1/logs`)
- `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, `OTEL_EXPORTER_OTLP_LOGS_HEADERS`
- `OTEL_TRACES_EXPORTER`, `OTEL_LOGS_EXPORTER` (set to `none` to disable an individual signal)

### Local Development / Stdout-Only Fallback

When neither `HONEYCOMB_API_KEY` nor `OTEL_EXPORTER_OTLP_HEADERS` is configured —
or when `TELEMETRY_STDOUT_ONLY=true` or `OTEL_SDK_DISABLED=true` is set —
`cmd/sandboxd` falls back cleanly to redacted JSON `log/slog` output on stdout
while still maintaining a local `TracerProvider` and W3C `TraceContext`
propagation (`trace_id`, `span_id`, and `TRACEPARENT`).

## Emitted Telemetry & Board Queries

`observability/honeycomb-board.json` defines five queries and one SLO matching
the attributes emitted by `internal/telemetry`, `internal/proxy`, and `internal/pool`:

1. **Egress decisions by mode** (`boundary = network`, breakdowns `policy.decision`, `policy.profile`, `http.host`)
   - Columns: `boundary`, `policy.decision` (`permitted`, `baseline_allow`, `baseline_expand`, `enforce_deny`, `enforce_forbid`, `enforce_no_grant`), `policy.profile`, `http.method`, `http.host`, `http.path`, `run_id`, `sandbox_id`, `trace_id`, `span_id`, `audit.seq`, `audit.hash`.
2. **VM claim latency** (`name = vm_claim`, `P99` / `AVG` `duration_ms`, heatmap/chart)
   - Columns: `name`, `boundary = sandbox`, `run_id`, `sandbox_id`, `policy.profile`, `duration_ms`, `error`.
3. **LLM token & cost burn** (`gen_ai.operation.name = chat`, breakdowns `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.conversation.id`, `SUM` of `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `agentbaseline.cost_micro_usd`)
   - Columns: `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.conversation.id`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `agentbaseline.cost_micro_usd`, `policy.decision`.
4. **Baseline expansion windows** (`policy.decision = baseline_expand`, breakdowns `policy.profile`, `http.host`, `http.method`)
   - Columns: `boundary`, `policy.decision`, `policy.profile`, `http.host`, `http.method`, `run_id`, `sandbox_id`, `audit.seq`.
5. **Policy & identity denials** (`policy.decision in (enforce_deny, enforce_forbid, identity_deny)`)
   - Columns: `boundary` (`network` / `identity`), `policy.decision`, `policy.profile`, `http.host`, `http.method`, `reason`, `run_id`, `sandbox_id`, `audit.seq`.

## Security & Privacy Guarantees

- **Host-only Honeycomb credentials:** `HONEYCOMB_API_KEY` and `OTEL_EXPORTER_OTLP_HEADERS` never enter the microVM. Only W3C `TRACEPARENT` (and optional `TRACESTATE`) is injected into guest commands via `telemetry.InjectTraceEnv`.
- **Secret redaction:** Both `redactingHandler` (slog) and `RedactingSpanProcessor` (OTel spans) scrub `authorization`, `api_key`, `apikey`, `x-api-key`, `secret`, `sbx_dummy*`, `real_*`, and non-count `token` fields to `[REDACTED]`, and redact sensitive query parameters from `http.path`.
- **No prompt/completion capture by default:** GenAI spans intentionally omit `gen_ai.input.messages` and `gen_ai.output.messages` to avoid leaking user PII or proprietary code into traces.
