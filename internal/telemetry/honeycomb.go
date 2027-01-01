// Package telemetry wires OpenTelemetry traces and structured logs to
// Honeycomb over OTLP HTTP/Protobuf (with OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental),
// provides a local TracerProvider + redacted stdout JSON slog fallback for
// local development, enforces secret redaction across logs and spans, and
// supplies GenAI semantic-convention and W3C distributed tracing helpers.
//
// Privacy: GenAI spans intentionally NEVER capture prompt or completion message
// bodies (gen_ai.input.messages / gen_ai.output.messages) by default.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	defaultHoneycombEndpoint = "https://api.honeycomb.io"
	defaultServiceName       = "agentbaseline-sandboxd"
	defaultGenAISemconvOptIn = "gen_ai_latest_experimental"
)

// Provider bundles the OTel TracerProvider, optional OTel LoggerProvider, and
// canonical redacted slog.Handler.
type Provider struct {
	Tracer  *sdktrace.TracerProvider
	Logs    *sdklog.LoggerProvider
	Handler slog.Handler
}

// Flush forces buffered spans and log records to flush to configured exporters.
// Safe to call when either Tracer or Logs is nil.
func (p *Provider) Flush(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var errs []error
	if p.Tracer != nil {
		if err := p.Tracer.ForceFlush(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if p.Logs != nil {
		if err := p.Logs.ForceFlush(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Shutdown flushes and stops the configured Tracer and Logs providers.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var errs []error
	if p.Tracer != nil {
		if err := p.Tracer.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if p.Logs != nil {
		if err := p.Logs.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// InitHoneycomb configures OpenTelemetry tracing and logging for Honeycomb over
// OTLP HTTP/Protobuf. It reads:
//   - HONEYCOMB_API_KEY
//   - OTEL_EXPORTER_OTLP_HEADERS
//   - OTEL_EXPORTER_OTLP_ENDPOINT (default https://api.honeycomb.io)
//   - OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
//   - OTEL_EXPORTER_OTLP_LOGS_ENDPOINT
//   - OTEL_SERVICE_NAME (default agentbaseline-sandboxd)
//   - OTEL_TRACES_SAMPLER (default always_on)
//   - OTEL_TRACES_SAMPLER_ARG
//
// When neither HONEYCOMB_API_KEY nor OTEL_EXPORTER_OTLP_HEADERS is set, or when
// stdout-only telemetry is explicitly configured, InitHoneycomb falls back to
// redacted stdout JSON slog while still installing a lightweight local
// sdktrace.TracerProvider and W3C TraceContext propagator so trace IDs and
// TRACEPARENT propagation work cleanly in local development without network export.
func InitHoneycomb(ctx context.Context) (*Provider, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	// Ensure latest experimental GenAI semantic conventions are opted in by default.
	if strings.TrimSpace(os.Getenv("OTEL_SEMCONV_STABILITY_OPT_IN")) == "" {
		_ = os.Setenv("OTEL_SEMCONV_STABILITY_OPT_IN", defaultGenAISemconvOptIn)
	}

	service := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	if service == "" {
		service = defaultServiceName
	}

	res, err := buildResource(ctx, service)
	if err != nil {
		return nil, fmt.Errorf("telemetry: resource: %w", err)
	}

	jsonHandler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	p := &Provider{
		Handler: &spanContextHandler{next: redactingHandler{next: jsonHandler}},
	}

	// Always install W3C TraceContext propagation so ExtractTraceParent,
	// TraceIDs, and InjectTraceEnv work even in local dev without an API key.
	otel.SetTextMapPropagator(propagation.TraceContext{})

	apiKey := strings.TrimSpace(os.Getenv("HONEYCOMB_API_KEY"))
	baseHeaders := parseOTLPHeaders(os.Getenv("OTEL_EXPORTER_OTLP_HEADERS"))
	traceExtraHeaders := parseOTLPHeaders(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_HEADERS"))
	logExtraHeaders := parseOTLPHeaders(os.Getenv("OTEL_EXPORTER_OTLP_LOGS_HEADERS"))

	exportEnabled := !isStdoutOnlyConfigured() &&
		(apiKey != "" || len(baseHeaders) > 0 || len(traceExtraHeaders) > 0 || len(logExtraHeaders) > 0)

	sampler := samplerFromEnv()
	tracesDisabled := isSignalExportDisabled("OTEL_TRACES_EXPORTER")
	logsDisabled := isSignalExportDisabled("OTEL_LOGS_EXPORTER")

	// Configure TracerProvider: either OTLP HTTP/Protobuf with redacting span
	// processor, or a lightweight local TracerProvider with no network exporter.
	if !exportEnabled || tracesDisabled {
		p.Tracer = sdktrace.NewTracerProvider(
			sdktrace.WithSampler(sampler),
			sdktrace.WithResource(res),
		)
		otel.SetTracerProvider(p.Tracer)
	} else {
		baseEndpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
		tracesEndpoint := resolveOTLPEndpoint(
			strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")),
			baseEndpoint,
			"/v1/traces",
		)
		tracesHeaders := mergeHeaders(baseHeaders, traceExtraHeaders, apiKey)

		traceOpts := []otlptracehttp.Option{
			otlptracehttp.WithEndpointURL(tracesEndpoint),
		}
		if len(tracesHeaders) > 0 {
			traceOpts = append(traceOpts, otlptracehttp.WithHeaders(tracesHeaders))
		}

		texp, err := otlptracehttp.New(ctx, traceOpts...)
		if err != nil {
			return nil, fmt.Errorf("telemetry: trace exporter: %w", err)
		}
		p.Tracer = sdktrace.NewTracerProvider(
			sdktrace.WithSampler(sampler),
			sdktrace.WithSpanProcessor(NewRedactingSpanProcessor(sdktrace.NewBatchSpanProcessor(texp))),
			sdktrace.WithResource(res),
		)
		otel.SetTracerProvider(p.Tracer)
	}

	// Configure LoggerProvider and OTel slog bridge when log export is enabled.
	if exportEnabled && !logsDisabled {
		baseEndpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
		logsEndpoint := resolveOTLPEndpoint(
			strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")),
			baseEndpoint,
			"/v1/logs",
		)
		logsHeaders := mergeHeaders(baseHeaders, logExtraHeaders, apiKey)

		logOpts := []otlploghttp.Option{
			otlploghttp.WithEndpointURL(logsEndpoint),
		}
		if len(logsHeaders) > 0 {
			logOpts = append(logOpts, otlploghttp.WithHeaders(logsHeaders))
		}

		lexp, err := otlploghttp.New(ctx, logOpts...)
		if err != nil {
			_ = p.Tracer.Shutdown(ctx)
			return nil, fmt.Errorf("telemetry: log exporter: %w", err)
		}
		p.Logs = sdklog.NewLoggerProvider(
			sdklog.WithProcessor(sdklog.NewBatchProcessor(lexp)),
			sdklog.WithResource(res),
		)
		p.Handler = &spanContextHandler{
			next: redactingHandler{
				next: otelSlogHandler{
					next:   jsonHandler,
					logger: p.Logs.Logger(service),
				},
			},
		}
	}

	return p, nil
}

func buildResource(ctx context.Context, service string) (*resource.Resource, error) {
	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(service)),
		resource.WithHost(),
		resource.WithProcess(),
	)
	if err != nil {
		// Fall back gracefully to service-only resource if host/process detectors
		// are unavailable in restricted environments.
		return resource.NewSchemaless(semconv.ServiceName(service)), nil
	}
	return res, nil
}

func isStdoutOnlyConfigured() bool {
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED"))); v == "true" || v == "1" {
		return true
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("TELEMETRY_STDOUT_ONLY"))); v == "true" || v == "1" {
		return true
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("TELEMETRY_EXPORTER"))); v == "stdout" || v == "none" {
		return true
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("OTEL_EXPORTER"))); v == "stdout" || v == "none" {
		return true
	}
	return false
}

func isSignalExportDisabled(envKey string) bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(envKey)), "none")
}

func resolveOTLPEndpoint(signalEndpoint, baseEndpoint, signalPath string) string {
	if signalEndpoint != "" {
		return signalEndpoint
	}
	base := strings.TrimRight(baseEndpoint, "/")
	if base == "" {
		base = defaultHoneycombEndpoint
	}
	if strings.HasSuffix(base, signalPath) {
		return base
	}
	return base + signalPath
}

func parseOTLPHeaders(raw string) map[string]string {
	out := map[string]string{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

func mergeHeaders(base, signalSpecific map[string]string, apiKey string) map[string]string {
	merged := make(map[string]string, len(base)+len(signalSpecific)+1)
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range signalSpecific {
		merged[k] = v
	}
	if apiKey != "" {
		setHeaderIfMissing(merged, "x-honeycomb-team", apiKey)
	}
	return merged
}

func setHeaderIfMissing(m map[string]string, key, val string) {
	lowerKey := strings.ToLower(key)
	for existing := range m {
		if strings.ToLower(existing) == lowerKey {
			return
		}
	}
	m[key] = val
}

func samplerFromEnv() sdktrace.Sampler {
	name := strings.ToLower(strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER")))
	argRaw := strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER_ARG"))
	ratio := 1.0
	if argRaw != "" {
		if parsed, err := strconv.ParseFloat(argRaw, 64); err == nil && parsed >= 0 && parsed <= 1 {
			ratio = parsed
		}
	}
	switch name {
	case "", "always_on":
		return sdktrace.AlwaysSample()
	case "always_off":
		return sdktrace.NeverSample()
	case "parentbased_always_on":
		return sdktrace.ParentBased(sdktrace.AlwaysSample())
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample())
	case "traceidratio":
		return sdktrace.TraceIDRatioBased(ratio)
	case "parentbased_traceidratio":
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))
	default:
		return sdktrace.AlwaysSample()
	}
}

// --- slog handler chain -------------------------------------------------

// spanContextHandler injects trace_id / span_id into every log record whenever
// ctx carries a valid OpenTelemetry SpanContext.
type spanContextHandler struct{ next slog.Handler }

func (h *spanContextHandler) Enabled(ctx context.Context, l slog.Level) bool {
	if h.next == nil {
		return true
	}
	return h.next.Enabled(ctx, l)
}

func (h *spanContextHandler) WithAttrs(a []slog.Attr) slog.Handler {
	if h.next == nil {
		return &spanContextHandler{}
	}
	return &spanContextHandler{next: h.next.WithAttrs(a)}
}

func (h *spanContextHandler) WithGroup(g string) slog.Handler {
	if h.next == nil {
		return &spanContextHandler{}
	}
	return &spanContextHandler{next: h.next.WithGroup(g)}
}

func (h *spanContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}
	if h.next == nil {
		return nil
	}
	return h.next.Handle(ctx, r)
}

// --- GenAI semantic conventions -----------------------------------------

// StartGenAISpan opens a `chat {model}` SpanKindClient span following
// OpenTelemetry GenAI semantic conventions (OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental).
//
// Privacy: Prompt and completion message bodies (gen_ai.input.messages /
// gen_ai.output.messages) are intentionally NOT captured by default.
func StartGenAISpan(ctx context.Context, provider, host, model, runID string) (context.Context, trace.Span) {
	if ctx == nil {
		ctx = context.Background()
	}
	if model == "" {
		model = "unknown"
	}
	serverAddr, serverPort := parseServerHostPort(host)
	if provider == "" {
		provider = inferProviderFromHost(serverAddr)
	}

	return otel.Tracer("agentbaseline/proxy").Start(ctx, "chat "+model,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("gen_ai.operation.name", "chat"),
			attribute.String("gen_ai.conversation.id", runID),
			attribute.String("gen_ai.provider.name", provider),
			attribute.String("gen_ai.system", provider),
			attribute.String("gen_ai.request.model", model),
			attribute.String("server.address", serverAddr),
			attribute.Int64("server.port", serverPort),
		),
	)
}

func parseServerHostPort(host string) (string, int64) {
	if host == "" {
		return "", 443
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		portNum, convErr := strconv.ParseInt(p, 10, 64)
		if convErr == nil && portNum > 0 {
			if h == "" {
				h = host
			}
			return h, portNum
		}
	}
	return host, 443
}

func inferProviderFromHost(host string) string {
	h := strings.ToLower(host)
	switch {
	case strings.Contains(h, "openai"):
		return "openai"
	case strings.Contains(h, "anthropic"):
		return "anthropic"
	case strings.Contains(h, "google") || strings.Contains(h, "generativelanguage"):
		return "google"
	default:
		return "unknown"
	}
}

// FinishGenAISpan records GenAI usage, cost, policy decision, and redacted
// error metadata on span, then ends it. Never records prompt or completion bodies.
func FinishGenAISpan(span trace.Span, tokensIn, tokensOut, costMicroUSD int64, decision string, err error) {
	if span == nil {
		return
	}
	defer span.End()

	attrs := []attribute.KeyValue{
		attribute.Int64("gen_ai.usage.input_tokens", tokensIn),
		attribute.Int64("gen_ai.usage.output_tokens", tokensOut),
		attribute.Int64("agentbaseline.cost_micro_usd", costMicroUSD),
		attribute.String("policy.decision", decision),
	}
	if err != nil {
		redacted := RedactError(err)
		attrs = append(attrs,
			attribute.Bool("error", true),
			attribute.String("error.type", RedactString(fmt.Sprintf("%T", err))),
		)
		span.SetAttributes(attrs...)
		span.SetStatus(codes.Error, redacted)
		span.RecordError(errors.New(redacted))
		return
	}
	span.SetAttributes(attrs...)
}

// --- VM claim tracing & wide events --------------------------------------

// StartVMClaimSpan opens an internal "vm_claim" span with run_id, sandbox_id,
// policy.profile, and boundary="sandbox".
func StartVMClaimSpan(ctx context.Context, runID, sandboxID, profile string) (context.Context, trace.Span) {
	if ctx == nil {
		ctx = context.Background()
	}
	return otel.Tracer("agentbaseline/pool").Start(ctx, "vm_claim",
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(
			attribute.String("run_id", runID),
			attribute.String("sandbox_id", sandboxID),
			attribute.String("policy.profile", profile),
			attribute.String("boundary", "sandbox"),
		),
	)
}

// FinishVMClaimSpan records duration_ms and error status on a vm_claim span
// and ends it.
func FinishVMClaimSpan(span trace.Span, durationMS float64, err error) {
	if span == nil {
		return
	}
	defer span.End()

	attrs := []attribute.KeyValue{
		attribute.Float64("duration_ms", durationMS),
		attribute.Bool("error", err != nil),
	}
	if err != nil {
		redacted := RedactError(err)
		attrs = append(attrs, attribute.String("error.type", RedactString(fmt.Sprintf("%T", err))))
		span.SetAttributes(attrs...)
		span.SetStatus(codes.Error, redacted)
		span.RecordError(errors.New(redacted))
		return
	}
	span.SetAttributes(attrs...)
}

// RecordWideEvent emits a single structured Info-level slog wide event.
func RecordWideEvent(ctx context.Context, log *slog.Logger, msg string, attrs ...slog.Attr) {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = slog.Default()
	}
	log.LogAttrs(ctx, slog.LevelInfo, msg, attrs...)
}

// RecordVMClaim starts and finishes a "vm_claim" span on ctx and emits one
// wide structured slog event describing the VM claim lifecycle transition.
func RecordVMClaim(ctx context.Context, log *slog.Logger, runID, sandboxID, profile string, durationMS float64, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = slog.Default()
	}
	spanCtx, span := StartVMClaimSpan(ctx, runID, sandboxID, profile)
	FinishVMClaimSpan(span, durationMS, err)

	attrs := []slog.Attr{
		slog.String("run_id", runID),
		slog.String("sandbox_id", sandboxID),
		slog.String("policy.profile", profile),
		slog.String("boundary", "sandbox"),
		slog.Float64("duration_ms", durationMS),
		slog.Bool("error", err != nil),
	}
	if err != nil {
		attrs = append(attrs,
			slog.String("error.type", fmt.Sprintf("%T", err)),
			slog.String("error.message", RedactError(err)),
		)
	}
	RecordWideEvent(spanCtx, log, "vm_claim", attrs...)
}

// --- W3C Trace Context helpers -------------------------------------------

// TraceIDs extracts valid W3C TraceID and SpanID strings from ctx. Returns
// empty strings when ctx has no valid SpanContext.
func TraceIDs(ctx context.Context) (traceID, spanID string) {
	if ctx == nil {
		return "", ""
	}
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return "", ""
	}
	return sc.TraceID().String(), sc.SpanID().String()
}

// InjectTraceEnv writes W3C TRACEPARENT (and TRACESTATE if present) from ctx
// into env so a guest process can continue the distributed trace without
// receiving any host credentials.
func InjectTraceEnv(ctx context.Context, env map[string]string) {
	if ctx == nil || env == nil {
		return
	}
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	if tp := carrier.Get("traceparent"); tp != "" {
		env["TRACEPARENT"] = tp
	} else {
		env["TRACEPARENT"] = fmt.Sprintf("00-%s-%s-%s",
			sc.TraceID().String(), sc.SpanID().String(), sc.TraceFlags().String())
	}
	if ts := sc.TraceState().String(); ts != "" {
		env["TRACESTATE"] = ts
	}
}
