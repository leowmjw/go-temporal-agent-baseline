// Package telemetry wires OpenTelemetry traces and structured logs to
// Honeycomb over OTLP HTTP/Protobuf, with a stdlib slog fallback, secret
// redaction, and GenAI semantic-convention helpers.
package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
)

// Provider bundles the OTel providers plus the canonical slog handler.
type Provider struct {
	Tracer  *sdktrace.TracerProvider
	Logs    *sdklog.LoggerProvider
	Handler slog.Handler
}

// InitHoneycomb configures OTLP HTTP/Protobuf exporters. When
// HONEYCOMB_API_KEY or OTEL_EXPORTER_OTLP_ENDPOINT are unset it falls back
// to stdout JSON slog only (no remote export).
func InitHoneycomb(ctx context.Context) (*Provider, error) {
	apiKey := os.Getenv("HONEYCOMB_API_KEY")
	endpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
	service := os.Getenv("OTEL_SERVICE_NAME")
	if service == "" {
		service = "agentbaseline-sandboxd"
	}

	jsonHandler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	p := &Provider{Handler: &spanContextHandler{next: redactingHandler{next: jsonHandler}}}

	if apiKey == "" || endpoint == "" {
		slog.Warn("telemetry: HONEYCOMB_API_KEY/OTEL_EXPORTER_OTLP_ENDPOINT unset; exporting structured logs to stdout only")
		return p, nil
	}

	endpoint = strings.TrimSuffix(endpoint, "/")
	headers := map[string]string{"x-honeycomb-team": apiKey}
	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(service)),
		resource.WithHost(),
		resource.WithProcess())
	if err != nil {
		return nil, fmt.Errorf("telemetry: resource: %w", err)
	}

	texp, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(endpoint+"/v1/traces"),
		otlptracehttp.WithHeaders(headers))
	if err != nil {
		return nil, fmt.Errorf("telemetry: trace exporter: %w", err)
	}
	p.Tracer = sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithBatcher(texp),
		sdktrace.WithResource(res))
	otel.SetTracerProvider(p.Tracer)
	otel.SetTextMapPropagator(propagation.TraceContext{})

	lexp, err := otlploghttp.New(ctx,
		otlploghttp.WithEndpointURL(endpoint+"/v1/logs"),
		otlploghttp.WithHeaders(headers))
	if err != nil {
		return nil, fmt.Errorf("telemetry: log exporter: %w", err)
	}
	p.Logs = sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewBatchProcessor(lexp)),
		sdklog.WithResource(res))

	p.Handler = &spanContextHandler{next: otelSlogHandler{
		next:   redactingHandler{next: jsonHandler},
		logger: p.Logs.Logger("agentbaseline/sandboxd"),
	}}
	return p, nil
}

// Shutdown flushes and stops the providers.
func (p *Provider) Shutdown(ctx context.Context) error {
	var err error
	if p.Tracer != nil {
		err = p.Tracer.Shutdown(ctx)
	}
	if p.Logs != nil {
		if e := p.Logs.Shutdown(ctx); err == nil {
			err = e
		}
	}
	return err
}

// --- slog handler chain -------------------------------------------------

// spanContextHandler injects trace_id / span_id into every record.
type spanContextHandler struct{ next slog.Handler }

func (h *spanContextHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}
func (h *spanContextHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return &spanContextHandler{next: h.next.WithAttrs(a)}
}
func (h *spanContextHandler) WithGroup(g string) slog.Handler {
	return &spanContextHandler{next: h.next.WithGroup(g)}
}
func (h *spanContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()))
	}
	return h.next.Handle(ctx, r)
}

// secretKey reports whether an attribute key carries secret material.
// "token" keys are only redacted when they are not *_count usage fields.
func secretKey(k string) bool {
	k = strings.ToLower(k)
	switch {
	case strings.Contains(k, "authorization"),
		strings.Contains(k, "api_key"),
		strings.Contains(k, "apikey"),
		strings.Contains(k, "x-api-key"),
		strings.Contains(k, "secret"),
		strings.Contains(k, "sbx_dummy"),
		strings.HasPrefix(k, "real_"):
		return true
	case strings.Contains(k, "token"):
		return !strings.Contains(k, "count")
	}
	return false
}

// redactingHandler scrubs secret values before forwarding.
type redactingHandler struct{ next slog.Handler }

func (h redactingHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}
func (h redactingHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return redactingHandler{next: h.next.WithAttrs(redactAttrs(a))}
}
func (h redactingHandler) WithGroup(g string) slog.Handler {
	return redactingHandler{next: h.next.WithGroup(g)}
}
func (h redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(redactAttrs([]slog.Attr{a})...)
		return true
	})
	return h.next.Handle(ctx, out)
}

func redactAttrs(attrs []slog.Attr) []slog.Attr {
	for i, a := range attrs {
		if secretKey(a.Key) {
			attrs[i].Value = slog.StringValue("[REDACTED]")
		}
	}
	return attrs
}

// otelSlogHandler forwards redacted records to the OTel LoggerProvider.
type otelSlogHandler struct {
	next   slog.Handler
	logger otellog.Logger
}

func (h otelSlogHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}
func (h otelSlogHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return otelSlogHandler{next: h.next.WithAttrs(a), logger: h.logger}
}
func (h otelSlogHandler) WithGroup(g string) slog.Handler {
	return otelSlogHandler{next: h.next.WithGroup(g), logger: h.logger}
}

var severityForLevel = map[slog.Level]otellog.Severity{
	slog.LevelDebug: otellog.SeverityDebug,
	slog.LevelInfo:  otellog.SeverityInfo,
	slog.LevelWarn:  otellog.SeverityWarn,
	slog.LevelError: otellog.SeverityError,
}

func (h otelSlogHandler) Handle(ctx context.Context, r slog.Record) error {
	var rec otellog.Record
	rec.SetTimestamp(r.Time)
	rec.SetObservedTimestamp(time.Now())
	rec.SetSeverity(severityForLevel[r.Level])
	rec.SetSeverityText(r.Level.String())
	rec.SetBody(attribute.StringValue(r.Message))
	r.Attrs(func(a slog.Attr) bool {
		rec.AddAttributes(otelAttr(a))
		return true
	})
	h.logger.Emit(ctx, rec)
	return h.next.Handle(ctx, r)
}

func otelAttr(a slog.Attr) attribute.KeyValue {
	v := a.Value
	switch v.Kind() {
	case slog.KindString:
		return attribute.String(a.Key, v.String())
	case slog.KindInt64:
		return attribute.Int64(a.Key, v.Int64())
	case slog.KindFloat64:
		return attribute.Float64(a.Key, v.Float64())
	case slog.KindBool:
		return attribute.Bool(a.Key, v.Bool())
	default:
		return attribute.String(a.Key, v.String())
	}
}

// --- GenAI semantic conventions -----------------------------------------

// StartGenAISpan opens a `chat {model}` span for a proxied LLM call.
func StartGenAISpan(ctx context.Context, model, runID string) (context.Context, trace.Span) {
	if model == "" {
		model = "unknown"
	}
	return otel.Tracer("agentbaseline/proxy").Start(ctx, "chat "+model,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("gen_ai.operation.name", "chat"),
			attribute.String("gen_ai.request.model", model),
			attribute.String("gen_ai.conversation.id", runID),
		))
}

// FinishGenAISpan records usage + cost attributes and ends the span.
func FinishGenAISpan(span trace.Span, tokensIn, tokensOut, costMicroUSD int64, decision string, err error) {
	span.SetAttributes(
		attribute.Int64("gen_ai.usage.input_tokens", tokensIn),
		attribute.Int64("gen_ai.usage.output_tokens", tokensOut),
		attribute.Int64("agentbaseline.cost_micro_usd", costMicroUSD),
		attribute.String("policy.decision", decision))
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	span.End()
}

// InjectTraceEnv writes the W3C TRACEPARENT for ctx into an env map so the
// guest task can continue the trace without seeing any credentials.
func InjectTraceEnv(ctx context.Context, env map[string]string) {
	if env == nil {
		return
	}
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return
	}
	env["TRACEPARENT"] = fmt.Sprintf("00-%s-%s-%s",
		sc.TraceID().String(), sc.SpanID().String(), sc.TraceFlags().String())
}

// Transport wraps an http.RoundTripper to keep the hop-count low; it is
// exported for reuse by the MITM proxy upstream dialer.
type Transport struct{ Base http.RoundTripper }
