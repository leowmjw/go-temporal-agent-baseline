package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	commonpb "go.temporal.io/api/common/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/interceptor"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

// inMemoryLogExporter captures exported sdklog.Records for assertions.
type inMemoryLogExporter struct {
	mu       sync.Mutex
	records  []sdklog.Record
	flushed  int
	shutdown bool
}

func (e *inMemoryLogExporter) Export(_ context.Context, records []sdklog.Record) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range records {
		e.records = append(e.records, r.Clone())
	}
	return nil
}

func (e *inMemoryLogExporter) Shutdown(_ context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.shutdown = true
	return nil
}

func (e *inMemoryLogExporter) ForceFlush(_ context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.flushed++
	return nil
}

func (e *inMemoryLogExporter) Records() []sdklog.Record {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]sdklog.Record, len(e.records))
	copy(out, e.records)
	return out
}

func collectRecordAttrs(r sdklog.Record) map[string]attribute.Value {
	m := make(map[string]attribute.Value)
	r.WalkAttributes(func(kv attribute.KeyValue) bool {
		m[string(kv.Key)] = kv.Value
		return true
	})
	return m
}

func collectSpanAttrs(stub tracetest.SpanStub) map[string]attribute.Value {
	m := make(map[string]attribute.Value, len(stub.Attributes))
	for _, kv := range stub.Attributes {
		m[string(kv.Key)] = kv.Value
	}
	return m
}

func TestSecretKey(t *testing.T) {
	secretTrue := []string{
		"authorization",
		"Authorization",
		"proxy_authorization",
		"proxy-authorization",
		"api_key",
		"apikey",
		"x-api-key",
		"x_api_key",
		"secret",
		"password",
		"passwd",
		"private_key",
		"credential",
		"sbx_dummy",
		"sbx_dummy_oai_x",
		"real_",
		"real_openai_api_key",
		"REAL_OPENAI_API_KEY",
		"access_token",
		"auth_token",
		"bearer_token",
		"dummy_token",
		"session_token",
		"honeycomb_api_key",
	}
	for _, k := range secretTrue {
		if !SecretKey(k) {
			t.Errorf("SecretKey(%q) = false, want true", k)
		}
	}

	secretFalse := []string{
		"",
		"tokens_in",
		"tokens_out",
		"token_budget",
		"token_limit",
		"tokens_spent",
		"token_count",
		"gen_ai.usage.input_tokens",
		"gen_ai.usage.output_tokens",
		"agentbaseline.cost_micro_usd",
		"policy.decision",
		"policy.profile",
		"run_id",
		"sandbox_id",
		"trace_id",
		"span_id",
		"http.path",
		"gen_ai.request.model",
	}
	for _, k := range secretFalse {
		if SecretKey(k) {
			t.Errorf("SecretKey(%q) = true, want false", k)
		}
	}
}

func TestRedactStringAndError(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		contains []string
		excludes []string
	}{
		{
			name:     "bearer openai key",
			input:    "Authorization: Bearer sk-real-1234567890",
			contains: []string{"Bearer [REDACTED]"},
			excludes: []string{"sk-real-1234567890"},
		},
		{
			name:     "anthropic key",
			input:    "upstream rejected sk-ant-api03-abcdef12345678",
			contains: []string{"[REDACTED]"},
			excludes: []string{"sk-ant-api03-abcdef12345678"},
		},
		{
			name:     "github classic and fine-grained tokens",
			input:    "ghp_1234567890abcdef1234 and github_pat_11ABCDEFG_1234567890",
			contains: []string{"[REDACTED]"},
			excludes: []string{"ghp_1234567890abcdef1234", "github_pat_11ABCDEFG_1234567890"},
		},
		{
			name:     "sandbox dummy token",
			input:    "guest presented sbx_dummy_oai_deadbeef1234",
			contains: []string{"[REDACTED]"},
			excludes: []string{"sbx_dummy_oai_deadbeef1234"},
		},
		{
			name:     "honeycomb header",
			input:    "x-honeycomb-team=hcik_secret_key_123,other=ok",
			contains: []string{"x-honeycomb-team=[REDACTED]", "other=ok"},
			excludes: []string{"hcik_secret_key_123"},
		},
		{
			name:     "url query params",
			input:    "https://api.example.com/v1?api_key=s1&token=t2&access_token=a3&key=k4&secret=sc5&sig=sg6&password=p7&safe=yes",
			contains: []string{"safe=yes", "api_key=[REDACTED]", "token=[REDACTED]"},
			excludes: []string{"=s1", "=t2", "=a3", "=k4", "=sc5", "=sg6", "=p7"},
		},
		{
			name:     "preserves usage metrics",
			input:    "tokens_in=120 tokens_out=340 token_budget=1000",
			contains: []string{"tokens_in=120 tokens_out=340 token_budget=1000"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactString(tc.input)
			for _, want := range tc.contains {
				if !strings.Contains(got, want) {
					t.Errorf("RedactString(%q) = %q, missing %q", tc.input, got, want)
				}
			}
			for _, bad := range tc.excludes {
				if strings.Contains(got, bad) {
					t.Errorf("RedactString(%q) = %q, leaked %q", tc.input, got, bad)
				}
			}
		})
	}

	if got := RedactError(nil); got != "" {
		t.Errorf("RedactError(nil) = %q, want empty", got)
	}
	err := errors.New("auth failed with Bearer sk-real-1234567890")
	gotErr := RedactError(err)
	if strings.Contains(gotErr, "sk-real-1234567890") || !strings.Contains(gotErr, "[REDACTED]") {
		t.Errorf("RedactError() = %q, expected redacted error", gotErr)
	}
}

func TestRedactURLPath(t *testing.T) {
	got := RedactURLPath("/v1/chat?api_key=secret123&foo=bar&token=tok999&access_token=at1&key=k1&secret=s1&sig=sg1&password=p1")
	if strings.Contains(got, "secret123") || strings.Contains(got, "tok999") || strings.Contains(got, "password=p1") {
		t.Fatalf("RedactURLPath leaked secret: %q", got)
	}
	if !strings.Contains(got, "foo=bar") {
		t.Fatalf("RedactURLPath dropped non-secret query param: %q", got)
	}
	if !strings.Contains(got, "api_key=[REDACTED]") || !strings.Contains(got, "token=[REDACTED]") {
		t.Fatalf("RedactURLPath missing [REDACTED] placeholder: %q", got)
	}

	// Malformed URL path falls back gracefully without panicking.
	malformed := RedactURLPath("/v1/%zz?api_key=secret123&foo=bar")
	if strings.Contains(malformed, "secret123") || !strings.Contains(malformed, "foo=bar") {
		t.Fatalf("RedactURLPath malformed fallback = %q", malformed)
	}
}

func TestRedactAttrAndRedactingHandler(t *testing.T) {
	var buf bytes.Buffer
	jsonHandler := slog.NewJSONHandler(&buf, nil)
	logger := slog.New(redactingHandler{next: jsonHandler})

	logger.Info("proxy call",
		"tokens_in", 42,
		"tokens_out", 99,
		"token_budget", 500,
		"authorization", "Bearer sk-real-1234567890",
		"http.path", "/v1/models?api_key=secret123&foo=bar",
		"detail", "failed with Bearer sk-real-1234567890",
		"err", errors.New("upstream sk-real-1234567890 denied"),
		slog.Group("headers",
			slog.String("x-api-key", "my-secret-api-key"),
			slog.String("x-custom", "Bearer sk-real-1234567890"),
		),
		slog.Group("usage",
			slog.Int64("gen_ai.usage.input_tokens", 15),
			slog.Int64("gen_ai.usage.output_tokens", 25),
		),
	)

	out := buf.String()
	for _, leaked := range []string{"sk-real-1234567890", "secret123", "my-secret-api-key"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("redactingHandler leaked %q in %s", leaked, out)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON log: %v\nraw: %s", err, out)
	}
	if decoded["tokens_in"] != float64(42) || decoded["tokens_out"] != float64(99) || decoded["token_budget"] != float64(500) {
		t.Fatalf("usage token fields were wrongly modified: %v", decoded)
	}
	if decoded["authorization"] != "[REDACTED]" {
		t.Fatalf("authorization = %v, want [REDACTED]", decoded["authorization"])
	}
	if decoded["http.path"] != "/v1/models?api_key=[REDACTED]&foo=bar" {
		t.Fatalf("http.path = %v, want redacted query", decoded["http.path"])
	}
	headers, ok := decoded["headers"].(map[string]any)
	if !ok || headers["x-api-key"] != "[REDACTED]" || headers["x-custom"] != "Bearer [REDACTED]" {
		t.Fatalf("nested slog.Group not recursively redacted: %v", decoded["headers"])
	}
	usage, ok := decoded["usage"].(map[string]any)
	if !ok || usage["gen_ai.usage.input_tokens"] != float64(15) || usage["gen_ai.usage.output_tokens"] != float64(25) {
		t.Fatalf("nested usage group modified unexpectedly: %v", decoded["usage"])
	}
}

func TestRedactingHandlerWithAttrsAndWithGroupPrefixes(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(redactingHandler{next: slog.NewJSONHandler(&buf, nil)}).
		With("run_id", "r1").
		With("api_key", "secret123").
		WithGroup("http").
		With("path", "/v1?api_key=secret123&foo=bar").
		With("note", "Bearer sk-real-1234567890")

	logger.Info("request complete", "path", "/items?token=tok777&limit=5")

	out := buf.String()
	for _, leaked := range []string{"secret123", "sk-real-1234567890", "tok777"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("WithAttrs/WithGroup leaked %q in %s", leaked, out)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if decoded["run_id"] != "r1" || decoded["api_key"] != "[REDACTED]" {
		t.Fatalf("unexpected top-level attrs: %v", decoded)
	}
	httpGroup, ok := decoded["http"].(map[string]any)
	if !ok {
		t.Fatalf("missing http group: %v", decoded)
	}
	if httpGroup["path"] != "/items?token=[REDACTED]&limit=5" {
		t.Fatalf("http.path = %v, want /items?token=[REDACTED]&limit=5", httpGroup["path"])
	}
	if httpGroup["note"] != "Bearer [REDACTED]" {
		t.Fatalf("http.note = %v, want Bearer [REDACTED]", httpGroup["note"])
	}

	// Verify WithGroup("secret") redacts child values while keeping trace_id safe.
	buf.Reset()
	secretGroupLogger := slog.New(redactingHandler{next: slog.NewJSONHandler(&buf, nil)}).
		WithGroup("secret").
		With("raw", "topsecretvalue")
	secretGroupLogger.Info("ok")
	if strings.Contains(buf.String(), "topsecretvalue") {
		t.Fatalf("secret group prefix leaked value: %s", buf.String())
	}
}

func TestOTelSlogHandlerPreservesWithAttrsAndGroups(t *testing.T) {
	exp := &inMemoryLogExporter{}
	lp := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewSimpleProcessor(exp)),
	)
	defer func() { _ = lp.Shutdown(context.Background()) }()

	// Also attach a valid span context to verify TraceID/SpanID propagation.
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	_, span := tp.Tracer("test").Start(context.Background(), "op")
	defer span.End()

	h := otelSlogHandler{
		next:   slog.NewJSONHandler(&bytes.Buffer{}, nil),
		logger: lp.Logger("test-svc"),
	}

	logger := slog.New(h).
		With("run_id", "r1").
		WithGroup("http").
		With("method", "POST").
		WithGroup("res").
		With("status", 200)

	spanCtx := trace.ContextWithSpanContext(context.Background(), span.SpanContext())
	logger.InfoContext(spanCtx, "wide event",
		"tokens_in", 10,
		slog.Group("extra", slog.String("region", "us-east")),
	)

	records := exp.Records()
	if len(records) != 1 {
		t.Fatalf("got %d exported log records, want 1", len(records))
	}
	rec := records[0]
	if rec.Body().AsString() != "wide event" {
		t.Errorf("record body = %q, want %q", rec.Body().AsString(), "wide event")
	}
	if rec.Severity() != otellog.SeverityInfo {
		t.Errorf("record severity = %v, want Info", rec.Severity())
	}
	if rec.TraceID() != span.SpanContext().TraceID() || rec.SpanID() != span.SpanContext().SpanID() {
		t.Errorf("record trace correlation = (%s, %s), want (%s, %s)",
			rec.TraceID(), rec.SpanID(), span.SpanContext().TraceID(), span.SpanContext().SpanID())
	}

	attrs := collectRecordAttrs(rec)
	wantStrings := map[string]string{
		"run_id":                "r1",
		"http.method":           "POST",
		"http.res.extra.region": "us-east",
	}
	for k, want := range wantStrings {
		got, ok := attrs[k]
		if !ok || got.AsString() != want {
			t.Errorf("otel record attr %q = %v (present=%v), want %q (all=%v)", k, got, ok, want, attrs)
		}
	}
	if got, ok := attrs["http.res.status"]; !ok || got.AsInt64() != 200 {
		t.Errorf("http.res.status = %v (present=%v), want 200", got, ok)
	}
	if got, ok := attrs["http.res.tokens_in"]; !ok || got.AsInt64() != 10 {
		t.Errorf("http.res.tokens_in = %v (present=%v), want 10", got, ok)
	}
}

func TestRedactingSpanProcessorRedactsGenAISpanAndAttributes(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(NewRedactingSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp))),
	)
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	_, span := StartGenAISpan(context.Background(), "openai", "api.openai.com", "gpt-4o", "run-42")
	span.SetAttributes(
		attribute.String("authorization", "Bearer sk-real-1234567890"),
		attribute.String("http.path", "/v1/chat?api_key=secret123&foo=bar"),
		attribute.Int64("gen_ai.usage.input_tokens", 123),
	)
	FinishGenAISpan(span, 123, 456, 789, "permitted", errors.New("401 unauthorized Bearer sk-real-1234567890"))

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	got := spans[0]

	attrs := collectSpanAttrs(got)
	if attrs["authorization"].AsString() != "[REDACTED]" {
		t.Errorf("authorization attr = %q, want [REDACTED]", attrs["authorization"].AsString())
	}
	if strings.Contains(attrs["http.path"].AsString(), "secret123") || !strings.Contains(attrs["http.path"].AsString(), "foo=bar") {
		t.Errorf("http.path attr = %q", attrs["http.path"].AsString())
	}
	if strings.Contains(got.Status.Description, "sk-real-1234567890") || !strings.Contains(got.Status.Description, "[REDACTED]") {
		t.Errorf("span status description = %q, want redacted", got.Status.Description)
	}
	for _, ev := range got.Events {
		for _, kv := range ev.Attributes {
			if strings.Contains(kv.Value.AsString(), "sk-real-1234567890") {
				t.Errorf("span event attr %q leaked secret: %q", kv.Key, kv.Value.AsString())
			}
		}
	}
	if attrs["gen_ai.usage.input_tokens"].AsInt64() != 123 {
		t.Errorf("gen_ai.usage.input_tokens = %d, want 123 (must not be redacted)", attrs["gen_ai.usage.input_tokens"].AsInt64())
	}
}

func TestGenAISpanAttributesAndPrivacy(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp)),
	)
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	// Success path.
	_, okSpan := StartGenAISpan(context.Background(), "openai", "api.openai.com", "gpt-4.1", "run-1")
	FinishGenAISpan(okSpan, 200, 80, 1500, "permitted", nil)

	// Error path.
	_, errSpan := StartGenAISpan(context.Background(), "anthropic", "api.anthropic.com", "claude-sonnet-4", "run-2")
	FinishGenAISpan(errSpan, 0, 0, 0, "baseline_allow", errors.New("timeout Bearer sk-ant-secret12345678"))

	spans := exp.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("got %d spans, want 2", len(spans))
	}

	okStub, errStub := spans[0], spans[1]
	if okStub.Name != "chat gpt-4.1" || okStub.SpanKind != trace.SpanKindClient {
		t.Errorf("ok span name/kind = (%q, %v), want (chat gpt-4.1, Client)", okStub.Name, okStub.SpanKind)
	}
	okAttrs := collectSpanAttrs(okStub)
	if okAttrs["gen_ai.operation.name"].AsString() != "chat" ||
		okAttrs["gen_ai.conversation.id"].AsString() != "run-1" ||
		okAttrs["gen_ai.provider.name"].AsString() != "openai" ||
		okAttrs["gen_ai.system"].AsString() != "openai" ||
		okAttrs["gen_ai.request.model"].AsString() != "gpt-4.1" ||
		okAttrs["server.address"].AsString() != "api.openai.com" ||
		okAttrs["server.port"].AsInt64() != 443 ||
		okAttrs["gen_ai.usage.input_tokens"].AsInt64() != 200 ||
		okAttrs["gen_ai.usage.output_tokens"].AsInt64() != 80 ||
		okAttrs["agentbaseline.cost_micro_usd"].AsInt64() != 1500 ||
		okAttrs["policy.decision"].AsString() != "permitted" {
		t.Errorf("missing or incorrect GenAI attributes on ok span: %v", okAttrs)
	}
	// Privacy check: never capture prompt or completion message bodies.
	for _, forbidden := range []string{"gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.system_instructions"} {
		if _, exists := okAttrs[forbidden]; exists {
			t.Errorf("forbidden message attribute %q was captured on GenAI span", forbidden)
		}
	}

	if errStub.Status.Code != codes.Error {
		t.Errorf("err span status code = %v, want Error", errStub.Status.Code)
	}
	errAttrs := collectSpanAttrs(errStub)
	if !errAttrs["error"].AsBool() {
		t.Errorf("err span error = %v, want true", errAttrs["error"])
	}
	if !strings.Contains(errAttrs["error.type"].AsString(), "errorString") {
		t.Errorf("err span error.type = %q, want error type", errAttrs["error.type"].AsString())
	}
	if errAttrs["gen_ai.provider.name"].AsString() != "anthropic" || errAttrs["server.address"].AsString() != "api.anthropic.com" {
		t.Errorf("err span provider/server = (%q, %q)", errAttrs["gen_ai.provider.name"].AsString(), errAttrs["server.address"].AsString())
	}
}

func TestInitHoneycombWithoutAPIKeyStillPropagatesTraceContext(t *testing.T) {
	t.Setenv("HONEYCOMB_API_KEY", "")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")
	t.Setenv("OTEL_SDK_DISABLED", "")
	t.Setenv("TELEMETRY_STDOUT_ONLY", "")
	t.Setenv("TELEMETRY_EXPORTER", "")
	t.Setenv("OTEL_TRACES_EXPORTER", "")
	t.Setenv("OTEL_LOGS_EXPORTER", "")
	t.Setenv("OTEL_TRACES_SAMPLER", "")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "")
	t.Setenv("OTEL_SEMCONV_STABILITY_OPT_IN", "")

	ctx := context.Background()
	p, err := InitHoneycomb(ctx)
	if err != nil {
		t.Fatalf("InitHoneycomb() error = %v", err)
	}
	defer func() { _ = p.Shutdown(context.Background()) }()

	if p.Tracer == nil {
		t.Fatalf("expected local TracerProvider even without HONEYCOMB_API_KEY")
	}
	if p.Logs != nil {
		t.Fatalf("expected nil Logs provider in stdout-only fallback, got %v", p.Logs)
	}
	if p.Handler == nil {
		t.Fatalf("expected non-nil slog.Handler")
	}
	if got := strings.TrimSpace(os.Getenv("OTEL_SEMCONV_STABILITY_OPT_IN")); got != "gen_ai_latest_experimental" {
		t.Errorf("OTEL_SEMCONV_STABILITY_OPT_IN = %q, want gen_ai_latest_experimental", got)
	}

	_, span := otel.Tracer("local-dev").Start(ctx, "local-op")
	defer span.End()
	spanCtx := trace.ContextWithSpanContext(ctx, span.SpanContext())

	if !trace.SpanContextFromContext(spanCtx).IsValid() {
		t.Fatalf("expected valid SpanContext in local dev without HONEYCOMB_API_KEY")
	}
	tid, sid := TraceIDs(spanCtx)
	if len(tid) != 32 || len(sid) != 16 {
		t.Fatalf("TraceIDs() = (%q, %q), want 32-hex traceID and 16-hex spanID", tid, sid)
	}

	env := map[string]string{}
	InjectTraceEnv(spanCtx, env)
	tpVal := env["TRACEPARENT"]
	if !strings.HasPrefix(tpVal, "00-"+tid+"-"+sid+"-") {
		t.Fatalf("InjectTraceEnv TRACEPARENT = %q, want prefix 00-%s-%s-", tpVal, tid, sid)
	}

	// Verify slog handler injects trace_id and span_id into stdout JSON.
	var buf bytes.Buffer
	localLog := slog.New(&spanContextHandler{next: redactingHandler{next: slog.NewJSONHandler(&buf, nil)}})
	localLog.InfoContext(spanCtx, "hello local", "api_key", "should-hide")
	if strings.Contains(buf.String(), "should-hide") {
		t.Fatalf("log leaked secret: %s", buf.String())
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("invalid JSON log: %v", err)
	}
	if m["trace_id"] != tid || m["span_id"] != sid {
		t.Fatalf("log trace_id/span_id = (%v, %v), want (%s, %s)", m["trace_id"], m["span_id"], tid, sid)
	}

	// Flush should succeed cleanly even with Logs == nil.
	if err := p.Flush(context.Background()); err != nil {
		t.Fatalf("Provider.Flush() error = %v", err)
	}
}

func TestInitHoneycombStdoutOnlyOverrideAndSamplers(t *testing.T) {
	// Explicit stdout-only overrides HONEYCOMB_API_KEY so no network calls occur.
	t.Setenv("HONEYCOMB_API_KEY", "should-not-export")
	t.Setenv("OTEL_SDK_DISABLED", "true")
	t.Setenv("OTEL_TRACES_SAMPLER", "always_off")

	p, err := InitHoneycomb(context.Background())
	if err != nil {
		t.Fatalf("InitHoneycomb(stdout-only) error = %v", err)
	}
	defer func() { _ = p.Shutdown(context.Background()) }()
	if p.Logs != nil {
		t.Fatalf("expected nil Logs when OTEL_SDK_DISABLED=true")
	}
	_, span := otel.Tracer("disabled").Start(context.Background(), "op")
	// Even with always_off (NeverSample), OTel SDK still produces valid TraceID/SpanID.
	if !span.SpanContext().IsValid() || span.SpanContext().IsSampled() {
		t.Fatalf("expected valid unsampled span with always_off, got valid=%v sampled=%v",
			span.SpanContext().IsValid(), span.SpanContext().IsSampled())
	}
	span.End()

	// Verify samplerFromEnv directly across supported modes.
	t.Setenv("OTEL_TRACES_SAMPLER", "traceidratio")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.0")
	if s := samplerFromEnv(); s.Description() != "TraceIDRatioBased{0}" {
		t.Errorf("traceidratio 0.0 description = %q", s.Description())
	}
	t.Setenv("OTEL_TRACES_SAMPLER", "parentbased_traceidratio")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.5")
	if s := samplerFromEnv(); !strings.Contains(s.Description(), "ParentBased") {
		t.Errorf("parentbased_traceidratio description = %q", s.Description())
	}
	t.Setenv("OTEL_TRACES_SAMPLER", "always_off")
	if s := samplerFromEnv(); s.Description() != "AlwaysOffSampler" {
		t.Errorf("always_off description = %q", s.Description())
	}
}

func TestInitHoneycombOTLPHeadersAndSignalEndpoints(t *testing.T) {
	var mu sync.Mutex
	var traceHeader, logHeader, tracePath, logPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/custom/traces":
			tracePath = r.URL.Path
			traceHeader = r.Header.Get("x-honeycomb-team")
		case "/custom/logs":
			logPath = r.URL.Path
			logHeader = r.Header.Get("x-honeycomb-team")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("HONEYCOMB_API_KEY", "")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-honeycomb-team=hc_team_from_env")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", srv.URL+"/custom/traces")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", srv.URL+"/custom/logs")
	t.Setenv("OTEL_SDK_DISABLED", "")
	t.Setenv("TELEMETRY_STDOUT_ONLY", "")
	t.Setenv("TELEMETRY_EXPORTER", "")
	t.Setenv("OTEL_TRACES_EXPORTER", "")
	t.Setenv("OTEL_LOGS_EXPORTER", "")

	p, err := InitHoneycomb(context.Background())
	if err != nil {
		t.Fatalf("InitHoneycomb() error = %v", err)
	}
	if p.Tracer == nil || p.Logs == nil {
		t.Fatalf("expected both Tracer and Logs providers, got (%v, %v)", p.Tracer, p.Logs)
	}

	_, span := StartGenAISpan(context.Background(), "openai", "api.openai.com", "gpt-4o", "run-otlp")
	spanCtx := trace.ContextWithSpanContext(context.Background(), span.SpanContext())
	slog.New(p.Handler).InfoContext(spanCtx, "otlp wide event", "run_id", "run-otlp")
	FinishGenAISpan(span, 10, 20, 30, "permitted", nil)

	if err := p.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if tracePath != "/custom/traces" || traceHeader != "hc_team_from_env" {
		t.Errorf("trace export got path=%q header=%q, want (/custom/traces, hc_team_from_env)", tracePath, traceHeader)
	}
	if logPath != "/custom/logs" || logHeader != "hc_team_from_env" {
		t.Errorf("log export got path=%q header=%q, want (/custom/logs, hc_team_from_env)", logPath, logHeader)
	}
}

func TestExtractTraceParentAndTraceStateEnv(t *testing.T) {
	const validTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	ctx := ExtractTraceParent(context.Background(), validTP)
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		t.Fatalf("ExtractTraceParent produced invalid SpanContext")
	}
	if sc.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" || sc.SpanID().String() != "00f067aa0ba902b7" {
		t.Errorf("extracted IDs = (%s, %s), want (4bf92f3577b34da6a3ce929d0e0e4736, 00f067aa0ba902b7)",
			sc.TraceID().String(), sc.SpanID().String())
	}
	if !sc.IsSampled() || !sc.IsRemote() {
		t.Errorf("expected remote sampled SpanContext, got remote=%v sampled=%v", sc.IsRemote(), sc.IsSampled())
	}

	// Invalid or empty traceparent leaves context clean.
	invalidCtx := ExtractTraceParent(context.Background(), "not-valid")
	if trace.SpanContextFromContext(invalidCtx).IsValid() {
		t.Errorf("expected invalid SpanContext for malformed traceparent")
	}

	// InjectTraceEnv includes TRACESTATE when present.
	ts, err := trace.ParseTraceState("vendor=val1")
	if err != nil {
		t.Fatalf("ParseTraceState error = %v", err)
	}
	ctxWithTS := trace.ContextWithSpanContext(context.Background(), sc.WithTraceState(ts))
	env := map[string]string{}
	InjectTraceEnv(ctxWithTS, env)
	if env["TRACEPARENT"] != validTP {
		t.Errorf("TRACEPARENT = %q, want %q", env["TRACEPARENT"], validTP)
	}
	if env["TRACESTATE"] != "vendor=val1" {
		t.Errorf("TRACESTATE = %q, want vendor=val1", env["TRACESTATE"])
	}
}

func TestRecordVMClaimEmitsSpanAndWideEvent(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(NewRedactingSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp))),
	)
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	var buf bytes.Buffer
	log := slog.New(&spanContextHandler{next: redactingHandler{next: slog.NewJSONHandler(&buf, nil)}})

	RecordVMClaim(context.Background(), log, "run-99", "sbx-7", "egress-enforce", 14.5, nil)

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	sp := spans[0]
	if sp.Name != "vm_claim" || sp.SpanKind != trace.SpanKindInternal {
		t.Errorf("span name/kind = (%q, %v), want (vm_claim, Internal)", sp.Name, sp.SpanKind)
	}
	attrs := collectSpanAttrs(sp)
	if attrs["run_id"].AsString() != "run-99" ||
		attrs["sandbox_id"].AsString() != "sbx-7" ||
		attrs["policy.profile"].AsString() != "egress-enforce" ||
		attrs["boundary"].AsString() != "sandbox" ||
		attrs["duration_ms"].AsFloat64() != 14.5 ||
		attrs["error"].AsBool() {
		t.Errorf("unexpected vm_claim span attrs: %v", attrs)
	}

	var logObj map[string]any
	if err := json.Unmarshal(buf.Bytes(), &logObj); err != nil {
		t.Fatalf("invalid wide event JSON: %v\n%s", err, buf.String())
	}
	if logObj["msg"] != "vm_claim" ||
		logObj["run_id"] != "run-99" ||
		logObj["sandbox_id"] != "sbx-7" ||
		logObj["policy.profile"] != "egress-enforce" ||
		logObj["boundary"] != "sandbox" ||
		logObj["duration_ms"] != 14.5 ||
		logObj["error"] != false {
		t.Errorf("unexpected wide event fields: %v", logObj)
	}
	if logObj["trace_id"] != sp.SpanContext.TraceID().String() ||
		logObj["span_id"] != sp.SpanContext.SpanID().String() {
		t.Errorf("wide event trace_id/span_id = (%v, %v), want (%s, %s)",
			logObj["trace_id"], logObj["span_id"], sp.SpanContext.TraceID(), sp.SpanContext.SpanID())
	}
}

func TestTemporalTraceContextPropagationAndInterceptor(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(NewRedactingSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp))),
	)
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	// Root client span that triggers the workflow.
	rootCtx, rootSpan := otel.Tracer("test-client").Start(context.Background(), "start-workflow")
	defer rootSpan.End()
	wantTraceID := rootSpan.SpanContext().TraceID().String()

	propagator := NewTraceContextPropagator()
	ic := NewTemporalTracingInterceptor()

	// Nil-safety checks on propagator.
	if err := propagator.Inject(context.Background(), nil); err != nil {
		t.Fatalf("Inject(nil writer) error = %v", err)
	}
	if ctx, err := propagator.Extract(context.Background(), nil); err != nil || ctx == nil {
		t.Fatalf("Extract(nil reader) = (%v, %v)", ctx, err)
	}

	var gotTraceID, gotParentSpanID, gotTraceParentEnv string

	ts := &testsuite.WorkflowTestSuite{}
	env := ts.NewTestWorkflowEnvironment()
	env.SetContextPropagators([]workflow.ContextPropagator{propagator})
	env.SetWorkerOptions(worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{ic},
	})

	actFn := func(ctx context.Context) (string, error) {
		gotTraceID, _ = TraceIDs(ctx)
		gotParentSpanID = trace.SpanContextFromContext(ctx).SpanID().String()
		if !trace.SpanContextFromContext(ctx).IsValid() {
			return "", errors.New("activity context missing valid SpanContext")
		}
		envMap := map[string]string{}
		InjectTraceEnv(ctx, envMap)
		gotTraceParentEnv = envMap["TRACEPARENT"]
		return gotTraceParentEnv, nil
	}

	wfFn := func(ctx workflow.Context) (string, error) {
		ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 5 * time.Second,
		})
		var out string
		err := workflow.ExecuteActivity(ctx, "TraceAwareActivity").Get(ctx, &out)
		return out, err
	}

	env.RegisterActivityWithOptions(actFn, activity.RegisterOptions{Name: "TraceAwareActivity"})
	env.ExecuteWorkflow(wfFn)

	if !env.IsWorkflowCompleted() {
		t.Fatalf("workflow did not complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error = %v", err)
	}

	// Direct round-trip through TraceContextPropagator Inject/Extract & ExtractToWorkflow/InjectFromWorkflow.
	// Verify Inject -> Extract preserves exact TraceID and TraceState.
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(rootCtx, carrier)
	extractedCtx := ExtractTraceParent(context.Background(), carrier["traceparent"])
	gotTID, _ := TraceIDs(extractedCtx)
	if gotTID != wantTraceID {
		t.Fatalf("round-trip trace ID = %q, want %q", gotTID, wantTraceID)
	}

	// Verify interceptor creates "temporal.activity TraceAwareActivity" span
	// with structured attributes during the workflow execution above!
	spans := exp.GetSpans()
	var foundActivitySpan bool
	for _, sp := range spans {
		if sp.Name == "temporal.activity TraceAwareActivity" {
			foundActivitySpan = true
			attrs := collectSpanAttrs(sp)
			if attrs["temporal.activity.name"].AsString() != "TraceAwareActivity" {
				t.Errorf("temporal.activity.name = %q, want TraceAwareActivity", attrs["temporal.activity.name"].AsString())
			}
			if attrs["temporal.system"].AsString() != "temporal" {
				t.Errorf("temporal.system = %q, want temporal", attrs["temporal.system"].AsString())
			}
		}
	}
	if !foundActivitySpan {
		t.Fatalf("expected temporal.activity TraceAwareActivity span, got spans: %+v", spans)
	}
	if gotParentSpanID == "" {
		t.Errorf("expected non-empty activity span ID, got empty")
	}
	_ = gotTraceID
	_ = gotTraceParentEnv
}

func TestTemporalActivitySpanParentPropagationViaWorkflowContext(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(NewRedactingSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp))),
	)
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	_, rootSpan := otel.Tracer("test-root").Start(context.Background(), "client-trigger")
	defer rootSpan.End()
	wantTraceID := rootSpan.SpanContext().TraceID().String()

	propagator := NewTraceContextPropagator()
	ic := NewTemporalTracingInterceptor()

	ts := &testsuite.WorkflowTestSuite{}
	env := ts.NewTestWorkflowEnvironment()
	env.SetContextPropagators([]workflow.ContextPropagator{propagator})
	env.SetWorkerOptions(worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{ic},
	})

	var actTraceID, actTraceParent string
	actFn := func(ctx context.Context) (string, error) {
		actTraceID, _ = TraceIDs(ctx)
		m := map[string]string{}
		InjectTraceEnv(ctx, m)
		actTraceParent = m["TRACEPARENT"]
		return actTraceParent, nil
	}

	wfFn := func(ctx workflow.Context) (string, error) {
		ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 5 * time.Second,
		})
		// Attach propagated SpanContext directly onto workflow.Context via
		// WithWorkflowSpanContext (same value ExtractToWorkflow stores) so
		// InjectFromWorkflow -> Extract carries the W3C traceparent into the
		// activity even inside TestWorkflowEnvironment.
		ctx = WithWorkflowSpanContext(ctx, rootSpan.SpanContext())
		var out string
		err := workflow.ExecuteActivity(ctx, "PropagatedActivity").Get(ctx, &out)
		return out, err
	}

	env.RegisterActivityWithOptions(actFn, activity.RegisterOptions{Name: "PropagatedActivity"})
	env.ExecuteWorkflow(wfFn)

	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error = %v", err)
	}
	if actTraceID != wantTraceID {
		t.Fatalf("activity trace_id = %q, want propagated root trace_id %q", actTraceID, wantTraceID)
	}
	if !strings.HasPrefix(actTraceParent, "00-"+wantTraceID+"-") {
		t.Fatalf("activity TRACEPARENT = %q, want prefix 00-%s-", actTraceParent, wantTraceID)
	}

	// Verify the activity span shares the exact same TraceID and has rootSpan as parent.
	spans := exp.GetSpans()
	var actSpan *tracetest.SpanStub
	for i := range spans {
		if spans[i].Name == "temporal.activity PropagatedActivity" {
			actSpan = &spans[i]
			break
		}
	}
	if actSpan == nil {
		t.Fatalf("missing temporal.activity PropagatedActivity span in %+v", spans)
	}
	if actSpan.SpanContext.TraceID().String() != wantTraceID {
		t.Errorf("activity span trace_id = %s, want %s", actSpan.SpanContext.TraceID(), wantTraceID)
	}
	if actSpan.Parent.SpanID() != rootSpan.SpanContext().SpanID() {
		t.Errorf("activity span parent = %s, want %s", actSpan.Parent.SpanID(), rootSpan.SpanContext().SpanID())
	}
}

func TestTemporalTracingInterceptorRedactsActivityErrors(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(NewRedactingSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp))),
	)
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	ts := &testsuite.WorkflowTestSuite{}
	env := ts.NewTestActivityEnvironment()
	env.SetWorkerOptions(worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{NewTemporalTracingInterceptor()},
	})

	env.RegisterActivityWithOptions(func(ctx context.Context) error {
		return temporal.NewNonRetryableApplicationError(
			"failed with Bearer sk-real-1234567890", "AuthError", nil,
		)
	}, activity.RegisterOptions{Name: "FailingAuthActivity"})

	_, err := env.ExecuteActivity("FailingAuthActivity")
	if err == nil {
		t.Fatalf("expected error from activity")
	}

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	sp := spans[0]
	if strings.Contains(sp.Status.Description, "sk-real-1234567890") || !strings.Contains(sp.Status.Description, "[REDACTED]") {
		t.Errorf("activity span status description = %q, want redacted", sp.Status.Description)
	}
	attrs := collectSpanAttrs(sp)
	if !attrs["error"].AsBool() || attrs["error.type"].AsString() == "" {
		t.Errorf("expected error=true and error.type set, got %v", attrs)
	}
}

type mapHeaderStore struct {
	fields map[string]*commonpb.Payload
}

func newMapHeaderStore() *mapHeaderStore {
	return &mapHeaderStore{fields: map[string]*commonpb.Payload{}}
}

func (s *mapHeaderStore) Set(k string, v *commonpb.Payload) {
	s.fields[k] = v
}

func (s *mapHeaderStore) Get(k string) (*commonpb.Payload, bool) {
	v, ok := s.fields[k]
	return v, ok
}

func (s *mapHeaderStore) ForEachKey(fn func(string, *commonpb.Payload) error) error {
	for k, v := range s.fields {
		if err := fn(k, v); err != nil {
			return err
		}
	}
	return nil
}

func TestTraceContextPropagatorAllMethodsAndHeaderExtraction(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(NewRedactingSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp))),
	)
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	propagator := NewTraceContextPropagator()
	rootCtx, rootSpan := otel.Tracer("client").Start(context.Background(), "root")
	defer rootSpan.End()
	traceState, err := trace.ParseTraceState("hc=1")
	if err != nil {
		t.Fatalf("ParseTraceState error = %v", err)
	}
	rootCtx = trace.ContextWithSpanContext(rootCtx, rootSpan.SpanContext().WithTraceState(traceState))
	wantTraceID := rootSpan.SpanContext().TraceID().String()

	// 1. Inject -> Extract (context.Context -> HeaderWriter -> HeaderReader -> context.Context)
	store1 := newMapHeaderStore()
	if err := propagator.Inject(rootCtx, store1); err != nil {
		t.Fatalf("Inject() error = %v", err)
	}
	if _, ok := store1.Get("traceparent"); !ok {
		t.Fatalf("Inject did not write traceparent header")
	}
	if _, ok := store1.Get("tracestate"); !ok {
		t.Fatalf("Inject did not write tracestate header")
	}
	extractedCtx, err := propagator.Extract(context.Background(), store1)
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	gotSC := trace.SpanContextFromContext(extractedCtx)
	if !gotSC.IsValid() || gotSC.TraceID().String() != wantTraceID || gotSC.TraceState().String() != "hc=1" {
		t.Fatalf("Extract() SpanContext = %+v, want valid traceID=%s tracestate=hc=1", gotSC, wantTraceID)
	}

	// 2. ExtractToWorkflow -> InjectFromWorkflow inside a real Temporal workflow.Context
	var store2 *mapHeaderStore
	var gotWfTraceID string
	var gotWfTraceState string
	var actReceivedTraceID string

	ts := &testsuite.WorkflowTestSuite{}
	env := ts.NewTestWorkflowEnvironment()
	env.SetContextPropagators([]workflow.ContextPropagator{propagator})
	env.SetWorkerOptions(worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{NewTemporalTracingInterceptor()},
	})
	env.SetHeader(&commonpb.Header{Fields: store1.fields})

	actFn := func(ctx context.Context) (string, error) {
		actReceivedTraceID, _ = TraceIDs(ctx)
		return actReceivedTraceID, nil
	}
	wfFn := func(ctx workflow.Context) (string, error) {
		// Temporal already called ExtractToWorkflow via SetHeader + SetContextPropagators.
		wsc := WorkflowSpanContext(ctx)
		gotWfTraceID = wsc.TraceID().String()
		gotWfTraceState = wsc.TraceState().String()

		// Also explicitly verify InjectFromWorkflow + Extract round-trip.
		store2 = newMapHeaderStore()
		if err := propagator.InjectFromWorkflow(ctx, store2); err != nil {
			return "", err
		}

		ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 5 * time.Second,
		})
		var out string
		err := workflow.ExecuteActivity(ctx, "RoundTripActivity").Get(ctx, &out)
		return out, err
	}
	env.RegisterActivityWithOptions(actFn, activity.RegisterOptions{Name: "RoundTripActivity"})
	env.ExecuteWorkflow(wfFn)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error = %v", err)
	}
	if gotWfTraceID != wantTraceID || gotWfTraceState != "hc=1" {
		t.Fatalf("WorkflowSpanContext() = (traceID=%q, ts=%q), want (%s, hc=1)", gotWfTraceID, gotWfTraceState, wantTraceID)
	}
	if store2 == nil {
		t.Fatalf("InjectFromWorkflow did not run")
	}
	actCtx, err := propagator.Extract(context.Background(), store2)
	if err != nil {
		t.Fatalf("Extract(from workflow) error = %v", err)
	}
	if asc := trace.SpanContextFromContext(actCtx); !asc.IsValid() || asc.TraceID().String() != wantTraceID {
		t.Fatalf("Extract(from workflow) SpanContext = %+v, want traceID=%s", asc, wantTraceID)
	}
	if actReceivedTraceID != wantTraceID {
		t.Fatalf("activity received trace_id = %q, want %q", actReceivedTraceID, wantTraceID)
	}

	// Also verify ExtractToWorkflow directly with a fresh header store inside workflow.
	var directWfTraceID string
	env2 := ts.NewTestWorkflowEnvironment()
	env2.ExecuteWorkflow(func(ctx workflow.Context) error {
		wfCtx, err := propagator.ExtractToWorkflow(ctx, store1)
		if err != nil {
			return err
		}
		directWfTraceID = WorkflowSpanContext(wfCtx).TraceID().String()
		return nil
	})
	if err := env2.GetWorkflowError(); err != nil {
		t.Fatalf("env2 workflow error = %v", err)
	}
	if directWfTraceID != wantTraceID {
		t.Fatalf("direct ExtractToWorkflow trace_id = %q, want %q", directWfTraceID, wantTraceID)
	}

	// 3. Inject on empty context should succeed cleanly without writing headers.
	emptyStore := newMapHeaderStore()
	if err := propagator.Inject(context.Background(), emptyStore); err != nil {
		t.Fatalf("Inject(empty) error = %v", err)
	}
	if len(emptyStore.fields) != 0 {
		t.Fatalf("Inject(empty) wrote unexpected headers: %v", emptyStore.fields)
	}

	// 4. ActivityInboundInterceptor direct call + span verification.
	exp.Reset()
	ic := NewTemporalTracingInterceptor()
	nextAct := &capturingActivityInterceptor{
		fn: func(ctx context.Context, in *interceptor.ExecuteActivityInput) (any, error) {
			tid, sid := TraceIDs(ctx)
			env := map[string]string{}
			InjectTraceEnv(ctx, env)
			return tid + "|" + sid + "|" + env["TRACEPARENT"], nil
		},
	}
	actIC := ic.InterceptActivity(context.Background(), nextAct)
	val, err := actIC.ExecuteActivity(
		context.WithValue(context.Background(), temporalActivityNameKey{}, "DirectHeaderActivity"),
		&interceptor.ExecuteActivityInput{},
	)
	if err != nil || val == nil {
		t.Fatalf("ExecuteActivity direct call failed: val=%v err=%v", val, err)
	}
	spans := exp.GetSpans()
	if len(spans) != 1 || spans[0].Name != "temporal.activity DirectHeaderActivity" {
		t.Fatalf("expected temporal.activity DirectHeaderActivity span, got %+v", spans)
	}

	// 5. Verify workflowTracingInterceptor extracts traceparent from Temporal
	// WorkflowHeader even when ContextPropagators are NOT registered.
	envNoProp := ts.NewTestWorkflowEnvironment()
	envNoProp.SetWorkerOptions(worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{NewTemporalTracingInterceptor()},
	})
	envNoProp.SetHeader(&commonpb.Header{Fields: store1.fields})
	var extractedFromHeaderTraceID string
	envNoProp.ExecuteWorkflow(func(ctx workflow.Context) error {
		extractedFromHeaderTraceID = WorkflowSpanContext(ctx).TraceID().String()
		return nil
	})
	if err := envNoProp.GetWorkflowError(); err != nil {
		t.Fatalf("envNoProp workflow error = %v", err)
	}
	if extractedFromHeaderTraceID != wantTraceID {
		t.Fatalf("workflow interceptor header extraction trace_id = %q, want %q", extractedFromHeaderTraceID, wantTraceID)
	}
}

type spyWorkflowInbound struct {
	interceptor.WorkflowInboundInterceptorBase
	onInit func(interceptor.WorkflowOutboundInterceptor) error
}

func (s *spyWorkflowInbound) Init(outbound interceptor.WorkflowOutboundInterceptor) error {
	if err := s.WorkflowInboundInterceptorBase.Init(outbound); err != nil {
		return err
	}
	if s.onInit != nil {
		return s.onInit(outbound)
	}
	return nil
}

type spyWorkflowOutbound struct {
	interceptor.WorkflowOutboundInterceptorBase
	captured map[string]*commonpb.Payload
}

func (s *spyWorkflowOutbound) ExecuteActivity(ctx workflow.Context, activityType string, args ...any) workflow.Future {
	if hdrs := interceptor.WorkflowHeader(ctx); hdrs != nil {
		s.captured = make(map[string]*commonpb.Payload, len(hdrs))
		for k, v := range hdrs {
			s.captured[k] = v
		}
	}
	return s.Next.ExecuteActivity(ctx, activityType, args...)
}

type spyWorkflowInterceptor struct {
	interceptor.InterceptorBase
	ic  interceptor.Interceptor
	out *spyWorkflowOutbound
}

func (s *spyWorkflowInterceptor) InterceptWorkflow(ctx workflow.Context, next interceptor.WorkflowInboundInterceptor) interceptor.WorkflowInboundInterceptor {
	wrapped := s.ic.InterceptWorkflow(ctx, next)
	return &spyWorkflowInbound{
		WorkflowInboundInterceptorBase: interceptor.WorkflowInboundInterceptorBase{Next: wrapped},
		onInit: func(outbound interceptor.WorkflowOutboundInterceptor) error {
			// Capture the outbound chain that includes workflowOutboundTracingInterceptor.
			s.out.WorkflowOutboundInterceptorBase = interceptor.WorkflowOutboundInterceptorBase{Next: outbound}
			return wrapped.Init(s.out)
		},
	}
}

func TestTemporalTracingInterceptorOutboundHeaderInjectionAndExtraction(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(NewRedactingSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp))),
	)
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	rootCtx, rootSpan := otel.Tracer("root").Start(context.Background(), "trigger")
	defer rootSpan.End()
	wantTraceID := rootSpan.SpanContext().TraceID().String()

	// Inject traceparent into a Temporal header store.
	store := newMapHeaderStore()
	if err := NewTraceContextPropagator().Inject(rootCtx, store); err != nil {
		t.Fatalf("Inject() error = %v", err)
	}

	// Verify workflowTracingInterceptor + workflowOutboundTracingInterceptor
	// propagate traceparent into outbound ExecuteActivity headers even WITHOUT
	// registering NewTraceContextPropagator.
	outSpy := &spyWorkflowOutbound{}
	wfSpy := &spyWorkflowInterceptor{
		ic:  NewTemporalTracingInterceptor(),
		out: outSpy,
	}
	ts := &testsuite.WorkflowTestSuite{}
	env := ts.NewTestWorkflowEnvironment()
	env.SetWorkerOptions(worker.Options{
		Interceptors: []interceptor.WorkerInterceptor{wfSpy},
	})
	env.SetHeader(&commonpb.Header{Fields: store.fields})

	env.RegisterActivityWithOptions(func(ctx context.Context) (string, error) {
		return "ok", nil
	}, activity.RegisterOptions{Name: "HeaderCaptureActivity"})
	env.ExecuteWorkflow(func(ctx workflow.Context) (string, error) {
		ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 5 * time.Second,
		})
		var out string
		err := workflow.ExecuteActivity(ctx, "HeaderCaptureActivity").Get(ctx, &out)
		return out, err
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error = %v", err)
	}
	tpPayload, ok := outSpy.captured["traceparent"]
	if !ok || tpPayload == nil {
		t.Fatalf("expected traceparent header injected by workflowOutboundTracingInterceptor, got %v", outSpy.captured)
	}
	var decodedTP string
	if err := dcDecodePayload(tpPayload, &decodedTP); err != nil {
		t.Fatalf("decode traceparent error = %v", err)
	}
	if !strings.Contains(decodedTP, wantTraceID) {
		t.Fatalf("injected traceparent = %q, want trace ID %q", decodedTP, wantTraceID)
	}

	// Verify extractTraceFromActivityHeaders is nil/empty-safe.
	if ctx := extractTraceFromActivityHeaders(context.Background()); trace.SpanContextFromContext(ctx).IsValid() {
		t.Errorf("expected invalid SpanContext on empty headers")
	}
}

func dcDecodePayload(p *commonpb.Payload, dst any) error {
	return converter.GetDefaultDataConverter().FromPayload(p, dst)
}

type capturingActivityInterceptor struct {
	interceptor.ActivityInboundInterceptorBase
	fn func(context.Context, *interceptor.ExecuteActivityInput) (any, error)
}

func (c *capturingActivityInterceptor) ExecuteActivity(ctx context.Context, in *interceptor.ExecuteActivityInput) (any, error) {
	return c.fn(ctx, in)
}

func TestRedactAttrDirectAndEdgeCases(t *testing.T) {
	// Direct RedactAttr on nested slog.Group, LogValuer, error, url, int64.
	attr := RedactAttr(slog.Group("outer",
		slog.Group("inner",
			slog.String("api_key", "secret123"),
			slog.String("msg", "Bearer sk-real-1234567890"),
			slog.String("url", "https://api.example.com/v1?token=tok1&ok=1"),
			slog.Int64("tokens_in", 42),
			slog.Any("err", errors.New("denied sk-ant-api03-secret99999")),
		),
	))
	if attr.Key != "outer" || attr.Value.Kind() != slog.KindGroup {
		t.Fatalf("RedactAttr returned %+v", attr)
	}
	inner := attr.Value.Group()[0].Value.Group()
	if inner[0].Value.String() != "[REDACTED]" {
		t.Errorf("nested api_key = %q", inner[0].Value.String())
	}
	if inner[1].Value.String() != "Bearer [REDACTED]" {
		t.Errorf("nested msg = %q", inner[1].Value.String())
	}
	if inner[2].Value.String() != "https://api.example.com/v1?token=[REDACTED]&ok=1" {
		t.Errorf("nested url = %q", inner[2].Value.String())
	}
	if inner[3].Value.Int64() != 42 {
		t.Errorf("nested tokens_in = %d, want 42", inner[3].Value.Int64())
	}
	if strings.Contains(inner[4].Value.String(), "sk-ant-api03-secret99999") {
		t.Errorf("nested err leaked secret: %q", inner[4].Value.String())
	}

	// Nil safety checks across exported helpers.
	FinishGenAISpan(nil, 1, 2, 3, "permitted", nil)
	FinishVMClaimSpan(nil, 1.5, nil)
	RecordWideEvent(context.Background(), nil, "wide ping", slog.Int64("tokens_in", 7))
	RecordVMClaim(context.Background(), nil, "r1", "s1", "p1", 2.5, errors.New("boom Bearer sk-real-1234567890"))

	if tid, sid := TraceIDs(nil); tid != "" || sid != "" {
		t.Errorf("TraceIDs(nil) = (%q, %q), want empty", tid, sid)
	}
	InjectTraceEnv(nil, map[string]string{})
	InjectTraceEnv(context.Background(), nil)

	// Verify resolveOTLPEndpoint default Honeycomb URL.
	if got := resolveOTLPEndpoint("", "", "/v1/traces"); got != "https://api.honeycomb.io/v1/traces" {
		t.Errorf("default traces endpoint = %q", got)
	}
	if got := resolveOTLPEndpoint("", "", "/v1/logs"); got != "https://api.honeycomb.io/v1/logs" {
		t.Errorf("default logs endpoint = %q", got)
	}
}
