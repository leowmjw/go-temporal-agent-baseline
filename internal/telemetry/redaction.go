package telemetry

import (
	"context"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

const redactedPlaceholder = "[REDACTED]"

var (
	reBearerToken     = regexp.MustCompile(`(?i)(\bbearer\s+["']?)[^\s,;&"']+`)
	reAnthropicKey    = regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}`)
	reOpenAIKey       = regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`)
	reGitHubFinePAT   = regexp.MustCompile(`github_pat_[A-Za-z0-9_]{8,}`)
	reGitHubPAT       = regexp.MustCompile(`ghp_[A-Za-z0-9_]{8,}`)
	reSandboxDummy    = regexp.MustCompile(`sbx_dummy_[A-Za-z0-9_-]+`)
	reHoneycombHeader = regexp.MustCompile(`(?i)(x-honeycomb-team(?:\s*[=:]\s*|\s+))[^\s,&"']+`)
	reURLQuerySecret  = regexp.MustCompile(`(?i)([?&](?:api_key|apikey|token|access_token|key|secret|password|passwd|signature|sig|auth|x-honeycomb-team|honeycomb_api_key)=)[^&\s"']*`)
)

// sensitiveQueryParams enumerates URL query parameter names whose values are
// always redacted by RedactURLPath.
var sensitiveQueryParams = map[string]struct{}{
	"api_key":           {},
	"apikey":            {},
	"token":             {},
	"access_token":      {},
	"key":               {},
	"secret":            {},
	"password":          {},
	"passwd":            {},
	"signature":         {},
	"sig":               {},
	"auth":              {},
	"x-honeycomb-team":  {},
	"honeycomb_api_key": {},
}

// RedactString scrubs common credential patterns and secret-bearing URL query
// parameters from free-form text. Non-secret token/cost metrics are preserved.
func RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := reBearerToken.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	out = reAnthropicKey.ReplaceAllString(out, redactedPlaceholder)
	out = reOpenAIKey.ReplaceAllString(out, redactedPlaceholder)
	out = reGitHubFinePAT.ReplaceAllString(out, redactedPlaceholder)
	out = reGitHubPAT.ReplaceAllString(out, redactedPlaceholder)
	out = reSandboxDummy.ReplaceAllString(out, redactedPlaceholder)
	out = reHoneycombHeader.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	out = reURLQuerySecret.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	return out
}

// RedactError returns "" when err is nil, otherwise RedactString(err.Error()).
func RedactError(err error) string {
	if err == nil {
		return ""
	}
	return RedactString(err.Error())
}

// RedactURLPath parses rawPath with net/url.Parse and redacts sensitive query
// parameter values to [REDACTED]. Malformed paths fall back gracefully to
// RedactString.
func RedactURLPath(rawPath string) string {
	if rawPath == "" {
		return ""
	}
	u, err := url.Parse(rawPath)
	if err != nil {
		return RedactString(rawPath)
	}
	if u.RawQuery == "" {
		return RedactString(rawPath)
	}
	if _, qerr := url.ParseQuery(u.RawQuery); qerr != nil {
		return RedactString(rawPath)
	}
	parts := strings.Split(u.RawQuery, "&")
	changed := false
	for i, part := range parts {
		rawKey, _, hasEq := strings.Cut(part, "=")
		if !hasEq {
			continue
		}
		key, kerr := url.QueryUnescape(rawKey)
		if kerr != nil {
			continue
		}
		if isSensitiveQueryParam(key) {
			parts[i] = rawKey + "=" + redactedPlaceholder
			changed = true
		}
	}
	if !changed {
		return RedactString(rawPath)
	}
	u.RawQuery = strings.Join(parts, "&")
	return RedactString(u.String())
}

func isSensitiveQueryParam(k string) bool {
	_, ok := sensitiveQueryParams[strings.ToLower(strings.TrimSpace(k))]
	return ok
}

// SecretKey reports whether an attribute/header/env key carries secret
// material. Usage and metering keys such as tokens_in, tokens_out,
// token_budget, token_limit, tokens_spent, token_count,
// gen_ai.usage.input_tokens, and gen_ai.usage.output_tokens always return false.
func SecretKey(k string) bool {
	k = strings.ToLower(strings.TrimSpace(k))
	if k == "" {
		return false
	}
	switch {
	case strings.Contains(k, "authorization"),
		strings.Contains(k, "api_key"),
		strings.Contains(k, "apikey"),
		strings.Contains(k, "api-key"),
		strings.Contains(k, "secret"),
		strings.Contains(k, "password"),
		strings.Contains(k, "passwd"),
		strings.Contains(k, "private_key"),
		strings.Contains(k, "private-key"),
		strings.Contains(k, "credential"),
		strings.Contains(k, "sbx_dummy"),
		strings.HasPrefix(k, "real_"),
		strings.Contains(k, "access_token"),
		strings.Contains(k, "access-token"),
		strings.Contains(k, "auth_token"),
		strings.Contains(k, "auth-token"),
		strings.Contains(k, "bearer_token"),
		strings.Contains(k, "bearer-token"),
		strings.Contains(k, "dummy_token"),
		strings.Contains(k, "dummy-token"),
		strings.Contains(k, "session_token"),
		strings.Contains(k, "session-token"),
		strings.Contains(k, "honeycomb_team"),
		strings.Contains(k, "honeycomb-team"):
		return true
	default:
		return false
	}
}

// isNonSecretOperationalKey guards trace correlation and usage/metric keys from
// being redacted even inside an outer secret-named group.
func isNonSecretOperationalKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	switch lower {
	case "trace_id", "span_id",
		"tokens_in", "tokens_out", "token_budget", "token_limit", "tokens_spent", "token_count",
		"input_tokens", "output_tokens", "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens":
		return true
	default:
		return false
	}
}

func isURLKey(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "http.path", "http.url", "url", "uri", "url.path", "url.full":
		return true
	default:
		return false
	}
}

// RedactAttr recursively scrubs secret keys, string values, URL/path values,
// error values, and nested slog.Group attributes.
func RedactAttr(a slog.Attr) slog.Attr {
	return redactAttrWithPrefix(a, nil)
}

func redactAttrWithPrefix(a slog.Attr, groups []string) slog.Attr {
	if a.Equal(slog.Attr{}) {
		return a
	}
	if SecretKey(a.Key) {
		return slog.String(a.Key, redactedPlaceholder)
	}

	v := a.Value
	if v.Kind() == slog.KindLogValuer {
		v = v.Resolve()
	}

	if v.Kind() == slog.KindGroup {
		nextGroups := groups
		if a.Key != "" {
			nextGroups = make([]string, len(groups)+1)
			copy(nextGroups, groups)
			nextGroups[len(groups)] = a.Key
		}
		children := v.Group()
		redacted := make([]slog.Attr, len(children))
		for i, child := range children {
			redacted[i] = redactAttrWithPrefix(child, nextGroups)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(redacted...)}
	}

	if hasSecretGroupPrefix(groups) && !isNonSecretOperationalKey(a.Key) {
		switch v.Kind() {
		case slog.KindString, slog.KindAny:
			return slog.String(a.Key, redactedPlaceholder)
		}
	}

	switch v.Kind() {
	case slog.KindString:
		s := v.String()
		fullKey := joinAttrKey(groups, a.Key)
		if isURLKey(a.Key) || isURLKey(fullKey) {
			return slog.String(a.Key, RedactURLPath(s))
		}
		return slog.String(a.Key, RedactString(s))
	case slog.KindAny:
		raw := v.Any()
		if err, ok := raw.(error); ok {
			if err == nil {
				return slog.String(a.Key, "")
			}
			return slog.String(a.Key, RedactError(err))
		}
		if s, ok := raw.(string); ok {
			fullKey := joinAttrKey(groups, a.Key)
			if isURLKey(a.Key) || isURLKey(fullKey) {
				return slog.String(a.Key, RedactURLPath(s))
			}
			return slog.String(a.Key, RedactString(s))
		}
		return slog.Attr{Key: a.Key, Value: v}
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}

func hasSecretGroupPrefix(groups []string) bool {
	for _, g := range groups {
		if SecretKey(g) {
			return true
		}
	}
	return false
}

func joinAttrKey(groups []string, key string) string {
	if len(groups) == 0 {
		return key
	}
	if key == "" {
		return strings.Join(groups, ".")
	}
	return strings.Join(groups, ".") + "." + key
}

// redactingHandler wraps a slog.Handler and scrubs secrets from WithAttrs,
// WithGroup prefixes, and Handle record attributes.
type redactingHandler struct {
	next   slog.Handler
	groups []string
}

func (h redactingHandler) Enabled(ctx context.Context, l slog.Level) bool {
	if h.next == nil {
		return true
	}
	return h.next.Enabled(ctx, l)
}

func (h redactingHandler) WithAttrs(a []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(a))
	for i, attr := range a {
		redacted[i] = redactAttrWithPrefix(attr, h.groups)
	}
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithAttrs(redacted)
	}
	return redactingHandler{
		next:   next,
		groups: slices.Clone(h.groups),
	}
}

func (h redactingHandler) WithGroup(g string) slog.Handler {
	if g == "" {
		return h
	}
	nextGroups := make([]string, len(h.groups)+1)
	copy(nextGroups, h.groups)
	nextGroups[len(h.groups)] = g
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithGroup(g)
	}
	return redactingHandler{
		next:   next,
		groups: nextGroups,
	}
}

func (h redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	msg := RedactString(r.Message)
	out := slog.NewRecord(r.Time, r.Level, msg, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(redactAttrWithPrefix(a, h.groups))
		return true
	})
	if h.next == nil {
		return nil
	}
	return h.next.Handle(ctx, out)
}

// otelSlogHandler mirrors redacted slog records to an OpenTelemetry Logger while
// preserving WithAttrs and WithGroup scopes and flattening groups with dotted
// keys.
type otelSlogHandler struct {
	next   slog.Handler
	logger otellog.Logger
	attrs  []slog.Attr
	groups []string
}

func (h otelSlogHandler) Enabled(ctx context.Context, l slog.Level) bool {
	if h.next != nil {
		return h.next.Enabled(ctx, l)
	}
	return true
}

func (h otelSlogHandler) WithAttrs(a []slog.Attr) slog.Handler {
	if len(a) == 0 {
		return h
	}
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithAttrs(a)
	}
	nextAttrs := make([]slog.Attr, len(h.attrs), len(h.attrs)+len(a))
	copy(nextAttrs, h.attrs)
	if len(h.groups) == 0 {
		nextAttrs = append(nextAttrs, a...)
	} else {
		nextAttrs = append(nextAttrs, wrapAttrsInGroups(h.groups, a))
	}
	return otelSlogHandler{
		next:   next,
		logger: h.logger,
		attrs:  nextAttrs,
		groups: slices.Clone(h.groups),
	}
}

func (h otelSlogHandler) WithGroup(g string) slog.Handler {
	if g == "" {
		return h
	}
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithGroup(g)
	}
	nextGroups := make([]string, len(h.groups)+1)
	copy(nextGroups, h.groups)
	nextGroups[len(h.groups)] = g
	return otelSlogHandler{
		next:   next,
		logger: h.logger,
		attrs:  slices.Clone(h.attrs),
		groups: nextGroups,
	}
}

func (h otelSlogHandler) Handle(ctx context.Context, r slog.Record) error {
	if h.logger != nil {
		var rec otellog.Record
		ts := r.Time
		if ts.IsZero() {
			ts = time.Now()
		}
		rec.SetTimestamp(ts)
		rec.SetObservedTimestamp(time.Now())
		rec.SetSeverity(severityForLevel(r.Level))
		rec.SetSeverityText(r.Level.String())
		rec.SetBody(attribute.StringValue(r.Message))

		var otelAttrs []attribute.KeyValue
		for _, a := range h.attrs {
			flattenSlogAttr("", a, &otelAttrs)
		}
		prefix := strings.Join(h.groups, ".")
		r.Attrs(func(a slog.Attr) bool {
			flattenSlogAttr(prefix, a, &otelAttrs)
			return true
		})
		if len(otelAttrs) > 0 {
			rec.AddAttributes(otelAttrs...)
		}
		h.logger.Emit(ctx, rec)
	}
	if h.next != nil {
		return h.next.Handle(ctx, r)
	}
	return nil
}

func wrapAttrsInGroups(groups []string, attrs []slog.Attr) slog.Attr {
	cur := make([]slog.Attr, len(attrs))
	copy(cur, attrs)
	for i := len(groups) - 1; i >= 0; i-- {
		cur = []slog.Attr{{Key: groups[i], Value: slog.GroupValue(cur...)}}
	}
	if len(cur) == 1 {
		return cur[0]
	}
	return slog.Attr{Key: "", Value: slog.GroupValue(cur...)}
}

func flattenSlogAttr(prefix string, a slog.Attr, dst *[]attribute.KeyValue) {
	if a.Equal(slog.Attr{}) {
		return
	}
	v := a.Value
	if v.Kind() == slog.KindLogValuer {
		v = v.Resolve()
	}
	key := a.Key
	if prefix != "" {
		if key != "" {
			key = prefix + "." + key
		} else {
			key = prefix
		}
	}
	if v.Kind() == slog.KindGroup {
		for _, child := range v.Group() {
			flattenSlogAttr(key, child, dst)
		}
		return
	}
	if key == "" {
		return
	}
	*dst = append(*dst, otelAttrFromSlog(key, v))
}

func otelAttrFromSlog(key string, v slog.Value) attribute.KeyValue {
	switch v.Kind() {
	case slog.KindString:
		return attribute.String(key, v.String())
	case slog.KindInt64:
		return attribute.Int64(key, v.Int64())
	case slog.KindUint64:
		return attribute.Int64(key, int64(v.Uint64()))
	case slog.KindFloat64:
		return attribute.Float64(key, v.Float64())
	case slog.KindBool:
		return attribute.Bool(key, v.Bool())
	case slog.KindDuration:
		return attribute.String(key, v.Duration().String())
	case slog.KindTime:
		return attribute.String(key, v.Time().Format(time.RFC3339Nano))
	case slog.KindAny:
		if err, ok := v.Any().(error); ok && err != nil {
			return attribute.String(key, err.Error())
		}
		return attribute.String(key, v.String())
	default:
		return attribute.String(key, v.String())
	}
}

func severityForLevel(l slog.Level) otellog.Severity {
	switch {
	case l < slog.LevelInfo:
		return otellog.SeverityDebug
	case l < slog.LevelWarn:
		return otellog.SeverityInfo
	case l < slog.LevelError:
		return otellog.SeverityWarn
	default:
		return otellog.SeverityError
	}
}

func redactOTelAttr(kv attribute.KeyValue) attribute.KeyValue {
	k := string(kv.Key)
	if SecretKey(k) {
		return attribute.String(k, redactedPlaceholder)
	}
	if kv.Value.Type() == attribute.STRING {
		if isURLKey(k) {
			return attribute.String(k, RedactURLPath(kv.Value.AsString()))
		}
		return attribute.String(k, RedactString(kv.Value.AsString()))
	}
	return kv
}

type redactingSpanProcessor struct {
	next sdktrace.SpanProcessor
}

// NewRedactingSpanProcessor wraps next so every ended span has its attributes,
// event attributes, and status description scrubbed of secrets before export.
func NewRedactingSpanProcessor(next sdktrace.SpanProcessor) sdktrace.SpanProcessor {
	if next == nil {
		return &redactingSpanProcessor{}
	}
	return &redactingSpanProcessor{next: next}
}

func (p *redactingSpanProcessor) OnStart(parent context.Context, s sdktrace.ReadWriteSpan) {
	if p.next != nil {
		p.next.OnStart(parent, s)
	}
}

func (p *redactingSpanProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	if p.next == nil || s == nil {
		return
	}
	stub := tracetest.SpanStubFromReadOnlySpan(s)
	stub.Name = RedactString(stub.Name)

	if len(stub.Attributes) > 0 {
		attrs := make([]attribute.KeyValue, len(stub.Attributes))
		for i, kv := range stub.Attributes {
			attrs[i] = redactOTelAttr(kv)
		}
		stub.Attributes = attrs
	}

	if stub.Status.Description != "" {
		stub.Status.Description = RedactString(stub.Status.Description)
	}

	if len(stub.Events) > 0 {
		events := make([]sdktrace.Event, len(stub.Events))
		for i, ev := range stub.Events {
			ev.Name = RedactString(ev.Name)
			if len(ev.Attributes) > 0 {
				attrs := make([]attribute.KeyValue, len(ev.Attributes))
				for j, kv := range ev.Attributes {
					attrs[j] = redactOTelAttr(kv)
				}
				ev.Attributes = attrs
			}
			events[i] = ev
		}
		stub.Events = events
	}

	p.next.OnEnd(stub.Snapshot())
}

func (p *redactingSpanProcessor) Shutdown(ctx context.Context) error {
	if p.next != nil {
		return p.next.Shutdown(ctx)
	}
	return nil
}

func (p *redactingSpanProcessor) ForceFlush(ctx context.Context) error {
	if p.next != nil {
		return p.next.ForceFlush(ctx)
	}
	return nil
}
