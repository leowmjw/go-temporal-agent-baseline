package telemetry

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/interceptor"
	"go.temporal.io/sdk/workflow"
)

const (
	traceparentHeader = "traceparent"
	tracestateHeader  = "tracestate"
)

type (
	traceparentCtxKey       struct{}
	tracestateCtxKey        struct{}
	traceparentWfKey        struct{}
	tracestateWfKey         struct{}
	spanContextWfKey        struct{}
	temporalActivityNameKey struct{}
)

// ExtractTraceParent extracts a W3C traceparent header value into ctx using
// OpenTelemetry's TraceContext propagator. Returns ctx unchanged if traceparent
// is empty or invalid.
func ExtractTraceParent(ctx context.Context, traceparent string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	traceparent = strings.TrimSpace(traceparent)
	if traceparent == "" {
		return ctx
	}
	return propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{
		traceparentHeader: traceparent,
	})
}

// WorkflowSpanContext returns the OpenTelemetry SpanContext stored in a
// Temporal workflow.Context by NewTraceContextPropagator or
// NewTemporalTracingInterceptor.
func WorkflowSpanContext(ctx workflow.Context) trace.SpanContext {
	if ctx == nil {
		return trace.SpanContext{}
	}
	if sc, ok := ctx.Value(spanContextWfKey{}).(trace.SpanContext); ok && sc.IsValid() {
		return sc
	}
	var tp, ts string
	if v, ok := ctx.Value(traceparentWfKey{}).(string); ok {
		tp = v
	} else if v, ok := ctx.Value(traceparentCtxKey{}).(string); ok {
		tp = v
	}
	if v, ok := ctx.Value(tracestateWfKey{}).(string); ok {
		ts = v
	} else if v, ok := ctx.Value(tracestateCtxKey{}).(string); ok {
		ts = v
	}
	if tp == "" {
		return trace.SpanContext{}
	}
	carrier := propagation.MapCarrier{traceparentHeader: tp}
	if ts != "" {
		carrier[tracestateHeader] = ts
	}
	extracted := propagation.TraceContext{}.Extract(context.Background(), carrier)
	return trace.SpanContextFromContext(extracted)
}

// WithWorkflowSpanContext returns a workflow.Context carrying sc so downstream
// Temporal activities receive its W3C traceparent header.
func WithWorkflowSpanContext(ctx workflow.Context, sc trace.SpanContext) workflow.Context {
	if ctx == nil || !sc.IsValid() {
		return ctx
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(trace.ContextWithSpanContext(context.Background(), sc), carrier)
	if tp := carrier.Get(traceparentHeader); tp != "" {
		ctx = workflow.WithValue(ctx, traceparentWfKey{}, tp)
		ctx = workflow.WithValue(ctx, traceparentCtxKey{}, tp)
	}
	if ts := carrier.Get(tracestateHeader); ts != "" {
		ctx = workflow.WithValue(ctx, tracestateWfKey{}, ts)
		ctx = workflow.WithValue(ctx, tracestateCtxKey{}, ts)
	}
	return workflow.WithValue(ctx, spanContextWfKey{}, sc)
}

// traceContextPropagator implements Temporal's workflow.ContextPropagator using
// W3C TraceContext (traceparent and tracestate).
type traceContextPropagator struct{}

// NewTraceContextPropagator returns a Temporal workflow.ContextPropagator that
// propagates W3C traceparent and tracestate headers across workflow and
// activity boundaries, ensuring Temporal activity contexts always carry a valid
// OpenTelemetry SpanContext when present.
func NewTraceContextPropagator() workflow.ContextPropagator {
	return &traceContextPropagator{}
}

func (p *traceContextPropagator) Inject(ctx context.Context, writer workflow.HeaderWriter) error {
	if ctx == nil || writer == nil {
		return nil
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	if carrier.Get(traceparentHeader) == "" {
		if tp, ok := ctx.Value(traceparentCtxKey{}).(string); ok && tp != "" {
			carrier[traceparentHeader] = tp
		}
	}
	if carrier.Get(tracestateHeader) == "" {
		if ts, ok := ctx.Value(tracestateCtxKey{}).(string); ok && ts != "" {
			carrier[tracestateHeader] = ts
		}
	}
	return writeCarrierHeaders(carrier, writer)
}

func (p *traceContextPropagator) Extract(ctx context.Context, reader workflow.HeaderReader) (context.Context, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if reader == nil {
		return ctx, nil
	}
	tp, ts, err := readTraceHeaders(reader)
	if err != nil {
		return ctx, err
	}
	if tp == "" {
		return ctx, nil
	}
	ctx = context.WithValue(ctx, traceparentCtxKey{}, tp)
	if ts != "" {
		ctx = context.WithValue(ctx, tracestateCtxKey{}, ts)
	}
	carrier := propagation.MapCarrier{traceparentHeader: tp}
	if ts != "" {
		carrier[tracestateHeader] = ts
	}
	return propagation.TraceContext{}.Extract(ctx, carrier), nil
}

func (p *traceContextPropagator) InjectFromWorkflow(ctx workflow.Context, writer workflow.HeaderWriter) error {
	if ctx == nil || writer == nil {
		return nil
	}
	carrier := propagation.MapCarrier{}

	if sc := WorkflowSpanContext(ctx); sc.IsValid() {
		propagation.TraceContext{}.Inject(trace.ContextWithSpanContext(context.Background(), sc), carrier)
	}
	if carrier.Get(traceparentHeader) == "" {
		if tp, ok := ctx.Value(traceparentWfKey{}).(string); ok && tp != "" {
			carrier[traceparentHeader] = tp
		} else if tp, ok := ctx.Value(traceparentCtxKey{}).(string); ok && tp != "" {
			carrier[traceparentHeader] = tp
		}
	}
	if carrier.Get(tracestateHeader) == "" {
		if ts, ok := ctx.Value(tracestateWfKey{}).(string); ok && ts != "" {
			carrier[tracestateHeader] = ts
		} else if ts, ok := ctx.Value(tracestateCtxKey{}).(string); ok && ts != "" {
			carrier[tracestateHeader] = ts
		}
	}
	if carrier.Get(traceparentHeader) == "" {
		if headers := interceptor.WorkflowHeader(ctx); len(headers) > 0 {
			dc := converter.GetDefaultDataConverter()
			if payload, ok := headers[traceparentHeader]; ok && payload != nil {
				var tp string
				if err := dc.FromPayload(payload, &tp); err == nil && strings.TrimSpace(tp) != "" {
					carrier[traceparentHeader] = strings.TrimSpace(tp)
				}
			} else if payload, ok := headers["TRACEPARENT"]; ok && payload != nil {
				var tp string
				if err := dc.FromPayload(payload, &tp); err == nil && strings.TrimSpace(tp) != "" {
					carrier[traceparentHeader] = strings.TrimSpace(tp)
				}
			}
			if carrier.Get(tracestateHeader) == "" {
				if payload, ok := headers[tracestateHeader]; ok && payload != nil {
					var ts string
					if err := dc.FromPayload(payload, &ts); err == nil && strings.TrimSpace(ts) != "" {
						carrier[tracestateHeader] = strings.TrimSpace(ts)
					}
				} else if payload, ok := headers["TRACESTATE"]; ok && payload != nil {
					var ts string
					if err := dc.FromPayload(payload, &ts); err == nil && strings.TrimSpace(ts) != "" {
						carrier[tracestateHeader] = strings.TrimSpace(ts)
					}
				}
			}
		}
	}

	return writeCarrierHeaders(carrier, writer)
}

func (p *traceContextPropagator) ExtractToWorkflow(ctx workflow.Context, reader workflow.HeaderReader) (workflow.Context, error) {
	if ctx == nil || reader == nil {
		return ctx, nil
	}
	tp, ts, err := readTraceHeaders(reader)
	if err != nil {
		return ctx, err
	}
	if tp == "" {
		return ctx, nil
	}
	ctx = workflow.WithValue(ctx, traceparentWfKey{}, tp)
	ctx = workflow.WithValue(ctx, traceparentCtxKey{}, tp)
	if ts != "" {
		ctx = workflow.WithValue(ctx, tracestateWfKey{}, ts)
		ctx = workflow.WithValue(ctx, tracestateCtxKey{}, ts)
	}
	carrier := propagation.MapCarrier{traceparentHeader: tp}
	if ts != "" {
		carrier[tracestateHeader] = ts
	}
	extracted := propagation.TraceContext{}.Extract(context.Background(), carrier)
	if sc := trace.SpanContextFromContext(extracted); sc.IsValid() {
		ctx = workflow.WithValue(ctx, spanContextWfKey{}, sc)
	}
	return ctx, nil
}

func writeCarrierHeaders(carrier propagation.MapCarrier, writer workflow.HeaderWriter) error {
	dc := converter.GetDefaultDataConverter()
	if tp := carrier.Get(traceparentHeader); tp != "" {
		payload, err := dc.ToPayload(tp)
		if err != nil {
			return err
		}
		writer.Set(traceparentHeader, payload)
	}
	if ts := carrier.Get(tracestateHeader); ts != "" {
		payload, err := dc.ToPayload(ts)
		if err != nil {
			return err
		}
		writer.Set(tracestateHeader, payload)
	}
	return nil
}

func readTraceHeaders(reader workflow.HeaderReader) (traceparent, tracestate string, err error) {
	dc := converter.GetDefaultDataConverter()
	if payload, ok := reader.Get(traceparentHeader); ok && payload != nil {
		if err := dc.FromPayload(payload, &traceparent); err != nil {
			return "", "", err
		}
	} else if payload, ok := reader.Get("TRACEPARENT"); ok && payload != nil {
		if err := dc.FromPayload(payload, &traceparent); err != nil {
			return "", "", err
		}
	}
	if payload, ok := reader.Get(tracestateHeader); ok && payload != nil {
		if err := dc.FromPayload(payload, &tracestate); err != nil {
			return "", "", err
		}
	} else if payload, ok := reader.Get("TRACESTATE"); ok && payload != nil {
		if err := dc.FromPayload(payload, &tracestate); err != nil {
			return "", "", err
		}
	}
	return strings.TrimSpace(traceparent), strings.TrimSpace(tracestate), nil
}

// --- Temporal Tracing Interceptor ----------------------------------------

type temporalTracingInterceptor struct {
	interceptor.InterceptorBase
}

// NewTemporalTracingInterceptor returns a Temporal Interceptor that extracts
// W3C traceparent from Temporal headers into activity and workflow contexts
// when not already present, and creates "temporal.activity {name}" spans with
// structured attributes.
func NewTemporalTracingInterceptor() interceptor.Interceptor {
	return &temporalTracingInterceptor{}
}

func (t *temporalTracingInterceptor) InterceptActivity(
	ctx context.Context,
	next interceptor.ActivityInboundInterceptor,
) interceptor.ActivityInboundInterceptor {
	return &activityTracingInterceptor{
		ActivityInboundInterceptorBase: interceptor.ActivityInboundInterceptorBase{Next: next},
	}
}

func (t *temporalTracingInterceptor) InterceptWorkflow(
	ctx workflow.Context,
	next interceptor.WorkflowInboundInterceptor,
) interceptor.WorkflowInboundInterceptor {
	return &workflowTracingInterceptor{
		WorkflowInboundInterceptorBase: interceptor.WorkflowInboundInterceptorBase{Next: next},
	}
}

type activityTracingInterceptor struct {
	interceptor.ActivityInboundInterceptorBase
}

func (a *activityTracingInterceptor) ExecuteActivity(
	ctx context.Context,
	in *interceptor.ExecuteActivityInput,
) (any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !trace.SpanContextFromContext(ctx).IsValid() {
		ctx = extractTraceFromActivityHeaders(ctx)
	}

	actName := "unknown"
	attrs := make([]attribute.KeyValue, 0, 10)
	attrs = append(attrs, attribute.String("temporal.system", "temporal"))

	if info, ok := safeActivityInfo(ctx); ok {
		if info.ActivityType.Name != "" {
			actName = info.ActivityType.Name
		}
		attrs = append(attrs,
			attribute.String("temporal.activity.name", actName),
			attribute.String("temporal.activity.id", info.ActivityID),
			attribute.Int64("temporal.activity.attempt", int64(info.Attempt)),
		)
		if info.Namespace != "" {
			attrs = append(attrs, attribute.String("temporal.namespace", info.Namespace))
		}
		if info.TaskQueue != "" {
			attrs = append(attrs, attribute.String("temporal.task_queue", info.TaskQueue))
		}
		if info.WorkflowType != nil && info.WorkflowType.Name != "" {
			attrs = append(attrs, attribute.String("temporal.workflow.type", info.WorkflowType.Name))
		}
		if info.WorkflowExecution.ID != "" {
			attrs = append(attrs, attribute.String("temporal.workflow.id", info.WorkflowExecution.ID))
		}
		if info.WorkflowExecution.RunID != "" {
			attrs = append(attrs, attribute.String("temporal.workflow.run_id", info.WorkflowExecution.RunID))
		}
	} else {
		if name, ok := ctx.Value(temporalActivityNameKey{}).(string); ok && name != "" {
			actName = name
		}
		attrs = append(attrs, attribute.String("temporal.activity.name", actName))
	}

	ctx, span := otel.Tracer("agentbaseline/temporal").Start(
		ctx,
		"temporal.activity "+actName,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(attrs...),
	)
	defer span.End()

	if a.Next == nil {
		return nil, nil
	}

	res, err := a.Next.ExecuteActivity(ctx, in)
	if err != nil {
		redacted := RedactError(err)
		span.SetAttributes(
			attribute.Bool("error", true),
			attribute.String("error.type", RedactString(fmt.Sprintf("%T", err))),
		)
		span.SetStatus(codes.Error, redacted)
		span.RecordError(errors.New(redacted))
	}
	return res, err
}

type workflowTracingInterceptor struct {
	interceptor.WorkflowInboundInterceptorBase
}

func (w *workflowTracingInterceptor) Init(outbound interceptor.WorkflowOutboundInterceptor) error {
	if outbound == nil {
		return nil
	}
	wrapped := &workflowOutboundTracingInterceptor{
		WorkflowOutboundInterceptorBase: interceptor.WorkflowOutboundInterceptorBase{Next: outbound},
	}
	return w.Next.Init(wrapped)
}

func (w *workflowTracingInterceptor) ExecuteWorkflow(
	ctx workflow.Context,
	in *interceptor.ExecuteWorkflowInput,
) (any, error) {
	if ctx != nil && !WorkflowSpanContext(ctx).IsValid() {
		ctx = extractTraceToWorkflowFromHeaders(ctx)
	}
	if w.Next == nil {
		return nil, nil
	}
	return w.Next.ExecuteWorkflow(ctx, in)
}

type workflowOutboundTracingInterceptor struct {
	interceptor.WorkflowOutboundInterceptorBase
}

func (w *workflowOutboundTracingInterceptor) ExecuteActivity(
	ctx workflow.Context,
	activityType string,
	args ...any,
) workflow.Future {
	injectWorkflowSpanToHeaders(ctx)
	return w.Next.ExecuteActivity(ctx, activityType, args...)
}

func (w *workflowOutboundTracingInterceptor) ExecuteLocalActivity(
	ctx workflow.Context,
	activityType string,
	args ...any,
) workflow.Future {
	injectWorkflowSpanToHeaders(ctx)
	return w.Next.ExecuteLocalActivity(ctx, activityType, args...)
}

func injectWorkflowSpanToHeaders(ctx workflow.Context) {
	headers := interceptor.WorkflowHeader(ctx)
	if headers == nil {
		return
	}
	if _, exists := headers[traceparentHeader]; exists {
		return
	}
	carrier := propagation.MapCarrier{}
	if sc := WorkflowSpanContext(ctx); sc.IsValid() {
		propagation.TraceContext{}.Inject(trace.ContextWithSpanContext(context.Background(), sc), carrier)
	}
	if carrier.Get(traceparentHeader) == "" {
		if tp, ok := ctx.Value(traceparentWfKey{}).(string); ok && tp != "" {
			carrier[traceparentHeader] = tp
		} else if tp, ok := ctx.Value(traceparentCtxKey{}).(string); ok && tp != "" {
			carrier[traceparentHeader] = tp
		}
	}
	if carrier.Get(tracestateHeader) == "" {
		if ts, ok := ctx.Value(tracestateWfKey{}).(string); ok && ts != "" {
			carrier[tracestateHeader] = ts
		} else if ts, ok := ctx.Value(tracestateCtxKey{}).(string); ok && ts != "" {
			carrier[tracestateHeader] = ts
		}
	}
	if tp := carrier.Get(traceparentHeader); tp != "" {
		if payload, err := converter.GetDefaultDataConverter().ToPayload(tp); err == nil {
			headers[traceparentHeader] = payload
		}
	}
	if ts := carrier.Get(tracestateHeader); ts != "" {
		if payload, err := converter.GetDefaultDataConverter().ToPayload(ts); err == nil {
			headers[tracestateHeader] = payload
		}
	}
}

func extractTraceFromActivityHeaders(ctx context.Context) context.Context {
	headers := interceptor.Header(ctx)
	if len(headers) == 0 {
		return ctx
	}
	dc := converter.GetDefaultDataConverter()
	var tp, ts string
	if payload, ok := headers[traceparentHeader]; ok && payload != nil {
		_ = dc.FromPayload(payload, &tp)
	} else if payload, ok := headers["TRACEPARENT"]; ok && payload != nil {
		_ = dc.FromPayload(payload, &tp)
	}
	if payload, ok := headers[tracestateHeader]; ok && payload != nil {
		_ = dc.FromPayload(payload, &ts)
	} else if payload, ok := headers["TRACESTATE"]; ok && payload != nil {
		_ = dc.FromPayload(payload, &ts)
	}
	tp = strings.TrimSpace(tp)
	ts = strings.TrimSpace(ts)
	if tp == "" {
		return ctx
	}
	ctx = context.WithValue(ctx, traceparentCtxKey{}, tp)
	if ts != "" {
		ctx = context.WithValue(ctx, tracestateCtxKey{}, ts)
	}
	carrier := propagation.MapCarrier{traceparentHeader: tp}
	if ts != "" {
		carrier[tracestateHeader] = ts
	}
	return propagation.TraceContext{}.Extract(ctx, carrier)
}

func extractTraceToWorkflowFromHeaders(ctx workflow.Context) workflow.Context {
	headers := interceptor.WorkflowHeader(ctx)
	if len(headers) == 0 {
		return ctx
	}
	dc := converter.GetDefaultDataConverter()
	var tp, ts string
	if payload, ok := headers[traceparentHeader]; ok && payload != nil {
		_ = dc.FromPayload(payload, &tp)
	} else if payload, ok := headers["TRACEPARENT"]; ok && payload != nil {
		_ = dc.FromPayload(payload, &tp)
	}
	if payload, ok := headers[tracestateHeader]; ok && payload != nil {
		_ = dc.FromPayload(payload, &ts)
	} else if payload, ok := headers["TRACESTATE"]; ok && payload != nil {
		_ = dc.FromPayload(payload, &ts)
	}
	tp = strings.TrimSpace(tp)
	ts = strings.TrimSpace(ts)
	if tp == "" {
		return ctx
	}
	ctx = workflow.WithValue(ctx, traceparentWfKey{}, tp)
	ctx = workflow.WithValue(ctx, traceparentCtxKey{}, tp)
	if ts != "" {
		ctx = workflow.WithValue(ctx, tracestateWfKey{}, ts)
		ctx = workflow.WithValue(ctx, tracestateCtxKey{}, ts)
	}
	carrier := propagation.MapCarrier{traceparentHeader: tp}
	if ts != "" {
		carrier[tracestateHeader] = ts
	}
	extracted := propagation.TraceContext{}.Extract(context.Background(), carrier)
	if sc := trace.SpanContextFromContext(extracted); sc.IsValid() {
		ctx = workflow.WithValue(ctx, spanContextWfKey{}, sc)
	}
	return ctx
}

func safeActivityInfo(ctx context.Context) (info activity.Info, ok bool) {
	defer func() {
		if recover() != nil {
			info = activity.Info{}
			ok = false
		}
	}()
	if !activity.IsActivity(ctx) {
		return activity.Info{}, false
	}
	return activity.GetInfo(ctx), true
}
