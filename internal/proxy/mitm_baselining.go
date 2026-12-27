package proxy

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar-policy/cedar-go"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/policy"
)

// Grant is a time-bounded task delegation for a bound sandbox.
type Grant struct {
	SandboxID string
	Profile   string
	RunID     string
	ExpiresAt time.Time
}

// EgressRequest is the evaluated view of one outbound guest HTTP call.
type EgressRequest struct {
	SandboxID   string
	RunID       string
	Profile     string
	Method      string
	Host        string
	Path        string
	TLS         bool
	Model       string
	PackageName string
}

// Decision is the outcome of a policy evaluation.
type Decision struct {
	Allowed bool
	Mode    policy.Mode
	Reason  string
	RunID   string
	Profile string
}

// PolicyRuntime evaluates Cedar policies with atomic hot-reload and
// TTL-bounded timed baseline expansion windows.
type PolicyRuntime struct {
	policies atomic.Pointer[cedar.PolicySet]

	applyMu         sync.Mutex // serializes merge+write+reload of the policy file
	mu              sync.Mutex
	baselineWindows map[string]time.Time // profile -> expiry
	grants          map[string]Grant     // sandboxID -> grant

	Baseliner *policy.Baseliner
	Ledger    *audit.Ledger
	Log       *slog.Logger
	PolicySrc string // path of the active policy file (for audit reasons)
}

// NewPolicyRuntime loads the initial policy document and validates it.
func NewPolicyRuntime(policyPath string, b *policy.Baseliner, l *audit.Ledger, log *slog.Logger) (*PolicyRuntime, error) {
	ps, err := policy.LoadPolicySet(policyPath)
	if err != nil {
		return nil, err
	}
	if err := policy.ValidatePolicySet(ps); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	rt := newPolicyRuntime(b, l, log)
	rt.policies.Store(ps)
	rt.PolicySrc = policyPath
	return rt, nil
}

// NewPolicyRuntimeInline builds a runtime from an in-memory Cedar document
// (used by tests and the discovery profile).
func NewPolicyRuntimeInline(doc string, b *policy.Baseliner, l *audit.Ledger, log *slog.Logger) (*PolicyRuntime, error) {
	ps, err := cedar.NewPolicySetFromBytes("inline.cedar", []byte(doc))
	if err != nil {
		return nil, err
	}
	if err := policy.ValidatePolicySet(ps); err != nil {
		return nil, err
	}
	if err := policy.ValidatePolicySet(ps); err != nil {
		return nil, err
	}
	rt := newPolicyRuntime(b, l, log)
	rt.policies.Store(ps)
	return rt, nil
}

func newPolicyRuntime(b *policy.Baseliner, l *audit.Ledger, log *slog.Logger) *PolicyRuntime {
	if log == nil {
		log = slog.Default()
	}
	return &PolicyRuntime{
		baselineWindows: map[string]time.Time{},
		grants:          map[string]Grant{},
		Baseliner:       b,
		Ledger:          l,
		Log:             log,
	}
}

// Reload swaps in a validated policy document (SIGHUP handler path).
func (rt *PolicyRuntime) Reload(path string) error {
	ps, err := policy.LoadPolicySet(path)
	if err != nil {
		return err
	}
	if err := policy.ValidatePolicySet(ps); err != nil {
		return err
	}
	rt.applyMu.Lock()
	rt.policies.Store(ps)
	rt.PolicySrc = path
	rt.applyMu.Unlock()
	rt.Log.Info("policy reloaded", "policy.path", path)
	return nil
}

// ApplyAndReload merges candidate rules into the policy file and swaps the
// in-memory set atomically. Serializes with Reload so concurrent applies
// and SIGHUP reloads cannot clobber each other.
func (rt *PolicyRuntime) ApplyAndReload(path string, sel []policy.CandidateRule, global bool) error {
	rt.applyMu.Lock()
	defer rt.applyMu.Unlock()
	doc, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	merged := policy.PromoteRules(string(doc), sel, global)
	ps, err := cedar.NewPolicySetFromBytes(path, []byte(merged))
	if err != nil {
		return err
	}
	if err := policy.ValidatePolicySet(ps); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(merged), 0o644); err != nil {
		return err
	}
	rt.policies.Store(ps)
	rt.PolicySrc = path
	rt.Log.Info("policy applied", "policy.path", path, "rules", len(sel))
	return nil
}

// BindGrant registers the time-bounded delegation for a claimed sandbox.
func (rt *PolicyRuntime) BindGrant(g Grant) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.grants[g.SandboxID] = g
}

// UnbindGrant removes the delegation on teardown.
func (rt *PolicyRuntime) UnbindGrant(sandboxID string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.grants, sandboxID)
}

// GrantBaselineWindow opens a TTL window during which default-denied egress
// for the profile is allowed and recorded as baseline_expand.
func (rt *PolicyRuntime) GrantBaselineWindow(profile string, ttl time.Duration) time.Time {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	exp := time.Now().Add(ttl)
	rt.baselineWindows[profile] = exp
	return exp
}

// RevokeBaselineWindow closes the window (deferred by callers).
func (rt *PolicyRuntime) RevokeBaselineWindow(profile string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.baselineWindows, profile)
}

func (rt *PolicyRuntime) baselineWindowActive(profile string) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	exp, ok := rt.baselineWindows[profile]
	return ok && time.Now().Before(exp)
}

func (rt *PolicyRuntime) grantFor(sandboxID string) (Grant, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	g, ok := rt.grants[sandboxID]
	return g, ok
}

// EvaluateAndRecord performs the TECHSPEC §2.2 step-3 decision: explicit
// forbid always blocks; permit passes; default-deny is rescued only by an
// active approved baseline window. Every outcome is recorded to the
// baseliner and (best-effort) the audit ledger.
func (rt *PolicyRuntime) EvaluateAndRecord(ctx context.Context, er EgressRequest) Decision {
	g, ok := rt.grantFor(er.SandboxID)
	if !ok {
		return rt.finish(ctx, er, Decision{Allowed: false, Mode: policy.ModeEnforceNoGrant, Reason: "no active grant for sandbox"})
	}
	if !time.Now().Before(g.ExpiresAt) {
		return rt.finish(ctx, er, Decision{Allowed: false, Mode: policy.ModeEnforceDeny, Reason: "grant expired"})
	}
	er.RunID = g.RunID
	er.Profile = g.Profile

	decisionOut := func(d Decision) Decision {
		d.RunID, d.Profile = g.RunID, g.Profile
		return rt.finish(ctx, er, d)
	}

	principal := cedar.NewEntityUID("Sandbox", cedar.String(er.SandboxID))
	resource := cedar.NewEntityUID("Endpoint", cedar.String(er.Host))
	action := cedar.NewEntityUID("Action", cedar.String(er.Method))

	entities := cedar.EntityMap{
		principal: {
			UID: principal,
			Attributes: cedar.NewRecord(cedar.RecordMap{
				"run_id":     cedar.String(g.RunID),
				"profile":    cedar.String(g.Profile),
				"expires_at": cedar.Long(g.ExpiresAt.Unix()),
			}),
			Parents: cedar.NewEntityUIDSet(cedar.NewEntityUID("SandboxGroup", "all-workers")),
		},
		resource: {
			UID: resource,
			Attributes: cedar.NewRecord(cedar.RecordMap{
				"category": cedar.String(egressCategory(er)),
			}),
		},
	}

	tlsBool := cedar.False
	if er.TLS {
		tlsBool = cedar.True
	}
	ctxMap := cedar.RecordMap{
		"host": cedar.String(er.Host),
		"path": cedar.String(er.Path),
		"tls":  tlsBool,
		"now":  cedar.Long(time.Now().Unix()),
	}
	if er.Model != "" {
		ctxMap["model"] = cedar.String(er.Model)
	}
	if er.PackageName != "" {
		ctxMap["package_name"] = cedar.String(er.PackageName)
	}

	ps := rt.policies.Load()
	decision, diag := cedar.Authorize(ps, entities, cedar.Request{
		Principal: principal,
		Action:    action,
		Resource:  resource,
		Context:   cedar.NewRecord(ctxMap),
	})

	var d Decision
	switch {
	case decision == cedar.Deny && len(diag.Reasons) > 0:
		// An explicit forbid matched; this always blocks, even in windows.
		d = Decision{Allowed: false, Mode: policy.ModeEnforceForbid,
			Reason: "forbidden by " + string(diag.Reasons[0].PolicyID)}
	case decision == cedar.Allow:
		mode := policy.ModePermitted
		if rt.baselineWindowActive(er.Profile) {
			mode = policy.ModeBaselineAllow
		}
		d = Decision{Allowed: true, Mode: mode, Reason: "permitted"}
	default:
		if rt.baselineWindowActive(er.Profile) {
			d = Decision{Allowed: true, Mode: policy.ModeBaselineExpand,
				Reason: "baseline expansion window"}
		} else {
			d = Decision{Allowed: false, Mode: policy.ModeEnforceDeny,
				Reason: "default deny"}
		}
	}
	return decisionOut(d)
}

// finish records the observation and appends the audit record.
func (rt *PolicyRuntime) finish(ctx context.Context, er EgressRequest, d Decision) Decision {
	if rt.Baseliner != nil && d.Mode != policy.ModePermitted {
		_ = rt.Baseliner.Record(ctx, policy.Observation{
			RunID: er.RunID, SandboxID: er.SandboxID, Profile: er.Profile,
			Method: er.Method, Host: er.Host, Path: er.Path,
			Model: er.Model, PackageName: er.PackageName,
			Reason: d.Reason, Mode: d.Mode,
		})
	}
	if rt.Ledger != nil {
		rec, err := rt.Ledger.Append(ctx, audit.Record{
			RunID: er.RunID, SandboxID: er.SandboxID,
			Boundary: "network", Profile: er.Profile,
			Method: er.Method, Host: er.Host, Path: er.Path,
			Model: er.Model, PackageName: er.PackageName,
			Decision: string(d.Mode), Reason: d.Reason,
		})
		if err == nil {
			rt.Log.InfoContext(ctx, "egress decision",
				"boundary", "network", "run_id", er.RunID,
				"sandbox_id", er.SandboxID, "policy.profile", er.Profile,
				"policy.decision", string(d.Mode), "http.method", er.Method,
				"http.host", er.Host, "http.path", er.Path,
				"audit.seq", rec.Seq, "audit.hash", rec.Hash)
		}
	}
	return d
}

// egressCategory buckets hosts for the Endpoint.category attribute.
func egressCategory(er EgressRequest) string {
	switch {
	case er.Model != "":
		return "llm"
	case er.PackageName != "":
		return "package_registry"
	default:
		return "generic"
	}
}
