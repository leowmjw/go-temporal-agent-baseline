package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar-policy/cedar-go"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/policy"
	"github.com/leow/agentbaseline/internal/state"
	"github.com/leow/agentbaseline/internal/telemetry"
)

const (
	defaultBaselineLeaseID = "default"
	maxBaselineWindowTTL   = 2 * time.Hour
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
	RawQuery    string
	TLS         bool
	Model       string
	PackageName string
	TraceParent string
}

// Decision is the outcome of a policy evaluation.
type Decision struct {
	Allowed   bool
	Mode      policy.Mode
	Reason    string
	RunID     string
	Profile   string
	AuditSeq  int64
	AuditHash string
}

type windowLease struct {
	LeaseID       string
	Approver      string
	AllowWildcard bool
	ExpiresAt     time.Time
}

// PolicyRuntime evaluates Cedar policies with atomic hot-reload, durable
// grant & baseline-window persistence, and isolated per-lease timed baseline
// expansion windows.
type PolicyRuntime struct {
	policies atomic.Pointer[cedar.PolicySet]

	applyMu           sync.Mutex // serializes merge+write+reload of the policy file
	mu                sync.Mutex
	windowLeases      map[string]map[string]windowLease // profile -> leaseID -> lease
	grants            map[string]Grant                  // sandboxID -> grant
	allowedPolicyPath string
	blockedHosts      map[string]struct{}
	stateStore        *state.Store

	Baseliner *policy.Baseliner
	Ledger    *audit.Ledger
	Log       *slog.Logger
	PolicySrc string // path of the active policy file (for audit reasons)
}

// NewPolicyRuntime loads the initial policy document, strictly validates it,
// and pins allowedPolicyPath to policyPath so ApplyAndReload cannot write to
// arbitrary paths unless explicitly updated via SetAllowedPolicyPath.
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
	rt.allowedPolicyPath = policyPath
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
	rt := newPolicyRuntime(b, l, log)
	rt.policies.Store(ps)
	return rt, nil
}

func newPolicyRuntime(b *policy.Baseliner, l *audit.Ledger, log *slog.Logger) *PolicyRuntime {
	if log == nil {
		log = slog.Default()
	}
	return &PolicyRuntime{
		windowLeases: map[string]map[string]windowLease{},
		grants:       map[string]Grant{},
		Baseliner:    b,
		Ledger:       l,
		Log:          log,
	}
}

// SetAllowedPolicyPath restricts ApplyAndReload / ApplyAndReloadWithGuard to
// writing only to path (after filepath.Clean). Empty path disables the check.
func (rt *PolicyRuntime) SetAllowedPolicyPath(path string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.allowedPolicyPath = path
}

// SetBlockedHosts configures hostnames unconditionally denied in EvaluateAndRecord
// (even during discovery or baseline expansion windows).
func (rt *PolicyRuntime) SetBlockedHosts(hosts []string) {
	set := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		norm := normalizeBrokerHost(h)
		if norm != "" {
			set[norm] = struct{}{}
		}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.blockedHosts = set
}

// SetStateStore attaches a durable SQLite state store, restores non-expired
// grants and active baseline windows, and persists subsequent mutations.
func (rt *PolicyRuntime) SetStateStore(st *state.Store) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.stateStore = st
	if st == nil {
		return
	}
	if rt.windowLeases == nil {
		rt.windowLeases = map[string]map[string]windowLease{}
	}
	if rt.grants == nil {
		rt.grants = map[string]Grant{}
	}
	ctx := context.Background()
	now := time.Now()

	restoredGrants, err := st.ListGrants(ctx)
	profilesToHydrate := map[string]struct{}{"*": {}}
	for prof := range rt.windowLeases {
		profilesToHydrate[prof] = struct{}{}
	}
	if err == nil {
		for _, g := range restoredGrants {
			if g.SandboxID == "" {
				continue
			}
			rt.grants[g.SandboxID] = Grant{
				SandboxID: g.SandboxID,
				Profile:   g.Profile,
				RunID:     g.RunID,
				ExpiresAt: g.ExpiresAt,
			}
			if g.Profile != "" {
				profilesToHydrate[g.Profile] = struct{}{}
			}
		}
	}
	for prof := range profilesToHydrate {
		rt.hydrateProfileWindowsLocked(ctx, prof, now)
	}
}

// hydrateProfileWindowsLocked reads active baseline windows for profile from
// rt.stateStore into rt.windowLeases. Caller must hold rt.mu.
func (rt *PolicyRuntime) hydrateProfileWindowsLocked(ctx context.Context, profile string, now time.Time) {
	if rt.stateStore == nil || profile == "" {
		return
	}
	recs, err := rt.stateStore.GetActiveBaselineWindows(ctx, profile, now)
	if err != nil {
		return
	}
	if len(recs) == 0 {
		return
	}
	if rt.windowLeases == nil {
		rt.windowLeases = map[string]map[string]windowLease{}
	}
	if rt.windowLeases[profile] == nil {
		rt.windowLeases[profile] = map[string]windowLease{}
	}
	for _, rec := range recs {
		if !now.Before(rec.ExpiresAt) {
			continue
		}
		leaseID := rec.LeaseID
		if leaseID == "" {
			leaseID = defaultBaselineLeaseID
		}
		rt.windowLeases[profile][leaseID] = windowLease{
			LeaseID:       leaseID,
			Approver:      rec.Approver,
			AllowWildcard: rec.AllowWildcard,
			ExpiresAt:     rec.ExpiresAt,
		}
	}
}

// Reload strictly validates a policy file on disk (including mandatory forbid
// guardrails) and atomically swaps it into memory.
func (rt *PolicyRuntime) Reload(path string) error {
	if err := policy.ValidatePolicyFileStrict(path); err != nil {
		return err
	}
	ps, err := policy.LoadPolicySet(path)
	if err != nil {
		return err
	}
	rt.applyMu.Lock()
	rt.policies.Store(ps)
	rt.PolicySrc = path
	rt.applyMu.Unlock()
	if rt.Log != nil {
		rt.Log.Info("policy reloaded", "policy.path", path)
	}
	return nil
}

// ApplyAndReload merges candidate rules into the policy file and swaps the
// in-memory set atomically. Delegates to ApplyAndReloadWithGuard with
// allowGlobal=global for backward compatibility.
func (rt *PolicyRuntime) ApplyAndReload(path string, sel []policy.CandidateRule, global bool) error {
	return rt.ApplyAndReloadWithGuard(path, sel, global, global)
}

// ApplyAndReloadWithGuard verifies the target path and global promotion
// authorization, validates the promoted document strictly (including mandatory
// guardrails), writes the updated policy file atomically via temp file + Sync +
// Rename, and swaps the in-memory PolicySet atomically.
func (rt *PolicyRuntime) ApplyAndReloadWithGuard(path string, sel []policy.CandidateRule, global bool, allowGlobal bool) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("policy path not allowed: empty path")
	}
	rt.mu.Lock()
	allowedPath := rt.allowedPolicyPath
	rt.mu.Unlock()
	if allowedPath != "" && filepath.Clean(path) != filepath.Clean(allowedPath) {
		return fmt.Errorf("policy path not allowed: %s", path)
	}
	if global && !allowGlobal {
		return fmt.Errorf("proxy: global policy promotion not authorized")
	}

	rt.applyMu.Lock()
	defer rt.applyMu.Unlock()

	doc, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	merged := policy.PromoteRules(string(doc), sel, global)
	if err := policy.ValidatePromotedDocument(merged); err != nil {
		return err
	}
	ps, err := cedar.NewPolicySetFromBytes(path, []byte(merged))
	if err != nil {
		return err
	}
	if err := policy.ValidatePolicySet(ps); err != nil {
		return err
	}
	if err := atomicWritePolicyFile(path, []byte(merged)); err != nil {
		return err
	}
	rt.policies.Store(ps)
	rt.PolicySrc = path
	rt.logger().Info("policy applied", "policy.path", path, "rules", len(sel), "global", global)
	return nil
}

func (rt *PolicyRuntime) logger() *slog.Logger {
	if rt.Log != nil {
		return rt.Log
	}
	return slog.Default()
}

func atomicWritePolicyFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".policy-*.cedar.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// BindGrant registers the time-bounded delegation for a claimed sandbox and
// persists it to stateStore when configured.
func (rt *PolicyRuntime) BindGrant(g Grant) {
	if g.SandboxID == "" {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.grants == nil {
		rt.grants = map[string]Grant{}
	}
	rt.grants[g.SandboxID] = g
	if rt.stateStore != nil {
		_ = rt.stateStore.SaveGrant(context.Background(), state.GrantRecord{
			SandboxID: g.SandboxID,
			Profile:   g.Profile,
			RunID:     g.RunID,
			ExpiresAt: g.ExpiresAt,
		})
	}
}

// UnbindGrant removes the delegation on teardown from memory and stateStore.
func (rt *PolicyRuntime) UnbindGrant(sandboxID string) {
	if sandboxID == "" {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.grants, sandboxID)
	if rt.stateStore != nil {
		_ = rt.stateStore.DeleteGrant(context.Background(), sandboxID)
	}
}

// GrantBaselineWindow opens a default TTL lease for profile. Wildcard profile
// "*" is rejected unless explicitly granted via GrantBaselineWindowWithLease
// with allowWildcard=true.
func (rt *PolicyRuntime) GrantBaselineWindow(profile string, ttl time.Duration) time.Time {
	return rt.GrantBaselineWindowWithLease(profile, defaultBaselineLeaseID, "unspecified", ttl, false)
}

// GrantBaselineWindowWithLease opens (or refreshes) a specific TTL-bounded
// baseline expansion lease on profile. Concurrent leases with distinct leaseIDs
// do not clobber each other. TTL is capped at 2 hours. Wildcard profile "*" is
// rejected unless allowWildcard is true.
func (rt *PolicyRuntime) GrantBaselineWindowWithLease(profile, leaseID, approver string, ttl time.Duration, allowWildcard bool) time.Time {
	if profile == "" || ttl <= 0 {
		return time.Time{}
	}
	if profile == "*" && !allowWildcard {
		if rt.Log != nil {
			rt.Log.Warn("rejected wildcard baseline window without explicit allowWildcard")
		}
		return time.Time{}
	}
	if ttl > maxBaselineWindowTTL {
		ttl = maxBaselineWindowTTL
	}
	if leaseID == "" {
		leaseID = defaultBaselineLeaseID
	}
	if approver == "" {
		approver = "unspecified"
	}

	exp := time.Now().Add(ttl)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.windowLeases == nil {
		rt.windowLeases = map[string]map[string]windowLease{}
	}
	if rt.windowLeases[profile] == nil {
		rt.windowLeases[profile] = map[string]windowLease{}
	}
	rt.windowLeases[profile][leaseID] = windowLease{
		LeaseID:       leaseID,
		Approver:      approver,
		AllowWildcard: allowWildcard,
		ExpiresAt:     exp,
	}
	if rt.stateStore != nil {
		_ = rt.stateStore.SaveBaselineWindow(context.Background(), state.BaselineWindowRecord{
			Profile:       profile,
			LeaseID:       leaseID,
			Approver:      approver,
			AllowWildcard: allowWildcard,
			ExpiresAt:     exp,
		})
	}
	return exp
}

// RevokeBaselineWindow closes all baseline window leases for profile in both
// memory and stateStore.
func (rt *PolicyRuntime) RevokeBaselineWindow(profile string) {
	if profile == "" {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.windowLeases, profile)
	if rt.stateStore != nil {
		_ = rt.stateStore.DeleteBaselineWindowsByProfile(context.Background(), profile)
	}
}

// RevokeBaselineWindowLease revokes only the specified leaseID on profile,
// leaving any other concurrent leases on the same profile intact in memory and
// stateStore.
func (rt *PolicyRuntime) RevokeBaselineWindowLease(profile, leaseID string) {
	if profile == "" {
		return
	}
	if leaseID == "" {
		leaseID = defaultBaselineLeaseID
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if leases, ok := rt.windowLeases[profile]; ok {
		delete(leases, leaseID)
		if len(leases) == 0 {
			delete(rt.windowLeases, profile)
		}
	}
	if rt.stateStore != nil {
		_ = rt.stateStore.DeleteBaselineWindowLease(context.Background(), profile, leaseID)
	}
}

func (rt *PolicyRuntime) baselineWindowActive(profile string) bool {
	now := time.Now()
	rt.mu.Lock()
	defer rt.mu.Unlock()

	// 1. Exact profile match in memory.
	if rt.hasActiveExactLeaseLocked(profile, now) {
		return true
	}
	// 2. Wildcard "*" only when an active lease explicitly has allowWildcard=true.
	if profile != "*" && rt.hasActiveWildcardLeaseLocked(now) {
		return true
	}
	// 3. Fallback hydrate from stateStore in case another runtime persisted windows.
	if rt.stateStore != nil {
		ctx := context.Background()
		rt.hydrateProfileWindowsLocked(ctx, profile, now)
		if profile != "*" {
			rt.hydrateProfileWindowsLocked(ctx, "*", now)
		}
		if rt.hasActiveExactLeaseLocked(profile, now) {
			return true
		}
		if profile != "*" && rt.hasActiveWildcardLeaseLocked(now) {
			return true
		}
	}
	return false
}

func (rt *PolicyRuntime) hasActiveExactLeaseLocked(profile string, now time.Time) bool {
	leases, ok := rt.windowLeases[profile]
	if !ok {
		return false
	}
	for id, l := range leases {
		if now.Before(l.ExpiresAt) {
			return true
		}
		delete(leases, id)
	}
	if len(leases) == 0 {
		delete(rt.windowLeases, profile)
	}
	return false
}

func (rt *PolicyRuntime) hasActiveWildcardLeaseLocked(now time.Time) bool {
	leases, ok := rt.windowLeases["*"]
	if !ok {
		return false
	}
	for id, l := range leases {
		if !now.Before(l.ExpiresAt) {
			delete(leases, id)
			continue
		}
		if l.AllowWildcard {
			return true
		}
	}
	if len(leases) == 0 {
		delete(rt.windowLeases, "*")
	}
	return false
}

func (rt *PolicyRuntime) grantFor(sandboxID string) (Grant, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if g, ok := rt.grants[sandboxID]; ok {
		return g, true
	}
	if rt.stateStore != nil && sandboxID != "" {
		rec, ok, err := rt.stateStore.GetGrant(context.Background(), sandboxID)
		if err == nil && ok {
			g := Grant{
				SandboxID: rec.SandboxID,
				Profile:   rec.Profile,
				RunID:     rec.RunID,
				ExpiresAt: rec.ExpiresAt,
			}
			if rt.grants == nil {
				rt.grants = map[string]Grant{}
			}
			rt.grants[sandboxID] = g
			return g, true
		}
	}
	return Grant{}, false
}

// EvaluateAndRecord performs the TECHSPEC §2.2 step-3 decision: blocked SSRF
// hosts and explicit forbids always block; Cedar evaluation errors fail closed
// (even inside baseline windows); permit passes; default-deny is rescued only by
// an active approved baseline window. Every outcome is recorded to the baseliner
// and audited/logged as a wide event.
func (rt *PolicyRuntime) EvaluateAndRecord(ctx context.Context, er EgressRequest) Decision {
	er.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(er.Host), "."))
	er.Method = strings.ToUpper(strings.TrimSpace(er.Method))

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

	// Defense in depth: always block SSRF / metadata / loopback / configured Temporal hosts before Cedar.
	if reason := BlockedHostReason(er.Host); reason != "" {
		return decisionOut(Decision{
			Allowed: false,
			Mode:    policy.ModeEnforceForbid,
			Reason:  "blocked host: " + reason,
		})
	}
	if rt.isExplicitlyBlockedHost(er.Host) {
		return decisionOut(Decision{
			Allowed: false,
			Mode:    policy.ModeEnforceForbid,
			Reason:  "blocked host: configured control-plane endpoint",
		})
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
	if ps == nil {
		return decisionOut(Decision{
			Allowed: false,
			Mode:    policy.ModeEnforceDeny,
			Reason:  "policy evaluation error: nil policy set",
		})
	}
	decision, diag := cedar.Authorize(ps, entities, cedar.Request{
		Principal: principal,
		Action:    action,
		Resource:  resource,
		Context:   cedar.NewRecord(ctxMap),
	})

	var d Decision
	switch {
	case len(diag.Errors) > 0:
		// CRITICAL: Fail closed on ANY Cedar evaluation error — never fail open into baseline expansion.
		detail := fmt.Sprintf("%v", diag.Errors[0])
		d = Decision{
			Allowed: false,
			Mode:    policy.ModeEnforceDeny,
			Reason:  "policy evaluation error: " + detail,
		}
	case decision == cedar.Deny && len(diag.Reasons) > 0:
		// An explicit forbid matched; this always blocks, even in windows.
		d = Decision{
			Allowed: false,
			Mode:    policy.ModeEnforceForbid,
			Reason:  "forbidden by " + string(diag.Reasons[0].PolicyID),
		}
	case decision == cedar.Allow:
		mode := policy.ModePermitted
		if rt.baselineWindowActive(er.Profile) {
			mode = policy.ModeBaselineAllow
		}
		d = Decision{Allowed: true, Mode: mode, Reason: "permitted"}
	default:
		if rt.baselineWindowActive(er.Profile) {
			d = Decision{
				Allowed: true,
				Mode:    policy.ModeBaselineExpand,
				Reason:  "baseline expansion window",
			}
		} else {
			d = Decision{
				Allowed: false,
				Mode:    policy.ModeEnforceDeny,
				Reason:  "default deny",
			}
		}
	}
	return decisionOut(d)
}

// finish records the observation, appends the audit record (BoundaryNetwork),
// and ALWAYS emits a wide structured slog event even if Ledger.Append fails.
func (rt *PolicyRuntime) finish(ctx context.Context, er EgressRequest, d Decision) Decision {
	if traceID, _ := telemetry.TraceIDs(ctx); traceID == "" && er.TraceParent != "" {
		ctx = telemetry.ExtractTraceParent(ctx, er.TraceParent)
	}
	traceID, spanID := telemetry.TraceIDs(ctx)
	redactedPath := telemetry.RedactURLPath(er.Path)

	if rt.Baseliner != nil && d.Mode != policy.ModePermitted {
		_ = rt.Baseliner.Record(ctx, policy.Observation{
			RunID:       er.RunID,
			SandboxID:   er.SandboxID,
			Profile:     er.Profile,
			Method:      er.Method,
			Host:        er.Host,
			Path:        redactedPath,
			Query:       er.RawQuery,
			Model:       er.Model,
			PackageName: er.PackageName,
			Reason:      d.Reason,
			Mode:        d.Mode,
		})
	}

	var ledgerErr error
	if rt.Ledger != nil {
		rec, err := rt.Ledger.Append(ctx, audit.Record{
			RunID:       er.RunID,
			SandboxID:   er.SandboxID,
			TraceID:     traceID,
			SpanID:      spanID,
			Boundary:    audit.BoundaryNetwork,
			Profile:     er.Profile,
			Method:      er.Method,
			Host:        er.Host,
			Path:        redactedPath,
			Model:       er.Model,
			PackageName: er.PackageName,
			Decision:    string(d.Mode),
			Reason:      d.Reason,
		})
		if err != nil {
			ledgerErr = err
		} else {
			d.AuditSeq = rec.Seq
			d.AuditHash = rec.Hash
		}
	}

	if rt.Log != nil {
		attrs := []any{
			"trace_id", traceID,
			"span_id", spanID,
			"run_id", er.RunID,
			"sandbox_id", er.SandboxID,
			"boundary", audit.BoundaryNetwork,
			"policy.profile", er.Profile,
			"policy.decision", string(d.Mode),
			"http.method", er.Method,
			"http.host", er.Host,
			"http.path", redactedPath,
			"audit.seq", d.AuditSeq,
			"audit.hash", d.AuditHash,
		}
		if ledgerErr != nil {
			attrs = append(attrs, "error", ledgerErr.Error())
		}
		rt.Log.InfoContext(ctx, "egress decision", attrs...)
	}
	return d
}

func (rt *PolicyRuntime) isExplicitlyBlockedHost(host string) bool {
	norm := normalizeBrokerHost(host)
	if norm == "" {
		return false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	_, ok := rt.blockedHosts[norm]
	return ok
}

// RecordUsageEvent appends a metered LLM token/cost delta record into the
// tamper-evident audit ledger (BoundarySupplyChain) and emits a wide structured
// slog event with correlated trace IDs.
func (rt *PolicyRuntime) RecordUsageEvent(ctx context.Context, er EgressRequest, tokensIn, tokensOut, costMicroUSD int64) {
	if traceID, _ := telemetry.TraceIDs(ctx); traceID == "" && er.TraceParent != "" {
		ctx = telemetry.ExtractTraceParent(ctx, er.TraceParent)
	}
	traceID, spanID := telemetry.TraceIDs(ctx)
	redactedPath := telemetry.RedactURLPath(er.Path)

	var (
		auditSeq  int64
		auditHash string
		ledgerErr error
	)
	if rt.Ledger != nil {
		rec, err := rt.Ledger.Append(ctx, audit.Record{
			RunID:        er.RunID,
			SandboxID:    er.SandboxID,
			TraceID:      traceID,
			SpanID:       spanID,
			Boundary:     audit.BoundarySupplyChain,
			Profile:      er.Profile,
			Method:       er.Method,
			Host:         er.Host,
			Path:         redactedPath,
			Model:        er.Model,
			PackageName:  er.PackageName,
			Decision:     "permitted",
			Reason:       "llm usage metered",
			TokensIn:     tokensIn,
			TokensOut:    tokensOut,
			CostMicroUSD: costMicroUSD,
		})
		if err != nil {
			ledgerErr = err
		} else {
			auditSeq = rec.Seq
			auditHash = rec.Hash
		}
	}

	if rt.Log != nil {
		attrs := []any{
			"trace_id", traceID,
			"span_id", spanID,
			"run_id", er.RunID,
			"sandbox_id", er.SandboxID,
			"boundary", audit.BoundarySupplyChain,
			"policy.profile", er.Profile,
			"gen_ai.request.model", er.Model,
			"http.host", er.Host,
			"tokens_in", tokensIn,
			"tokens_out", tokensOut,
			"agentbaseline.cost_micro_usd", costMicroUSD,
			"audit.seq", auditSeq,
			"audit.hash", auditHash,
		}
		if ledgerErr != nil {
			attrs = append(attrs, "error", ledgerErr.Error())
		}
		rt.Log.InfoContext(ctx, "llm usage metered", attrs...)
	}
}

// RecordIdentityEvent appends an identity-boundary audit record (BoundaryIdentity)
// and emits a wide structured slog event for credential verification outcomes.
func (rt *PolicyRuntime) RecordIdentityEvent(ctx context.Context, er EgressRequest, allowed bool, reason string) Decision {
	if traceID, _ := telemetry.TraceIDs(ctx); traceID == "" && er.TraceParent != "" {
		ctx = telemetry.ExtractTraceParent(ctx, er.TraceParent)
	}
	traceID, spanID := telemetry.TraceIDs(ctx)
	redactedPath := telemetry.RedactURLPath(er.Path)

	mode := policy.ModeIdentityDeny
	if allowed {
		mode = policy.ModePermitted
	}
	d := Decision{
		Allowed: allowed,
		Mode:    mode,
		Reason:  reason,
		RunID:   er.RunID,
		Profile: er.Profile,
	}

	var ledgerErr error
	if rt.Ledger != nil {
		rec, err := rt.Ledger.Append(ctx, audit.Record{
			RunID:     er.RunID,
			SandboxID: er.SandboxID,
			TraceID:   traceID,
			SpanID:    spanID,
			Boundary:  audit.BoundaryIdentity,
			Profile:   er.Profile,
			Method:    er.Method,
			Host:      er.Host,
			Path:      redactedPath,
			Decision:  string(mode),
			Reason:    reason,
		})
		if err != nil {
			ledgerErr = err
		} else {
			d.AuditSeq = rec.Seq
			d.AuditHash = rec.Hash
		}
	}

	if rt.Log != nil {
		attrs := []any{
			"trace_id", traceID,
			"span_id", spanID,
			"run_id", er.RunID,
			"sandbox_id", er.SandboxID,
			"boundary", audit.BoundaryIdentity,
			"policy.profile", er.Profile,
			"policy.decision", string(mode),
			"http.method", er.Method,
			"http.host", er.Host,
			"http.path", redactedPath,
			"audit.seq", d.AuditSeq,
			"audit.hash", d.AuditHash,
			"reason", reason,
		}
		if ledgerErr != nil {
			attrs = append(attrs, "error", ledgerErr.Error())
		}
		rt.Log.InfoContext(ctx, "identity decision", attrs...)
	}
	return d
}

// egressCategory buckets hosts for the Endpoint.category attribute.
func egressCategory(er EgressRequest) string {
	switch {
	case er.Model != "" || isLLMEndpoint(er.Host, er.Method, er.Path):
		return "llm"
	case er.PackageName != "":
		return "package_registry"
	default:
		return "generic"
	}
}
