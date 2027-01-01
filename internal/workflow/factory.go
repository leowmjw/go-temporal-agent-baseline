// Package workflow implements the AgentBaseline Level 2 Temporal workflows:
// the single-service factory run and the admin policy-governance loop.
// Activity dependencies are anonymous struct function fields so
// go.temporal.io/sdk/testsuite swaps hypervisor/filesystem calls inline.
package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.temporal.io/sdk/log"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	execpkg "github.com/leow/agentbaseline/internal/exec"
	"github.com/leow/agentbaseline/internal/policy"
	"github.com/leow/agentbaseline/internal/telemetry"
)

// Default ceilings, budgets, and timeouts enforced across Level 2 workflows.
const (
	DefaultGrantTTL                 = 15 * time.Minute
	MaxGrantTTL                     = 4 * time.Hour
	DefaultTokenBudget        int64 = 200_000
	DefaultCostBudgetMicroUSD int64 = 5_000_000
	DefaultObservationWin           = 15 * time.Minute
	MaxObservationWin               = time.Hour
	DefaultApprovalTimeout          = time.Hour
	MaxApprovalTimeout              = 24 * time.Hour
)

// Stable Temporal activity names registered by Activities.ActivityNames.
const (
	ActivityAuthorizeAndSpawn     = "AuthorizeAndSpawn"
	ActivityExecAgentLoop         = "ExecAgentLoop"
	ActivityDestroySandbox        = "DestroySandbox"
	ActivityGrantBaselineWindow   = "GrantBaselineWindow"
	ActivityRevokeBaselineWindow  = "RevokeBaselineWindow"
	ActivityCollectCandidateRules = "CollectCandidateRules"
	ActivityApplyAndReloadRules   = "ApplyAndReloadRules"
	ActivityRecordWorkflowAudit   = "RecordWorkflowAudit"
	ActivityGetGovernancePolicy   = "GetGovernancePolicy"
)

// Store is a generic typed registry keyed by comparable K.
type Store[K comparable, V any] struct {
	mu sync.RWMutex
	m  map[K]V
}

// NewStore creates an empty store.
func NewStore[K comparable, V any]() *Store[K, V] {
	return &Store[K, V]{m: map[K]V{}}
}

// Get returns the value and whether it exists.
func (s *Store[K, V]) Get(k K) (V, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[k]
	return v, ok
}

// Set stores v under k.
func (s *Store[K, V]) Set(k K, v V) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
}

// Delete removes k.
func (s *Store[K, V]) Delete(k K) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
}

// List returns all keys.
func (s *Store[K, V]) List() []K {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]K, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	return out
}

// --- Contracts -----------------------------------------------------------

// SpawnRequest asks the host to claim and bind a sandbox for a run.
type SpawnRequest struct {
	RunID         string        `json:"run_id"`
	SandboxID     string        `json:"sandbox_id,omitempty"` // advisory/preferred only; host mints collision-free ID
	Profile       string        `json:"profile"`
	GrantTTL      time.Duration `json:"grant_ttl"`
	TokenBudget   int64         `json:"token_budget"`
	CostBudget    int64         `json:"cost_budget_micro_usd"`
	ActivityToken string        `json:"activity_token,omitempty"` // idempotency key for Temporal retries
}

// SandboxHandle identifies a claimed microVM to subsequent activities.
type SandboxHandle struct {
	SandboxID string `json:"sandbox_id"`
	RunID     string `json:"run_id"`
	Profile   string `json:"profile"`
}

// ExecResult is the outcome of a guest command run.
type ExecResult struct {
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

// RunRequest is the input to SoftwareFactoryLevel2Workflow.
type RunRequest struct {
	RunID       string                `json:"run_id"`
	Initiator   string                `json:"initiator,omitempty"`
	SandboxID   string                `json:"sandbox_id,omitempty"`
	Profile     string                `json:"profile"`
	GrantTTL    time.Duration         `json:"grant_ttl"`
	TokenBudget int64                 `json:"token_budget,omitempty"`
	CostBudget  int64                 `json:"cost_budget_micro_usd,omitempty"`
	Commands    []execpkg.ExecRequest `json:"commands"`
}

// PRApprovalSignal is the structured human merge-approval signal payload.
type PRApprovalSignal struct {
	Approved  bool   `json:"approved"`
	Approver  string `json:"approver"`
	CommitSHA string `json:"commit_sha,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// RunResult reports the aggregate exit status and approval outcome of the agent loop.
type RunResult struct {
	RunID     string `json:"run_id"`
	SandboxID string `json:"sandbox_id,omitempty"`
	Approved  bool   `json:"approved"`
	Approver  string `json:"approver,omitempty"`
	CommitSHA string `json:"commit_sha,omitempty"`
	ExitCode  int    `json:"exit_code"`
}

// GrantWindowRequest asks the host to open a timed baseline expansion window.
type GrantWindowRequest struct {
	Profile       string        `json:"profile"`
	LeaseID       string        `json:"lease_id"`
	Approver      string        `json:"approver"`
	TTL           time.Duration `json:"ttl"`
	AllowWildcard bool          `json:"allow_wildcard,omitempty"`
	Unapproved    bool          `json:"unapproved,omitempty"` // true ONLY if RequireWindowApprove was false (host activity MUST reject unless host dev config allows it!)
}

// ApplyRequest asks the host to write promoted rules to the policy file
// and hot-reload the runtime.
type ApplyRequest struct {
	TargetProfile          string   `json:"target_profile"`
	ApprovedRuleIDs        []string `json:"approved_rule_ids"`
	PromoteGlobal          bool     `json:"promote_global"`
	ConfirmGlobalPromotion bool     `json:"confirm_global_promotion,omitempty"`
	Approver               string   `json:"approver,omitempty"`
	TargetFile             string   `json:"target_policy_file,omitempty"` // host daemon enforces active policy path regardless
}

// GovernancePolicy holds host-injected governance guardrail configuration on
// Activities. It is NEVER accepted from untrusted workflow inputs.
type GovernancePolicy struct {
	AllowUnapprovedWindow   bool // default false: RequireWindowApprove=false is REJECTED
	AllowGlobalPromotion    bool // default false: PromoteGlobal=true is REJECTED unless explicitly enabled + confirmed
	RequireApprovalIdentity bool // default true: signals must include non-empty Approver
	RequireSeparateApprover bool // default false in dev, true in staging/prod: Approver != Initiator
	MaxGrantTTL             time.Duration
	MaxObservationWin       time.Duration
}

// WorkflowAuditEvent is an optional structured audit record emitted via the
// RecordWorkflowAudit activity when configured on Activities.
type WorkflowAuditEvent struct {
	Event     string `json:"event"`
	RunID     string `json:"run_id,omitempty"`
	Profile   string `json:"profile,omitempty"`
	LeaseID   string `json:"lease_id,omitempty"`
	Approver  string `json:"approver,omitempty"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
	SandboxID string `json:"sandbox_id,omitempty"`
}

// Activities bundles host-touching operations as swappable hooks.
type Activities struct {
	AuthorizeAndSpawnFn     func(ctx context.Context, req SpawnRequest) (SandboxHandle, error)
	ExecAgentLoopFn         func(ctx context.Context, h SandboxHandle, cmd execpkg.ExecRequest) (ExecResult, error)
	DestroySandboxFn        func(ctx context.Context, h SandboxHandle) error
	GrantBaselineWindowFn   func(ctx context.Context, req GrantWindowRequest) (time.Time, error)
	RevokeBaselineWindowFn  func(ctx context.Context, profile, leaseID string) error
	CollectCandidateRulesFn func(ctx context.Context, profile string, since time.Time) ([]policy.CandidateRule, error)
	ApplyAndReloadRulesFn   func(ctx context.Context, req ApplyRequest) error
	RecordWorkflowAuditFn   func(ctx context.Context, event WorkflowAuditEvent) error
	OnActivityEventFn       func(ctx context.Context, event WorkflowAuditEvent) error
	Policy                  *GovernancePolicy
}

func (a *Activities) recordWorkflowAuditFn() func(ctx context.Context, event WorkflowAuditEvent) error {
	if a == nil {
		return nil
	}
	if a.RecordWorkflowAuditFn != nil {
		return a.RecordWorkflowAuditFn
	}
	return a.OnActivityEventFn
}

// DefaultGovernancePolicy returns the secure default host governance policy.
func DefaultGovernancePolicy() GovernancePolicy {
	return GovernancePolicy{
		AllowUnapprovedWindow:   false,
		AllowGlobalPromotion:    false,
		RequireApprovalIdentity: false,
		RequireSeparateApprover: false,
		MaxGrantTTL:             MaxGrantTTL,
		MaxObservationWin:       MaxObservationWin,
	}
}

func normalizeGovernancePolicy(pol GovernancePolicy) GovernancePolicy {
	if pol.MaxGrantTTL <= 0 || pol.MaxGrantTTL > MaxGrantTTL {
		pol.MaxGrantTTL = MaxGrantTTL
	}
	if pol.MaxObservationWin <= 0 || pol.MaxObservationWin > MaxObservationWin {
		pol.MaxObservationWin = MaxObservationWin
	}
	return pol
}

// EffectivePolicy returns the host-injected GovernancePolicy with secure
// defaults for nil policy or out-of-range ceilings.
func (a *Activities) EffectivePolicy() GovernancePolicy {
	pol := DefaultGovernancePolicy()
	if a == nil || a.Policy == nil {
		return pol
	}
	pol.AllowUnapprovedWindow = a.Policy.AllowUnapprovedWindow
	pol.AllowGlobalPromotion = a.Policy.AllowGlobalPromotion
	pol.RequireApprovalIdentity = a.Policy.RequireApprovalIdentity
	pol.RequireSeparateApprover = a.Policy.RequireSeparateApprover
	if a.Policy.MaxGrantTTL > 0 {
		pol.MaxGrantTTL = a.Policy.MaxGrantTTL
	}
	if a.Policy.MaxObservationWin > 0 {
		pol.MaxObservationWin = a.Policy.MaxObservationWin
	}
	return normalizeGovernancePolicy(pol)
}

// GetGovernancePolicy returns the host-injected GovernancePolicy so workflows
// can enforce governance guardrails deterministically via workflow history.
func (a *Activities) GetGovernancePolicy(_ context.Context) (GovernancePolicy, error) {
	return a.EffectivePolicy(), nil
}

// ActivityNames maps stable Temporal activity names to the hook fields
// that are actually configured; nil hooks are omitted.
func (a *Activities) ActivityNames() map[string]any {
	all := map[string]any{}
	if a == nil {
		return all
	}
	if a.AuthorizeAndSpawnFn != nil {
		all[ActivityAuthorizeAndSpawn] = a.AuthorizeAndSpawnFn
	}
	if a.ExecAgentLoopFn != nil {
		all[ActivityExecAgentLoop] = a.ExecAgentLoopFn
	}
	if a.DestroySandboxFn != nil {
		all[ActivityDestroySandbox] = a.DestroySandboxFn
	}
	if a.GrantBaselineWindowFn != nil {
		all[ActivityGrantBaselineWindow] = a.GrantBaselineWindowFn
	}
	if a.RevokeBaselineWindowFn != nil {
		all[ActivityRevokeBaselineWindow] = a.RevokeBaselineWindowFn
	}
	if a.CollectCandidateRulesFn != nil {
		all[ActivityCollectCandidateRules] = a.CollectCandidateRulesFn
	}
	if a.ApplyAndReloadRulesFn != nil {
		all[ActivityApplyAndReloadRules] = a.ApplyAndReloadRulesFn
	}
	if auditFn := a.recordWorkflowAuditFn(); auditFn != nil {
		all[ActivityRecordWorkflowAudit] = auditFn
	}
	all[ActivityGetGovernancePolicy] = a.GetGovernancePolicy
	return all
}

// FetchGovernancePolicy deterministically fetches the host-injected
// GovernancePolicy via the GetGovernancePolicy local activity (recorded in
// workflow history). Falls back to secure defaults if the activity is not
// registered.
func FetchGovernancePolicy(ctx workflow.Context) GovernancePolicy {
	lctx := workflow.WithLocalActivityOptions(ctx, workflow.LocalActivityOptions{
		StartToCloseTimeout: 5 * time.Second,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 1},
	})
	var pol GovernancePolicy
	if err := workflow.ExecuteLocalActivity(lctx, ActivityGetGovernancePolicy).Get(ctx, &pol); err != nil {
		return DefaultGovernancePolicy()
	}
	return normalizeGovernancePolicy(pol)
}

// --- Signal decoding & authorization helpers -----------------------------

// PRApprovalDecision is the result of evaluating a decoded pr-approval signal
// against host governance policy and workflow initiator identity.
type PRApprovalDecision struct {
	Approved  bool
	Approver  string
	CommitSHA string
	Reason    string
	Rejected  bool
}

// DecodePRApprovalSignal accepts either a structured PRApprovalSignal JSON
// object or a plain boolean (backward-compatible dev CLI mode).
func DecodePRApprovalSignal(raw any) (sig PRApprovalSignal, isPlainBool bool, err error) {
	switch v := raw.(type) {
	case nil:
		return PRApprovalSignal{}, false, fmt.Errorf("empty pr-approval signal")
	case bool:
		return PRApprovalSignal{Approved: v}, true, nil
	case PRApprovalSignal:
		return v, false, nil
	case *PRApprovalSignal:
		if v == nil {
			return PRApprovalSignal{}, false, fmt.Errorf("nil pr-approval signal")
		}
		return *v, false, nil
	case map[string]any:
		b, merr := json.Marshal(v)
		if merr != nil {
			return PRApprovalSignal{}, false, fmt.Errorf("marshal pr-approval signal: %w", merr)
		}
		if uerr := json.Unmarshal(b, &sig); uerr != nil {
			return PRApprovalSignal{}, false, fmt.Errorf("decode pr-approval signal: %w", uerr)
		}
		return sig, false, nil
	default:
		b, merr := json.Marshal(v)
		if merr != nil {
			return PRApprovalSignal{}, false, fmt.Errorf("unsupported pr-approval signal type %T", raw)
		}
		var bv bool
		if uerr := json.Unmarshal(b, &bv); uerr == nil {
			return PRApprovalSignal{Approved: bv}, true, nil
		}
		if uerr := json.Unmarshal(b, &sig); uerr == nil {
			return sig, false, nil
		}
		return PRApprovalSignal{}, false, fmt.Errorf("invalid pr-approval signal payload %T", raw)
	}
}

// EvaluatePRApproval validates a decoded pr-approval signal against host
// governance policy and workflow initiator identity.
func EvaluatePRApproval(sig PRApprovalSignal, isPlainBool bool, pol GovernancePolicy, initiator string) PRApprovalDecision {
	approver := strings.TrimSpace(sig.Approver)
	commitSHA := strings.TrimSpace(sig.CommitSHA)
	initiator = strings.TrimSpace(initiator)

	if !sig.Approved {
		return PRApprovalDecision{
			Approved:  false,
			Approver:  approver,
			CommitSHA: commitSHA,
			Reason:    strings.TrimSpace(sig.Reason),
		}
	}

	if isPlainBool {
		if pol.RequireApprovalIdentity || pol.RequireSeparateApprover {
			return PRApprovalDecision{
				Approved: false,
				Reason:   "plain boolean pr-approval rejected: approver identity required by governance policy",
				Rejected: true,
			}
		}
		return PRApprovalDecision{Approved: true}
	}

	if approver == "" {
		return PRApprovalDecision{
			Approved:  false,
			Approver:  "",
			CommitSHA: commitSHA,
			Reason:    "pr-approval rejected: approver identity is required",
			Rejected:  true,
		}
	}

	if pol.RequireSeparateApprover && initiator != "" && strings.EqualFold(approver, initiator) {
		return PRApprovalDecision{
			Approved:  false,
			Approver:  approver,
			CommitSHA: commitSHA,
			Reason:    fmt.Sprintf("pr-approval rejected: approver %q must be distinct from initiator", approver),
			Rejected:  true,
		}
	}

	return PRApprovalDecision{
		Approved:  true,
		Approver:  approver,
		CommitSHA: commitSHA,
		Reason:    strings.TrimSpace(sig.Reason),
	}
}

func decodeWindowApprovalSignal(raw any) (sig WindowApprovalSignal, isPlainBool bool, err error) {
	switch v := raw.(type) {
	case nil:
		return WindowApprovalSignal{}, false, fmt.Errorf("empty approve-baseline-window signal")
	case bool:
		return WindowApprovalSignal{Approved: v}, true, nil
	case WindowApprovalSignal:
		return v, false, nil
	case *WindowApprovalSignal:
		if v == nil {
			return WindowApprovalSignal{}, false, fmt.Errorf("nil approve-baseline-window signal")
		}
		return *v, false, nil
	case map[string]any:
		b, merr := json.Marshal(v)
		if merr != nil {
			return WindowApprovalSignal{}, false, fmt.Errorf("marshal window approval signal: %w", merr)
		}
		if uerr := json.Unmarshal(b, &sig); uerr != nil {
			return WindowApprovalSignal{}, false, fmt.Errorf("decode window approval signal: %w", uerr)
		}
		return sig, false, nil
	default:
		b, merr := json.Marshal(v)
		if merr != nil {
			return WindowApprovalSignal{}, false, fmt.Errorf("unsupported window approval signal type %T", raw)
		}
		var bv bool
		if uerr := json.Unmarshal(b, &bv); uerr == nil {
			return WindowApprovalSignal{Approved: bv}, true, nil
		}
		if uerr := json.Unmarshal(b, &sig); uerr == nil {
			return sig, false, nil
		}
		return WindowApprovalSignal{}, false, fmt.Errorf("invalid window approval signal payload %T", raw)
	}
}

func decodePolicySelectionSignal(raw any) (PolicySelectionSignal, error) {
	var sel PolicySelectionSignal
	switch v := raw.(type) {
	case nil:
		return sel, fmt.Errorf("empty policy-selection signal")
	case PolicySelectionSignal:
		return v, nil
	case *PolicySelectionSignal:
		if v == nil {
			return sel, fmt.Errorf("nil policy-selection signal")
		}
		return *v, nil
	case map[string]any:
		b, err := json.Marshal(v)
		if err != nil {
			return sel, fmt.Errorf("marshal policy-selection signal: %w", err)
		}
		if err := json.Unmarshal(b, &sel); err != nil {
			return sel, fmt.Errorf("decode policy-selection signal: %w", err)
		}
		return sel, nil
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return sel, fmt.Errorf("unsupported policy-selection signal type %T", raw)
		}
		if err := json.Unmarshal(b, &sel); err != nil {
			return sel, fmt.Errorf("invalid policy-selection signal payload %T", raw)
		}
		return sel, nil
	}
}

func workflowLogFields(ctx workflow.Context, kvs ...any) []any {
	sc := telemetry.WorkflowSpanContext(ctx)
	if sc.IsValid() {
		kvs = append(kvs, "trace_id", sc.TraceID().String(), "span_id", sc.SpanID().String())
	}
	return kvs
}

func emitWorkflowAudit(ctx workflow.Context, logger log.Logger, ev WorkflowAuditEvent) {
	lctx := workflow.WithLocalActivityOptions(ctx, workflow.LocalActivityOptions{
		StartToCloseTimeout: 5 * time.Second,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 1},
	})
	err := workflow.ExecuteLocalActivity(lctx, ActivityRecordWorkflowAudit, ev).Get(ctx, nil)
	if err != nil && !isUnregisteredActivityErr(err) {
		logger.Warn("workflow audit activity failed", workflowLogFields(ctx, "event", ev.Event, "error", err)...)
	}
}

func isUnregisteredActivityErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "is not registered") ||
		strings.Contains(msg, "unable to find activityType")
}

func nonRetryableErr(msg, errType string) error {
	return temporal.NewNonRetryableApplicationError(msg, errType, nil)
}

// SoftwareFactoryLevel2Workflow claims a warm microVM, executes the agent
// command loop, destroys the microVM immediately upon command completion (in a
// disconnected defer inside runCommands so no VM/RAM/grant is held across the
// 24h human approval timer), and then waits on the "pr-approval" signal.
func SoftwareFactoryLevel2Workflow(ctx workflow.Context, req RunRequest) (RunResult, error) {
	logger := workflow.GetLogger(ctx)
	pol := FetchGovernancePolicy(ctx)

	runID := strings.TrimSpace(req.RunID)
	profile := strings.TrimSpace(req.Profile)
	if runID == "" {
		return RunResult{RunID: req.RunID, ExitCode: -1},
			nonRetryableErr("run_id is required", "ValidationError")
	}
	if profile == "" {
		return RunResult{RunID: runID, ExitCode: -1},
			nonRetryableErr("profile is required", "ValidationError")
	}
	req.RunID = runID
	req.Profile = profile

	maxGrantTTL := pol.MaxGrantTTL
	if maxGrantTTL <= 0 || maxGrantTTL > MaxGrantTTL {
		maxGrantTTL = MaxGrantTTL
	}
	if req.GrantTTL <= 0 {
		req.GrantTTL = DefaultGrantTTL
	} else if req.GrantTTL > maxGrantTTL {
		return RunResult{RunID: req.RunID, ExitCode: -1},
			nonRetryableErr(
				fmt.Sprintf("grant_ttl %s exceeds maximum allowed %s", req.GrantTTL, maxGrantTTL),
				"ValidationError",
			)
	}
	if req.TokenBudget <= 0 {
		req.TokenBudget = DefaultTokenBudget
	}
	if req.CostBudget <= 0 {
		req.CostBudget = DefaultCostBudgetMicroUSD
	}

	wfInfo := workflow.GetInfo(ctx)
	activityToken := fmt.Sprintf("%s/%s", wfInfo.WorkflowExecution.ID, string(wfInfo.WorkflowExecution.RunID))

	handle, exitCode, execErr := runCommands(ctx, req, activityToken)
	if execErr != nil {
		emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
			Event:     "factory.exec_failed",
			RunID:     req.RunID,
			Profile:   req.Profile,
			SandboxID: handle.SandboxID,
			Outcome:   "error",
			Reason:    execErr.Error(),
		})
		return RunResult{RunID: req.RunID, SandboxID: handle.SandboxID, ExitCode: -1}, execErr
	}
	if exitCode != 0 {
		emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
			Event:     "factory.command_failed",
			RunID:     req.RunID,
			Profile:   req.Profile,
			SandboxID: handle.SandboxID,
			Outcome:   "failed",
			Reason:    fmt.Sprintf("exit_code=%d", exitCode),
		})
		return RunResult{
			RunID:     req.RunID,
			SandboxID: handle.SandboxID,
			Approved:  false,
			ExitCode:  exitCode,
		}, nil
	}

	logger.Info("sandbox torn down; awaiting pr-approval",
		workflowLogFields(ctx, "run_id", req.RunID, "sandbox_id", handle.SandboxID, "profile", req.Profile)...)

	// Wait for human approval AFTER the sandbox, dummy secrets, and grant have
	// already been destroyed.
	approved := false
	approver := ""
	commitSHA := ""
	timedOut := false
	var sigErr error

	sigCtx, cancelSig := workflow.WithCancel(ctx)
	sigCh := workflow.GetSignalChannel(sigCtx, SignalPRApproval)
	timer := workflow.NewTimer(sigCtx, MaxApprovalTimeout)
	sel := workflow.NewSelector(sigCtx)
	sel.AddReceive(sigCh, func(ch workflow.ReceiveChannel, more bool) {
		var raw any
		ch.Receive(sigCtx, &raw)
		decoded, isPlainBool, derr := DecodePRApprovalSignal(raw)
		if derr != nil {
			sigErr = derr
			return
		}
		decision := EvaluatePRApproval(decoded, isPlainBool, pol, req.Initiator)
		approved = decision.Approved
		approver = decision.Approver
		commitSHA = decision.CommitSHA
		if decision.Rejected {
			logger.Warn("pr-approval rejected",
				workflowLogFields(ctx,
					"run_id", req.RunID,
					"approver", decision.Approver,
					"initiator", strings.TrimSpace(req.Initiator),
					"reason", decision.Reason,
				)...)
		} else if !decision.Approved {
			logger.Info("pr-approval denied",
				workflowLogFields(ctx, "run_id", req.RunID, "approver", decision.Approver, "reason", decision.Reason)...)
		}
	})
	sel.AddFuture(timer, func(f workflow.Future) {
		_ = f.Get(sigCtx, nil)
		timedOut = true
	})
	sel.Select(sigCtx)
	cancelSig()

	if sigErr != nil {
		logger.Warn("invalid pr-approval signal payload", workflowLogFields(ctx, "run_id", req.RunID, "error", sigErr)...)
		emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
			Event:     "factory.pr_approval_invalid",
			RunID:     req.RunID,
			Profile:   req.Profile,
			SandboxID: handle.SandboxID,
			Outcome:   "rejected",
			Reason:    sigErr.Error(),
		})
		return RunResult{
			RunID:     req.RunID,
			SandboxID: handle.SandboxID,
			Approved:  false,
			ExitCode:  exitCode,
		}, nonRetryableErr(sigErr.Error(), "ValidationError")
	}

	outcome := "denied"
	reason := ""
	if timedOut {
		outcome = "timeout"
		reason = "pr-approval timed out"
	} else if approved {
		outcome = "approved"
	}
	emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
		Event:     "factory.pr_approval",
		RunID:     req.RunID,
		Profile:   req.Profile,
		SandboxID: handle.SandboxID,
		Approver:  approver,
		Outcome:   outcome,
		Reason:    reason,
	})

	return RunResult{
		RunID:     req.RunID,
		SandboxID: handle.SandboxID,
		Approved:  approved,
		Approver:  approver,
		CommitSHA: commitSHA,
		ExitCode:  exitCode,
	}, nil
}

// runCommands spawns the microVM, executes all agent commands, and ALWAYS
// destroys the sandbox in a disconnected defer before returning. Keeping
// destroy inside this helper guarantees the VM, host RAM, dummy tokens, and
// live Cedar grant are torn down immediately upon command completion rather
// than held open while waiting up to 24h for human PR approval.
func runCommands(ctx workflow.Context, req RunRequest, activityToken string) (SandboxHandle, int, error) {
	logger := workflow.GetLogger(ctx)
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	})

	var handle SandboxHandle
	err := workflow.ExecuteActivity(actx, ActivityAuthorizeAndSpawn, SpawnRequest{
		RunID:         req.RunID,
		SandboxID:     req.SandboxID,
		Profile:       req.Profile,
		GrantTTL:      req.GrantTTL,
		TokenBudget:   req.TokenBudget,
		CostBudget:    req.CostBudget,
		ActivityToken: activityToken,
	}).Get(ctx, &handle)
	if err != nil {
		return SandboxHandle{}, -1, fmt.Errorf("spawn: %w", err)
	}

	defer func() {
		dctx, _ := workflow.NewDisconnectedContext(ctx)
		derr := workflow.ExecuteActivity(
			workflow.WithActivityOptions(dctx, workflow.ActivityOptions{
				StartToCloseTimeout: time.Minute,
				RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
			}),
			ActivityDestroySandbox, handle,
		).Get(dctx, nil)
		if derr != nil {
			logger.Error("sandbox destroy failed; VM may be leaked",
				workflowLogFields(ctx, "run_id", req.RunID, "sandbox_id", handle.SandboxID, "error", derr)...)
		} else {
			logger.Info("sandbox destroyed after command execution",
				workflowLogFields(ctx, "run_id", req.RunID, "sandbox_id", handle.SandboxID, "profile", req.Profile)...)
		}
	}()

	exitCode := 0
	for i, cmd := range req.Commands {
		if strings.TrimSpace(cmd.RunID) == "" {
			cmd.RunID = req.RunID
		}
		var res ExecResult
		if err := workflow.ExecuteActivity(actx, ActivityExecAgentLoop, handle, cmd).Get(ctx, &res); err != nil {
			return handle, -1, fmt.Errorf("exec %v: %w", cmd.Command, err)
		}
		exitCode = res.ExitCode
		if exitCode != 0 {
			logger.Warn("agent command failed",
				workflowLogFields(ctx, "run_id", req.RunID, "sandbox_id", handle.SandboxID, "index", i, "command", cmd.Command, "exit", exitCode)...)
			return handle, exitCode, nil
		}
	}
	return handle, exitCode, nil
}
