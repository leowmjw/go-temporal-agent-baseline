package workflow

import (
	"fmt"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/leow/agentbaseline/internal/policy"
)

const (
	SignalApproveBaselineWindow = "approve-baseline-window"
	SignalPolicySelection       = "policy-selection"
	SignalPRApproval            = "pr-approval"
	QueryPendingCandidates      = "pending-candidates"
)

// GovernanceRequest is the input to AdminPolicyGovernanceWorkflow.
type GovernanceRequest struct {
	TargetProfile        string        `json:"target_profile"`
	RequireWindowApprove bool          `json:"require_window_approve"`
	ObservationWin       time.Duration `json:"observation_win"`
	ApprovalTimeout      time.Duration `json:"approval_timeout"`
	TargetPolicyFile     string        `json:"target_policy_file,omitempty"`
	Initiator            string        `json:"initiator,omitempty"`
	AllowWildcardProfile bool          `json:"allow_wildcard_profile,omitempty"`
}

// WindowApprovalSignal approves (or rejects) a timed baseline expansion.
type WindowApprovalSignal struct {
	Approved bool   `json:"approved"`
	Approver string `json:"approver"`
	Reason   string `json:"reason,omitempty"`
}

// PolicySelectionSignal carries the operator's cherry-picked rule IDs.
type PolicySelectionSignal struct {
	ApprovedRuleIDs        []string `json:"approved_rule_ids"`
	PromoteGlobal          bool     `json:"promote_global"`
	ConfirmGlobalPromotion bool     `json:"confirm_global_promotion,omitempty"`
	Approver               string   `json:"approver,omitempty"`
}

// GovernanceResult summarizes one governance run.
type GovernanceResult struct {
	WindowGranted bool                   `json:"window_granted"`
	Promoted      []policy.CandidateRule `json:"promoted"`
	Rejected      bool                   `json:"rejected"`
	LeaseID       string                 `json:"lease_id,omitempty"`
}

// AdminPolicyGovernanceWorkflow implements the two-gate policy lifecycle:
// (1) mandatory approval gate for timed baseline expansion (unless explicitly
//
//	overridden by host dev policy AllowUnapprovedWindow=true),
//
// (2) observation window with lease-scoped immediate revocation before Gate 2,
// (3) window-scoped candidate collection and pending-candidates query, and
// (4) operator-selected rule promotion with explicit global-promotion confirmation
//   - hot reload.
func AdminPolicyGovernanceWorkflow(ctx workflow.Context, req GovernanceRequest) (GovernanceResult, error) {
	logger := workflow.GetLogger(ctx)
	pol := FetchGovernancePolicy(ctx)
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	})

	targetProfile := strings.TrimSpace(req.TargetProfile)
	if targetProfile == "" {
		return GovernanceResult{},
			nonRetryableErr("target_profile is required", "ValidationError")
	}
	req.TargetProfile = targetProfile

	maxObsWin := pol.MaxObservationWin
	if maxObsWin <= 0 || maxObsWin > MaxObservationWin {
		maxObsWin = MaxObservationWin
	}
	if req.ObservationWin <= 0 {
		req.ObservationWin = DefaultObservationWin
	} else if req.ObservationWin > maxObsWin {
		return GovernanceResult{},
			nonRetryableErr(
				fmt.Sprintf("observation_win %s exceeds maximum allowed %s", req.ObservationWin, maxObsWin),
				"ValidationError",
			)
	}
	if req.ApprovalTimeout <= 0 {
		req.ApprovalTimeout = DefaultApprovalTimeout
	} else if req.ApprovalTimeout > MaxApprovalTimeout {
		req.ApprovalTimeout = MaxApprovalTimeout
	}

	wfInfo := workflow.GetInfo(ctx)
	leaseID := fmt.Sprintf("%s-%s", wfInfo.WorkflowExecution.ID, string(wfInfo.WorkflowExecution.RunID))
	res := GovernanceResult{LeaseID: leaseID}
	var candidates []policy.CandidateRule

	// Expose candidates via query once collected.
	if err := workflow.SetQueryHandler(ctx, QueryPendingCandidates,
		func() ([]policy.CandidateRule, error) { return candidates, nil }); err != nil {
		return res, err
	}

	// Gate 1: admin approval for timed baseline expansion. Never silently
	// bypass approval when RequireWindowApprove is false unless host policy
	// explicitly enables AllowUnapprovedWindow.
	approver := ""
	unapprovedWindow := false
	if req.RequireWindowApprove {
		var rawApproval any
		received := false
		gate1Ctx, cancelGate1 := workflow.WithCancel(ctx)
		sigCh := workflow.GetSignalChannel(gate1Ctx, SignalApproveBaselineWindow)
		sel1 := workflow.NewSelector(gate1Ctx)
		sel1.AddReceive(sigCh, func(ch workflow.ReceiveChannel, more bool) {
			ch.Receive(gate1Ctx, &rawApproval)
			received = true
		})
		sel1.AddFuture(workflow.NewTimer(gate1Ctx, req.ApprovalTimeout), func(f workflow.Future) {
			_ = f.Get(gate1Ctx, nil)
		})
		sel1.Select(gate1Ctx)
		cancelGate1()

		if !received {
			logger.Warn("baseline window approval timed out",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID)...)
			res.Rejected = true
			emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
				Event:   "governance.window_timeout",
				Profile: req.TargetProfile,
				LeaseID: leaseID,
				Outcome: "rejected",
				Reason:  "approve-baseline-window timed out",
			})
			return res, nil
		}

		approval, isPlainBool, derr := decodeWindowApprovalSignal(rawApproval)
		if derr != nil {
			logger.Warn("invalid baseline window approval signal",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "error", derr)...)
			res.Rejected = true
			return res, nil
		}

		approver = strings.TrimSpace(approval.Approver)
		initiator := strings.TrimSpace(req.Initiator)

		if !approval.Approved {
			logger.Warn("baseline window not approved",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "approver", approver, "reason", approval.Reason)...)
			res.Rejected = true
			emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
				Event:    "governance.window_denied",
				Profile:  req.TargetProfile,
				LeaseID:  leaseID,
				Approver: approver,
				Outcome:  "rejected",
				Reason:   approval.Reason,
			})
			return res, nil
		}

		if isPlainBool || approver == "" {
			logger.Warn("baseline window approval rejected: non-empty approver identity required",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "plain_bool", isPlainBool)...)
			res.Rejected = true
			emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
				Event:   "governance.window_unauthorized",
				Profile: req.TargetProfile,
				LeaseID: leaseID,
				Outcome: "rejected",
				Reason:  "approver identity is required",
			})
			return res, nil
		}

		if pol.RequireSeparateApprover && initiator != "" && strings.EqualFold(approver, initiator) {
			logger.Warn("baseline window approval rejected: approver must differ from initiator",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "approver", approver, "initiator", initiator)...)
			res.Rejected = true
			emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
				Event:    "governance.window_unauthorized",
				Profile:  req.TargetProfile,
				LeaseID:  leaseID,
				Approver: approver,
				Outcome:  "rejected",
				Reason:   "approver must differ from initiator",
			})
			return res, nil
		}

		logger.Info("baseline window approved",
			workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "approver", approver)...)
	} else {
		if !pol.AllowUnapprovedWindow {
			logger.Warn("baseline expansion rejected: require_window_approve=false rejected by governance policy",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID)...)
			res.Rejected = true
			emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
				Event:   "governance.window_rejected_unapproved",
				Profile: req.TargetProfile,
				LeaseID: leaseID,
				Outcome: "rejected",
				Reason:  "baseline expansion window requires admin approval",
			})
			return res, nonRetryableErr(
				"baseline expansion window requires admin approval",
				"AuthorizationError",
			)
		}
		unapprovedWindow = true
		logger.Warn("granting unapproved baseline window under explicit host dev policy override",
			workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID)...)
	}

	// Open timed baseline expansion window scoped to leaseID.
	windowStart := workflow.Now(ctx)
	windowReq := GrantWindowRequest{
		Profile:       req.TargetProfile,
		LeaseID:       leaseID,
		Approver:      approver,
		TTL:           req.ObservationWin,
		AllowWildcard: req.AllowWildcardProfile,
		Unapproved:    unapprovedWindow,
	}
	var expiry time.Time
	if err := workflow.ExecuteActivity(actx, ActivityGrantBaselineWindow, windowReq).Get(ctx, &expiry); err != nil {
		return res, err
	}
	res.WindowGranted = true

	// Lease-scoped revocation: invoked IMMEDIATELY when the observation timer
	// completes (before CollectCandidateRules and Gate 2), and also wired into
	// a disconnected defer as a cancellation/error safety net (idempotent).
	revoked := false
	revokeWindow := func() {
		if revoked {
			return
		}
		dctx, _ := workflow.NewDisconnectedContext(ctx)
		err := workflow.ExecuteActivity(
			workflow.WithActivityOptions(dctx, workflow.ActivityOptions{
				StartToCloseTimeout: time.Minute,
				RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 5},
			}),
			ActivityRevokeBaselineWindow, req.TargetProfile, leaseID,
		).Get(dctx, nil)
		if err != nil {
			logger.Error("baseline window revoke failed; profile may stay expanded",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "error", err)...)
		} else {
			revoked = true
			logger.Info("baseline window revoked",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID)...)
		}
	}
	defer revokeWindow()

	logger.Info("baseline window granted",
		workflowLogFields(ctx,
			"profile", req.TargetProfile,
			"lease_id", leaseID,
			"approver", approver,
			"unapproved", unapprovedWindow,
			"expires", expiry,
		)...)

	// Observe for the window duration, then IMMEDIATELY revoke the lease before
	// collecting candidate rules and waiting on Gate 2.
	if err := workflow.NewTimer(ctx, req.ObservationWin).Get(ctx, nil); err != nil {
		return res, err
	}
	revokeWindow()

	since := windowStart.UTC().Add(-time.Second)
	if err := workflow.ExecuteActivity(actx, ActivityCollectCandidateRules,
		req.TargetProfile, since).Get(ctx, &candidates); err != nil {
		return res, err
	}

	// Gate 2: operator cherry-picks rules via policy-selection signal.
	var rawSel any
	received := false
	selCtx, cancel := workflow.WithCancel(ctx)
	selCh := workflow.GetSignalChannel(selCtx, SignalPolicySelection)
	s := workflow.NewSelector(selCtx)
	s.AddReceive(selCh, func(ch workflow.ReceiveChannel, more bool) {
		ch.Receive(selCtx, &rawSel)
		received = true
	})
	s.AddFuture(workflow.NewTimer(selCtx, req.ApprovalTimeout), func(f workflow.Future) {
		_ = f.Get(selCtx, nil)
	})
	s.Select(selCtx)
	cancel()

	if !received {
		logger.Info("no policy selection received; candidates remain pending",
			workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID)...)
		return res, nil
	}

	sel, err := decodePolicySelectionSignal(rawSel)
	if err != nil {
		return res, nonRetryableErr(err.Error(), "ValidationError")
	}

	selApprover := strings.TrimSpace(sel.Approver)
	if selApprover == "" {
		selApprover = approver
	}
	if (pol.RequireApprovalIdentity || pol.RequireSeparateApprover) && selApprover == "" {
		logger.Warn("policy selection rejected: approver identity required",
			workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID)...)
		res.Rejected = true
		return res, nil
	}
	if pol.RequireSeparateApprover && strings.TrimSpace(req.Initiator) != "" && strings.EqualFold(selApprover, strings.TrimSpace(req.Initiator)) {
		logger.Warn("policy selection rejected: approver must differ from initiator",
			workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "approver", selApprover, "initiator", req.Initiator)...)
		res.Rejected = true
		return res, nil
	}

	if sel.PromoteGlobal {
		if !sel.ConfirmGlobalPromotion {
			logger.Warn("global promotion rejected: confirm_global_promotion must be true",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "approver", selApprover)...)
			return res, nonRetryableErr(
				"global promotion requires explicit confirm_global_promotion=true",
				"ValidationError",
			)
		}
		if !pol.AllowGlobalPromotion {
			logger.Warn("global promotion rejected: disabled by host governance policy",
				workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "approver", selApprover)...)
			return res, nonRetryableErr(
				"global promotion is not allowed by host governance policy",
				"AuthorizationError",
			)
		}
	}

	if len(sel.ApprovedRuleIDs) == 0 && !sel.PromoteGlobal {
		logger.Info("no candidate rules selected; skipping policy reload",
			workflowLogFields(ctx, "profile", req.TargetProfile, "lease_id", leaseID, "approver", selApprover)...)
		return res, nil
	}

	if err := workflow.ExecuteActivity(actx, ActivityApplyAndReloadRules, ApplyRequest{
		TargetProfile:          req.TargetProfile,
		ApprovedRuleIDs:        sel.ApprovedRuleIDs,
		PromoteGlobal:          sel.PromoteGlobal,
		ConfirmGlobalPromotion: sel.ConfirmGlobalPromotion,
		Approver:               selApprover,
		TargetFile:             req.TargetPolicyFile,
	}).Get(ctx, nil); err != nil {
		return res, err
	}

	byID := make(map[string]policy.CandidateRule, len(candidates))
	for _, c := range candidates {
		byID[c.ID] = c
	}
	for _, id := range sel.ApprovedRuleIDs {
		if c, ok := byID[id]; ok {
			res.Promoted = append(res.Promoted, c)
		}
	}

	emitWorkflowAudit(ctx, logger, WorkflowAuditEvent{
		Event:    "governance.rules_promoted",
		Profile:  req.TargetProfile,
		LeaseID:  leaseID,
		Approver: selApprover,
		Outcome:  "applied",
		Reason:   fmt.Sprintf("promoted=%d global=%v", len(res.Promoted), sel.PromoteGlobal),
	})
	return res, nil
}
