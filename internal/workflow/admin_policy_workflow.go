package workflow

import (
	"time"

	"go.temporal.io/sdk/workflow"

	"github.com/leow/agentbaseline/internal/policy"
)

// GovernanceRequest is the input to AdminPolicyGovernanceWorkflow.
type GovernanceRequest struct {
	TargetProfile        string        `json:"target_profile"`
	RequireWindowApprove bool          `json:"require_window_approve"`
	ObservationWin       time.Duration `json:"observation_win"`
	ApprovalTimeout      time.Duration `json:"approval_timeout"`
	TargetPolicyFile     string        `json:"target_policy_file"`
}

// PolicySelectionSignal carries the operator's cherry-picked rule IDs.
type PolicySelectionSignal struct {
	ApprovedRuleIDs []string `json:"approved_rule_ids"`
	PromoteGlobal   bool     `json:"promote_global"`
}

// WindowApprovalSignal approves (or rejects) a timed baseline expansion.
type WindowApprovalSignal struct {
	Approved bool   `json:"approved"`
	Approver string `json:"approver"`
}

// GovernanceResult summarizes one governance run.
type GovernanceResult struct {
	WindowGranted bool                   `json:"window_granted"`
	Promoted      []policy.CandidateRule `json:"promoted"`
	Rejected      bool                   `json:"rejected"`
}

const (
	SignalApproveBaselineWindow = "approve-baseline-window"
	SignalPolicySelection       = "policy-selection"
	SignalPRApproval            = "pr-approval"
	QueryPendingCandidates      = "pending-candidates"
)

// AdminPolicyGovernanceWorkflow implements the two-gate policy lifecycle:
// (1) optional approval gate for timed baseline expansion, (2) observation
// window with guaranteed revocation, (3) pending-candidates query, and
// (4) operator-selected rule promotion + hot reload.
func AdminPolicyGovernanceWorkflow(ctx workflow.Context, req GovernanceRequest) (GovernanceResult, error) {
	logger := workflow.GetLogger(ctx)
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
	})
	if req.ObservationWin <= 0 {
		req.ObservationWin = 15 * time.Minute
	}
	if req.ApprovalTimeout <= 0 {
		req.ApprovalTimeout = time.Hour
	}

	var res GovernanceResult
	var candidates []policy.CandidateRule

	// Expose candidates via query once collected.
	if err := workflow.SetQueryHandler(ctx, QueryPendingCandidates,
		func() ([]policy.CandidateRule, error) { return candidates, nil }); err != nil {
		return res, err
	}

	// Gate 1: admin approval for the timed window on enforced workloads.
	if req.RequireWindowApprove {
		var approval WindowApprovalSignal
		workflow.NewSelector(ctx).
			AddReceive(workflow.GetSignalChannel(ctx, SignalApproveBaselineWindow),
				func(ch workflow.ReceiveChannel, more bool) { ch.Receive(ctx, &approval) }).
			AddFuture(workflow.NewTimer(ctx, req.ApprovalTimeout), func(f workflow.Future) {
				_ = f.Get(ctx, nil)
			}).
			Select(ctx)
		if !approval.Approved {
			logger.Warn("baseline window not approved", "profile", req.TargetProfile)
			res.Rejected = true
			return res, nil
		}
	}

	var expiry time.Time
	if err := workflow.ExecuteActivity(actx, "GrantBaselineWindow",
		req.TargetProfile, req.ObservationWin).Get(ctx, &expiry); err != nil {
		return res, err
	}
	res.WindowGranted = true
	defer func() {
		dctx, _ := workflow.NewDisconnectedContext(ctx)
		err := workflow.ExecuteActivity(
			workflow.WithActivityOptions(dctx, workflow.ActivityOptions{StartToCloseTimeout: time.Minute}),
			"RevokeBaselineWindow", req.TargetProfile).Get(dctx, nil)
		if err != nil {
			logger.Error("baseline window revoke failed; profile may stay expanded",
				"profile", req.TargetProfile, "error", err)
		}
	}()
	logger.Info("baseline window granted", "profile", req.TargetProfile, "expires", expiry)

	// Observe for the window duration, then collect candidate rules.
	if err := workflow.NewTimer(ctx, req.ObservationWin).Get(ctx, nil); err != nil {
		return res, err
	}
	if err := workflow.ExecuteActivity(actx, "CollectCandidateRules",
		req.TargetProfile).Get(ctx, &candidates); err != nil {
		return res, err
	}

	// Gate 2: operator cherry-picks rules via policy-selection signal.
	var sel PolicySelectionSignal
	selCtx, cancel := workflow.WithCancel(ctx)
	selCh := workflow.GetSignalChannel(selCtx, SignalPolicySelection)
	received := false
	s := workflow.NewSelector(selCtx)
	s.AddReceive(selCh, func(ch workflow.ReceiveChannel, more bool) {
		ch.Receive(selCtx, &sel)
		received = true
	})
	s.AddFuture(workflow.NewTimer(selCtx, req.ApprovalTimeout), func(f workflow.Future) {
		_ = f.Get(selCtx, nil)
	})
	s.Select(selCtx)
	cancel()

	if !received {
		logger.Info("no policy selection received; candidates remain pending", "profile", req.TargetProfile)
		return res, nil
	}
	if err := workflow.ExecuteActivity(actx, "ApplyAndReloadRules", ApplyRequest{
		TargetProfile:   req.TargetProfile,
		ApprovedRuleIDs: sel.ApprovedRuleIDs,
		PromoteGlobal:   sel.PromoteGlobal,
		TargetFile:      req.TargetPolicyFile,
	}).Get(ctx, nil); err != nil {
		return res, err
	}
	byID := map[string]policy.CandidateRule{}
	for _, c := range candidates {
		byID[c.ID] = c
	}
	for _, id := range sel.ApprovedRuleIDs {
		if c, ok := byID[id]; ok {
			res.Promoted = append(res.Promoted, c)
		}
	}
	return res, nil
}
