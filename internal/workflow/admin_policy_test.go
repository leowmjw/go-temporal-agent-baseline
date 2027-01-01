package workflow

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"

	"github.com/leow/agentbaseline/internal/policy"
)

type govRecorder struct {
	granted        bool
	revoked        bool
	grantCount     int
	revokeCount    int
	applied        bool
	grantReq       GrantWindowRequest
	revokedProfile string
	revokedLeaseID string
	collectProfile string
	collectSince   time.Time
	appliedReq     ApplyRequest
	grantTime      time.Time
}

func govActivities(rec *govRecorder) *Activities {
	return &Activities{
		GrantBaselineWindowFn: func(ctx context.Context, req GrantWindowRequest) (time.Time, error) {
			rec.granted = true
			rec.grantCount++
			rec.grantReq = req
			rec.grantTime = time.Now().UTC()
			return rec.grantTime.Add(req.TTL), nil
		},
		RevokeBaselineWindowFn: func(ctx context.Context, profile, leaseID string) error {
			rec.revoked = true
			rec.revokeCount++
			rec.revokedProfile = profile
			rec.revokedLeaseID = leaseID
			return nil
		},
		CollectCandidateRulesFn: func(ctx context.Context, profile string, since time.Time) ([]policy.CandidateRule, error) {
			rec.collectProfile = profile
			rec.collectSince = since
			return []policy.CandidateRule{
				{ID: "r1", Profile: profile, Method: "GET", Host: "api.openai.com"},
				{ID: "r2", Profile: profile, Method: "GET", Host: "pypi.org"},
			}, nil
		},
		ApplyAndReloadRulesFn: func(ctx context.Context, req ApplyRequest) error {
			rec.applied = true
			rec.appliedReq = req
			return nil
		},
	}
}

func registerGov(env *testsuite.TestWorkflowEnvironment, a *Activities) {
	for name, fn := range a.ActivityNames() {
		if fn != nil {
			env.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name})
		}
	}
}

func TestAdminPolicyGovernance_FullLifecycleImmediateRevoke(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var rec govRecorder
	acts := govActivities(&rec)
	acts.Policy = &GovernancePolicy{AllowGlobalPromotion: true}
	registerGov(env, acts)
	env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

	approvalAt := time.Time{}
	env.RegisterDelayedCallback(func() {
		approvalAt = time.Now().UTC()
		env.SignalWorkflow(SignalApproveBaselineWindow, WindowApprovalSignal{Approved: true, Approver: "ops"})
	}, time.Second)

	// During Gate 2 (after ObservationWin=15m completes), verify window was
	// ALREADY revoked immediately when ObservationWin expired, BEFORE policy-selection!
	env.RegisterDelayedCallback(func() {
		if !rec.revoked {
			t.Errorf("expected baseline window IMMEDIATELY revoked after ObservationWin, before Gate 2 policy-selection")
		}
		if rec.revokeCount != 1 {
			t.Errorf("expected revokeCount=1 before Gate 2 signal, got %d", rec.revokeCount)
		}
		val, err := env.QueryWorkflow(QueryPendingCandidates)
		if err != nil {
			t.Errorf("query failed: %v", err)
			return
		}
		var cands []policy.CandidateRule
		if err := val.Get(&cands); err != nil || len(cands) != 2 {
			t.Errorf("bad candidates: %v %v", cands, err)
		}
		env.SignalWorkflow(SignalPolicySelection, PolicySelectionSignal{
			ApprovedRuleIDs:        []string{"r1"},
			PromoteGlobal:          true,
			ConfirmGlobalPromotion: true,
			Approver:               "secops",
		})
	}, 16*time.Minute)

	env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
		TargetProfile:        "level2-coding-workers",
		RequireWindowApprove: true,
		ObservationWin:       15 * time.Minute,
		ApprovalTimeout:      time.Hour,
		TargetPolicyFile:     "policy/egress.cedar",
	})

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow not completed")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res GovernanceResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if !rec.granted || !rec.revoked || rec.revokeCount != 1 {
		t.Fatalf("window grant/revoke mismatch: granted=%v revoked=%v revokeCount=%d", rec.granted, rec.revoked, rec.revokeCount)
	}
	if rec.grantReq.LeaseID == "" || rec.revokedLeaseID != rec.grantReq.LeaseID {
		t.Fatalf("lease mismatch: granted=%q revoked=%q", rec.grantReq.LeaseID, rec.revokedLeaseID)
	}
	if rec.grantReq.Approver != "ops" || rec.grantReq.Unapproved {
		t.Fatalf("unexpected grant request: %+v", rec.grantReq)
	}
	if rec.collectProfile != "level2-coding-workers" || rec.collectSince.IsZero() {
		t.Fatalf("unexpected candidate collection args: profile=%q since=%v", rec.collectProfile, rec.collectSince)
	}
	if !approvalAt.IsZero() && rec.collectSince.After(rec.grantTime.Add(time.Second)) {
		t.Fatalf("expected since <= grantTime, got since=%v grantTime=%v", rec.collectSince, rec.grantTime)
	}
	if len(res.Promoted) != 1 || res.Promoted[0].ID != "r1" {
		t.Fatalf("unexpected promoted: %+v", res.Promoted)
	}
	if !rec.applied || !rec.appliedReq.PromoteGlobal || !rec.appliedReq.ConfirmGlobalPromotion || rec.appliedReq.Approver != "secops" || len(rec.appliedReq.ApprovedRuleIDs) != 1 {
		t.Fatalf("unexpected apply request: %+v", rec.appliedReq)
	}
}

func TestAdminPolicyGovernance_WindowRejectedTimeout(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var rec govRecorder
	registerGov(env, govActivities(&rec))
	env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

	// Never send approve-baseline-window: times out.
	env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
		TargetProfile:        "profile-go-api",
		RequireWindowApprove: true,
		ObservationWin:       time.Minute,
		ApprovalTimeout:      30 * time.Minute,
	})

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow not completed")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("unexpected workflow error: %v", err)
	}
	var res GovernanceResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if !res.Rejected || rec.granted || rec.revoked {
		t.Fatalf("expected rejection without grant, got res=%+v granted=%v revoked=%v", res, rec.granted, rec.revoked)
	}
}

func TestAdminPolicyGovernance_RejectsUnapprovedWindowBypass(t *testing.T) {
	t.Run("nil_policy_rejects_require_window_approve_false", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		// Host policy is nil -> secure default AllowUnapprovedWindow=false.
		registerGov(env, govActivities(&rec))
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile:        "level2-coding-workers",
			RequireWindowApprove: false,
			ObservationWin:       time.Minute,
			ApprovalTimeout:      time.Minute,
		})
		if !env.IsWorkflowCompleted() {
			t.Fatal("workflow not completed")
		}
		err := env.GetWorkflowError()
		if err == nil || !strings.Contains(err.Error(), "requires admin approval") {
			t.Fatalf("expected error containing 'requires admin approval', got %v", err)
		}
		if rec.granted {
			t.Fatal("baseline window must NOT be granted when RequireWindowApprove=false and AllowUnapprovedWindow=false")
		}
	})

	t.Run("explicit_allow_unapproved_false_rejects", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		acts := govActivities(&rec)
		acts.Policy = &GovernancePolicy{AllowUnapprovedWindow: false}
		registerGov(env, acts)
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile:        "level2-coding-workers",
			RequireWindowApprove: false,
			ObservationWin:       time.Minute,
			ApprovalTimeout:      time.Minute,
		})
		err := env.GetWorkflowError()
		if err == nil || !strings.Contains(err.Error(), "requires admin approval") {
			t.Fatalf("expected error containing 'requires admin approval', got %v", err)
		}
		if rec.granted {
			t.Fatal("baseline window must NOT be granted")
		}
	})

	t.Run("dev_override_allows_unapproved_with_flag", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		acts := govActivities(&rec)
		acts.Policy = &GovernancePolicy{AllowUnapprovedWindow: true}
		registerGov(env, acts)
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile:        "dev-discovery-profile",
			RequireWindowApprove: false,
			ObservationWin:       2 * time.Minute,
			ApprovalTimeout:      time.Minute,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected error with AllowUnapprovedWindow=true: %v", err)
		}
		var res GovernanceResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if !rec.granted || !rec.revoked || res.Rejected {
			t.Fatalf("expected dev window granted & revoked: res=%+v rec=%+v", res, rec)
		}
		if !rec.grantReq.Unapproved {
			t.Fatalf("expected GrantWindowRequest.Unapproved=true when RequireWindowApprove=false, got %+v", rec.grantReq)
		}
	})
}

func TestAdminPolicyGovernance_RejectsEmptyApproverAndUnauthorizedSignals(t *testing.T) {
	cases := []struct {
		name      string
		policy    *GovernancePolicy
		initiator string
		signal    any
	}{
		{
			name:   "approved_true_empty_approver",
			signal: WindowApprovalSignal{Approved: true, Approver: "   "},
		},
		{
			name:   "plain_bool_true_rejected",
			signal: true,
		},
		{
			name:      "approver_matches_initor_when_separate_required",
			policy:    &GovernancePolicy{RequireSeparateApprover: true},
			initiator: "alice",
			signal:    WindowApprovalSignal{Approved: true, Approver: "alice"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ts testsuite.WorkflowTestSuite
			env := ts.NewTestWorkflowEnvironment()
			var rec govRecorder
			acts := govActivities(&rec)
			acts.Policy = tc.policy
			registerGov(env, acts)
			env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

			env.RegisterDelayedCallback(func() {
				env.SignalWorkflow(SignalApproveBaselineWindow, tc.signal)
			}, time.Second)

			env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
				TargetProfile:        "level2-coding-workers",
				RequireWindowApprove: true,
				ObservationWin:       time.Minute,
				ApprovalTimeout:      time.Minute,
				Initiator:            tc.initiator,
			})
			if err := env.GetWorkflowError(); err != nil {
				t.Fatalf("unexpected workflow error: %v", err)
			}
			var res GovernanceResult
			if err := env.GetWorkflowResult(&res); err != nil {
				t.Fatal(err)
			}
			if !res.Rejected || res.WindowGranted || rec.granted {
				t.Fatalf("expected rejected without grant, got res=%+v granted=%v", res, rec.granted)
			}
		})
	}
}

func TestAdminPolicyGovernance_PromoteGlobalRequiresConfirmationAndPolicy(t *testing.T) {
	t.Run("promote_global_without_confirm_rejected", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		acts := govActivities(&rec)
		acts.Policy = &GovernancePolicy{AllowGlobalPromotion: true}
		registerGov(env, acts)
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalApproveBaselineWindow, WindowApprovalSignal{Approved: true, Approver: "ops"})
		}, time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalPolicySelection, PolicySelectionSignal{
				ApprovedRuleIDs:        []string{"r1"},
				PromoteGlobal:          true,
				ConfirmGlobalPromotion: false,
			})
		}, 2*time.Minute)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile:        "level2-coding-workers",
			RequireWindowApprove: true,
			ObservationWin:       time.Minute,
			ApprovalTimeout:      time.Minute,
		})
		err := env.GetWorkflowError()
		if err == nil || !strings.Contains(err.Error(), "confirm_global_promotion=true") {
			t.Fatalf("expected error requiring confirm_global_promotion=true, got %v", err)
		}
		if rec.applied || !rec.revoked {
			t.Fatalf("expected applied=false and revoked=true, got applied=%v revoked=%v", rec.applied, rec.revoked)
		}
	})

	t.Run("promote_global_disallowed_by_host_policy_rejected", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		acts := govActivities(&rec)
		acts.Policy = &GovernancePolicy{AllowGlobalPromotion: false}
		registerGov(env, acts)
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalApproveBaselineWindow, WindowApprovalSignal{Approved: true, Approver: "ops"})
		}, time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalPolicySelection, PolicySelectionSignal{
				ApprovedRuleIDs:        []string{"r1"},
				PromoteGlobal:          true,
				ConfirmGlobalPromotion: true,
			})
		}, 2*time.Minute)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile:        "level2-coding-workers",
			RequireWindowApprove: true,
			ObservationWin:       time.Minute,
			ApprovalTimeout:      time.Minute,
		})
		err := env.GetWorkflowError()
		if err == nil || !strings.Contains(err.Error(), "not allowed by host governance policy") {
			t.Fatalf("expected host policy rejection error, got %v", err)
		}
		if rec.applied || !rec.revoked {
			t.Fatalf("expected applied=false and revoked=true, got applied=%v revoked=%v", rec.applied, rec.revoked)
		}
	})
}

func TestAdminPolicyGovernance_InputValidationAndGate2Timeout(t *testing.T) {
	t.Run("empty_target_profile_rejected", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		registerGov(env, govActivities(&rec))
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile: "   ",
		})
		err := env.GetWorkflowError()
		if err == nil || !strings.Contains(err.Error(), "target_profile is required") {
			t.Fatalf("expected target_profile validation error, got %v", err)
		}
	})

	t.Run("observation_win_exceeds_max_rejected", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		registerGov(env, govActivities(&rec))
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile:  "level2-coding-workers",
			ObservationWin: MaxObservationWin + time.Minute,
		})
		err := env.GetWorkflowError()
		if err == nil || !strings.Contains(err.Error(), "observation_win") {
			t.Fatalf("expected observation_win validation error, got %v", err)
		}
	})

	t.Run("gate2_timeout_still_revoked", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		registerGov(env, govActivities(&rec))
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalApproveBaselineWindow, WindowApprovalSignal{Approved: true, Approver: "ops"})
		}, time.Second)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile:        "level2-coding-workers",
			RequireWindowApprove: true,
			ObservationWin:       5 * time.Minute,
			ApprovalTimeout:      10 * time.Minute,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !rec.granted || !rec.revoked || rec.revokeCount != 1 || rec.applied {
			t.Fatalf("expected window revoked on Gate 2 timeout without apply: %+v", rec)
		}
	})

	t.Run("cancelled_mid_observation_still_revokes_lease", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var rec govRecorder
		registerGov(env, govActivities(&rec))
		env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalApproveBaselineWindow, WindowApprovalSignal{Approved: true, Approver: "ops"})
		}, time.Second)
		env.RegisterDelayedCallback(func() {
			env.CancelWorkflow()
		}, 2*time.Minute)

		env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
			TargetProfile:        "level2-coding-workers",
			RequireWindowApprove: true,
			ObservationWin:       15 * time.Minute,
			ApprovalTimeout:      time.Hour,
		})
		if !env.IsWorkflowCompleted() {
			t.Fatal("workflow not completed")
		}
		if !rec.granted || !rec.revoked || rec.revokeCount != 1 {
			t.Fatalf("expected lease revoked on mid-observation cancel, got granted=%v revoked=%v count=%d", rec.granted, rec.revoked, rec.revokeCount)
		}
	})
}
