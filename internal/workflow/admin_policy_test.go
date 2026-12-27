package workflow

import (
	"context"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"

	"github.com/leow/agentbaseline/internal/policy"
)

func govActivities(granted *bool, revoked *bool, applied *ApplyRequest) *Activities {
	return &Activities{
		GrantBaselineWindowFn: func(ctx context.Context, profile string, ttl time.Duration) (time.Time, error) {
			*granted = true
			return time.Now().Add(ttl), nil
		},
		RevokeBaselineWindowFn: func(ctx context.Context, profile string) error {
			*revoked = true
			return nil
		},
		CollectCandidateRulesFn: func(ctx context.Context, profile string) ([]policy.CandidateRule, error) {
			return []policy.CandidateRule{
				{ID: "r1", Profile: profile, Method: "GET", Host: "api.openai.com"},
				{ID: "r2", Profile: profile, Method: "GET", Host: "pypi.org"},
			}, nil
		},
		ApplyAndReloadRulesFn: func(ctx context.Context, req ApplyRequest) error {
			*applied = req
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

func TestAdminPolicyGovernance_FullLifecycle(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var granted, revoked bool
	var applied ApplyRequest
	registerGov(env, govActivities(&granted, &revoked, &applied))
	env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalApproveBaselineWindow, WindowApprovalSignal{Approved: true, Approver: "ops"})
	}, time.Second)
	env.RegisterDelayedCallback(func() {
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
			ApprovedRuleIDs: []string{"r1"}, PromoteGlobal: true,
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
	if !granted || !revoked {
		t.Fatalf("window grant/revoke mismatch: granted=%v revoked=%v", granted, revoked)
	}
	if len(res.Promoted) != 1 || res.Promoted[0].ID != "r1" {
		t.Fatalf("unexpected promoted: %+v", res.Promoted)
	}
	if !applied.PromoteGlobal || len(applied.ApprovedRuleIDs) != 1 {
		t.Fatalf("unexpected apply request: %+v", applied)
	}
}

func TestAdminPolicyGovernance_WindowRejected(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var granted, revoked bool
	var applied ApplyRequest
	registerGov(env, govActivities(&granted, &revoked, &applied))
	env.RegisterWorkflow(AdminPolicyGovernanceWorkflow)

	// Never send the approve-baseline-window signal: times out.
	env.ExecuteWorkflow(AdminPolicyGovernanceWorkflow, GovernanceRequest{
		TargetProfile:        "profile-go-api",
		RequireWindowApprove: true,
		ObservationWin:       time.Minute,
		ApprovalTimeout:      30 * time.Minute,
	})

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow not completed")
	}
	var res GovernanceResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if !res.Rejected || granted {
		t.Fatalf("expected rejection without grant, got %+v granted=%v", res, granted)
	}
}
