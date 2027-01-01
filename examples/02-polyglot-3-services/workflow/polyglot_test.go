package polyglot

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"

	execpkg "github.com/leow/agentbaseline/internal/exec"
	wf "github.com/leow/agentbaseline/internal/workflow"
)

func registerPolyglotActivities(env *testsuite.TestWorkflowEnvironment, acts *wf.Activities) {
	for name, fn := range acts.ActivityNames() {
		if fn != nil {
			env.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name})
		}
	}
}

func TestPolyglotFactoryWorkflow_StructuredApprovalAndSpawnValidation(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	var spawns []wf.SpawnRequest
	var destroyed []string
	acts := &wf.Activities{
		AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
			spawns = append(spawns, req)
			return wf.SandboxHandle{SandboxID: req.SandboxID, RunID: req.RunID, Profile: req.Profile}, nil
		},
		ExecAgentLoopFn: func(ctx context.Context, h wf.SandboxHandle, cmd execpkg.ExecRequest) (wf.ExecResult, error) {
			return wf.ExecResult{ExitCode: 0}, nil
		},
		DestroySandboxFn: func(ctx context.Context, h wf.SandboxHandle) error {
			destroyed = append(destroyed, h.SandboxID)
			return nil
		},
	}
	registerPolyglotActivities(env, acts)
	env.RegisterWorkflow(PolyglotFactoryWorkflow)

	// Verify ALL 4 sandboxes are destroyed BEFORE the pr-approval signal fires,
	// then deliver a structured PRApprovalSignal.
	env.RegisterDelayedCallback(func() {
		if len(destroyed) != 4 {
			t.Errorf("expected all 4 sandboxes destroyed BEFORE pr-approval wait, got %d (%v)", len(destroyed), destroyed)
		}
		env.SignalWorkflow(wf.SignalPRApproval, wf.PRApprovalSignal{
			Approved:  true,
			Approver:  "alice",
			CommitSHA: "commit-42",
		})
	}, time.Minute)

	env.ExecuteWorkflow(PolyglotFactoryWorkflow, "run-poly-001")
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow not completed")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res PolyglotResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if !res.Approved || res.Approver != "alice" || res.CommitSHA != "commit-42" {
		t.Fatalf("unexpected approval result: %+v", res)
	}
	if res.Offline != 0 || len(res.Services) != 4 {
		t.Fatalf("expected 4 sandboxes (3 services + offline) with exit 0, got %+v", res)
	}
	if len(spawns) != 4 || len(destroyed) != 4 {
		t.Fatalf("expected 4 spawns and 4 destroys, got spawns=%d destroyed=%d", len(spawns), len(destroyed))
	}

	tokens := map[string]bool{}
	seen := map[string]bool{}
	for _, sp := range spawns {
		seen[sp.SandboxID+":"+sp.Profile] = true
		if sp.GrantTTL != time.Hour || sp.GrantTTL > wf.MaxGrantTTL {
			t.Errorf("invalid GrantTTL on %s: got %s", sp.Profile, sp.GrantTTL)
		}
		if sp.TokenBudget != wf.DefaultTokenBudget {
			t.Errorf("invalid TokenBudget on %s: got %d, want %d", sp.Profile, sp.TokenBudget, wf.DefaultTokenBudget)
		}
		if sp.CostBudget != wf.DefaultCostBudgetMicroUSD {
			t.Errorf("invalid CostBudget on %s: got %d, want %d", sp.Profile, sp.CostBudget, wf.DefaultCostBudgetMicroUSD)
		}
		if strings.TrimSpace(sp.ActivityToken) == "" {
			t.Errorf("missing ActivityToken on %s", sp.Profile)
		}
		if tokens[sp.ActivityToken] {
			t.Errorf("duplicate ActivityToken %q", sp.ActivityToken)
		}
		tokens[sp.ActivityToken] = true
	}

	for _, spec := range append(Services, ServiceSpec{Name: "integration-offline", Profile: "profile-integration-offline"}) {
		want := fmt.Sprintf("run-poly-001-%s:%s", spec.Name, spec.Profile)
		if !seen[want] {
			t.Fatalf("missing spawn %s (spawns: %v)", want, spawns)
		}
	}
}

func TestPolyglotFactoryWorkflow_BoolApprovalBackwardCompat(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	var spawns int
	var destroyed int
	acts := &wf.Activities{
		AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
			spawns++
			return wf.SandboxHandle{SandboxID: req.SandboxID, RunID: req.RunID, Profile: req.Profile}, nil
		},
		ExecAgentLoopFn: func(ctx context.Context, h wf.SandboxHandle, cmd execpkg.ExecRequest) (wf.ExecResult, error) {
			return wf.ExecResult{ExitCode: 0}, nil
		},
		DestroySandboxFn: func(ctx context.Context, h wf.SandboxHandle) error {
			destroyed++
			return nil
		},
	}
	registerPolyglotActivities(env, acts)
	env.RegisterWorkflow(PolyglotFactoryWorkflow)

	env.RegisterDelayedCallback(func() {
		if destroyed != 4 {
			t.Errorf("expected 4 destroys before pr-approval signal, got %d", destroyed)
		}
		env.SignalWorkflow(wf.SignalPRApproval, true)
	}, time.Minute)

	env.ExecuteWorkflow(PolyglotFactoryWorkflow, "run-poly-bool")
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res PolyglotResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if !res.Approved || spawns != 4 || destroyed != 4 {
		t.Fatalf("unexpected result: res=%+v spawns=%d destroyed=%d", res, spawns, destroyed)
	}
}

func TestPolyglotFactoryWorkflow_EmptyRunIDRejected(t *testing.T) {
	for _, id := range []string{"", "   "} {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		spawned := false
		acts := &wf.Activities{
			AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
				spawned = true
				return wf.SandboxHandle{}, nil
			},
		}
		registerPolyglotActivities(env, acts)
		env.RegisterWorkflow(PolyglotFactoryWorkflow)

		env.ExecuteWorkflow(PolyglotFactoryWorkflow, id)
		err := env.GetWorkflowError()
		if err == nil || !strings.Contains(err.Error(), "run_id is required") {
			t.Fatalf("expected run_id validation error for %q, got %v", id, err)
		}
		if spawned {
			t.Fatalf("unexpected spawn for empty run_id %q", id)
		}
	}
}

func TestPolyglotFactoryWorkflow_ErrorPathsDestroySandboxes(t *testing.T) {
	t.Run("service_verification_failure_destroys_spawned_sandboxes", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()

		var spawns []string
		var destroyed []string
		acts := &wf.Activities{
			AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
				spawns = append(spawns, req.SandboxID)
				return wf.SandboxHandle{SandboxID: req.SandboxID, RunID: req.RunID, Profile: req.Profile}, nil
			},
			ExecAgentLoopFn: func(ctx context.Context, h wf.SandboxHandle, cmd execpkg.ExecRequest) (wf.ExecResult, error) {
				if h.Profile == "profile-bun-ts" {
					return wf.ExecResult{ExitCode: 1, Output: "bun test failed"}, nil
				}
				return wf.ExecResult{ExitCode: 0}, nil
			},
			DestroySandboxFn: func(ctx context.Context, h wf.SandboxHandle) error {
				destroyed = append(destroyed, h.SandboxID)
				return nil
			},
		}
		registerPolyglotActivities(env, acts)
		env.RegisterWorkflow(PolyglotFactoryWorkflow)

		env.ExecuteWorkflow(PolyglotFactoryWorkflow, "run-poly-err1")
		if err := env.GetWorkflowError(); err == nil {
			t.Fatal("expected workflow error on bun test failure")
		}
		if len(spawns) != 2 || len(destroyed) != 2 || spawns[0] != destroyed[0] || spawns[1] != destroyed[1] {
			t.Fatalf("expected both spawned sandboxes destroyed on failure, spawns=%v destroyed=%v", spawns, destroyed)
		}
	})

	t.Run("offline_integration_activity_error_destroys_all_4", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()

		var spawns []string
		var destroyed []string
		acts := &wf.Activities{
			AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
				spawns = append(spawns, req.SandboxID)
				return wf.SandboxHandle{SandboxID: req.SandboxID, RunID: req.RunID, Profile: req.Profile}, nil
			},
			ExecAgentLoopFn: func(ctx context.Context, h wf.SandboxHandle, cmd execpkg.ExecRequest) (wf.ExecResult, error) {
				if h.Profile == "profile-integration-offline" {
					return wf.ExecResult{}, errors.New("vsock disconnected")
				}
				return wf.ExecResult{ExitCode: 0}, nil
			},
			DestroySandboxFn: func(ctx context.Context, h wf.SandboxHandle) error {
				destroyed = append(destroyed, h.SandboxID)
				return nil
			},
		}
		registerPolyglotActivities(env, acts)
		env.RegisterWorkflow(PolyglotFactoryWorkflow)

		env.ExecuteWorkflow(PolyglotFactoryWorkflow, "run-poly-err2")
		if err := env.GetWorkflowError(); err == nil {
			t.Fatal("expected workflow error on offline integration error")
		}
		if len(spawns) != 4 || len(destroyed) != 4 {
			t.Fatalf("expected all 4 sandboxes destroyed on error, spawns=%v destroyed=%v", spawns, destroyed)
		}
	})
}

func TestPolyglotFactoryWorkflow_StrictPolicyRejectsPlainBool(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	var destroyed int
	acts := &wf.Activities{
		Policy: &wf.GovernancePolicy{RequireApprovalIdentity: true},
		AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
			return wf.SandboxHandle{SandboxID: req.SandboxID, RunID: req.RunID, Profile: req.Profile}, nil
		},
		ExecAgentLoopFn: func(ctx context.Context, h wf.SandboxHandle, cmd execpkg.ExecRequest) (wf.ExecResult, error) {
			return wf.ExecResult{ExitCode: 0}, nil
		},
		DestroySandboxFn: func(ctx context.Context, h wf.SandboxHandle) error {
			destroyed++
			return nil
		},
	}
	registerPolyglotActivities(env, acts)
	env.RegisterWorkflow(PolyglotFactoryWorkflow)

	env.RegisterDelayedCallback(func() {
		if destroyed != 4 {
			t.Errorf("expected all 4 sandboxes destroyed before pr-approval, got %d", destroyed)
		}
		env.SignalWorkflow(wf.SignalPRApproval, true)
	}, time.Minute)

	env.ExecuteWorkflow(PolyglotFactoryWorkflow, "run-poly-strict")
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("unexpected workflow error: %v", err)
	}
	var res PolyglotResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Approved {
		t.Fatalf("expected plain bool approval to be rejected under RequireApprovalIdentity=true, got %+v", res)
	}
}
