package workflow

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"

	execpkg "github.com/leow/agentbaseline/internal/exec"
)

func testActivities(destroyed *bool, destroyCount *int, ran *[]string, capturedSpawn *SpawnRequest) *Activities {
	return &Activities{
		AuthorizeAndSpawnFn: func(ctx context.Context, req SpawnRequest) (SandboxHandle, error) {
			if capturedSpawn != nil {
				*capturedSpawn = req
			}
			sbxID := req.SandboxID
			if sbxID == "" {
				sbxID = "sbx-minted-" + req.RunID
			}
			return SandboxHandle{SandboxID: sbxID, RunID: req.RunID, Profile: req.Profile}, nil
		},
		ExecAgentLoopFn: func(ctx context.Context, h SandboxHandle, cmd execpkg.ExecRequest) (ExecResult, error) {
			if ran != nil && len(cmd.Command) > 0 {
				*ran = append(*ran, cmd.Command[0])
			}
			return ExecResult{ExitCode: 0, Output: "ok"}, nil
		},
		DestroySandboxFn: func(ctx context.Context, h SandboxHandle) error {
			if destroyed != nil {
				*destroyed = true
			}
			if destroyCount != nil {
				*destroyCount++
			}
			return nil
		},
	}
}

func registerAll(env *testsuite.TestWorkflowEnvironment, a *Activities) {
	for name, fn := range a.ActivityNames() {
		if fn != nil {
			env.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name})
		}
	}
}

func TestSoftwareFactoryLevel2Workflow_DestroyBeforeApprovalWaitAndDevBoolSignal(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var destroyed bool
	var destroyCount int
	var ran []string
	var capturedSpawn SpawnRequest

	registerAll(env, testActivities(&destroyed, &destroyCount, &ran, &capturedSpawn))
	env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

	// Verify the microVM is ALREADY destroyed BEFORE the pr-approval signal fires.
	env.RegisterDelayedCallback(func() {
		if !destroyed || destroyCount != 1 {
			t.Errorf("expected sandbox destroyed BEFORE pr-approval signal; destroyed=%v count=%d", destroyed, destroyCount)
		}
		env.SignalWorkflow(SignalPRApproval, true)
	}, time.Minute)

	env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
		RunID:       "run-1",
		Initiator:   "alice",
		Profile:     "level2-coding-workers",
		GrantTTL:    time.Hour,
		TokenBudget: 150_000,
		CostBudget:  3_000_000,
		Commands: []execpkg.ExecRequest{
			{RunID: "run-1", Command: []string{"go", "build", "./..."}},
			{RunID: "run-1", Command: []string{"go", "test", "./..."}},
		},
	})

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow not completed")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res RunResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if !res.Approved || res.ExitCode != 0 {
		t.Fatalf("unexpected result %+v", res)
	}
	if res.SandboxID != "sbx-minted-run-1" {
		t.Fatalf("expected host-minted sandbox ID, got %q", res.SandboxID)
	}
	if len(ran) != 2 {
		t.Fatalf("expected 2 commands, ran %v", ran)
	}
	if !destroyed || destroyCount != 1 {
		t.Fatalf("expected single destroy, destroyed=%v count=%d", destroyed, destroyCount)
	}
	if capturedSpawn.GrantTTL != time.Hour || capturedSpawn.TokenBudget != 150_000 || capturedSpawn.CostBudget != 3_000_000 {
		t.Fatalf("unexpected spawn budgets/ttl: %+v", capturedSpawn)
	}
	if !strings.Contains(capturedSpawn.ActivityToken, "/") {
		t.Fatalf("expected deterministic workflow activity token, got %q", capturedSpawn.ActivityToken)
	}
}

func TestSoftwareFactoryLevel2Workflow_TimeoutAndDefaults(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var destroyed bool
	var destroyCount int
	var ran []string
	var capturedSpawn SpawnRequest

	registerAll(env, testActivities(&destroyed, &destroyCount, &ran, &capturedSpawn))
	env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

	env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
		RunID:   "run-2",
		Profile: "level2-coding-workers",
		// Leave GrantTTL, TokenBudget, CostBudget zero to verify secure defaults.
		Commands: []execpkg.ExecRequest{
			{RunID: "run-2", Command: []string{"go", "build", "./..."}},
		},
	})

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow not completed")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("unexpected workflow error: %v", err)
	}
	var res RunResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Approved {
		t.Fatal("expected approval timeout")
	}
	if !destroyed || destroyCount != 1 {
		t.Fatalf("sandbox not destroyed before timeout: destroyed=%v count=%d", destroyed, destroyCount)
	}
	if capturedSpawn.GrantTTL != DefaultGrantTTL {
		t.Fatalf("expected default grant TTL %s, got %s", DefaultGrantTTL, capturedSpawn.GrantTTL)
	}
	if capturedSpawn.TokenBudget != DefaultTokenBudget {
		t.Fatalf("expected default token budget %d, got %d", DefaultTokenBudget, capturedSpawn.TokenBudget)
	}
	if capturedSpawn.CostBudget != DefaultCostBudgetMicroUSD {
		t.Fatalf("expected default cost budget %d, got %d", DefaultCostBudgetMicroUSD, capturedSpawn.CostBudget)
	}
}

func TestSoftwareFactoryLevel2Workflow_InputValidation(t *testing.T) {
	cases := []struct {
		name    string
		policy  *GovernancePolicy
		req     RunRequest
		wantErr string
	}{
		{
			name:    "empty_profile",
			req:     RunRequest{RunID: "run-v1", Profile: ""},
			wantErr: "profile is required",
		},
		{
			name:    "whitespace_profile",
			req:     RunRequest{RunID: "run-v2", Profile: "   "},
			wantErr: "profile is required",
		},
		{
			name:    "empty_run_id",
			req:     RunRequest{RunID: "", Profile: "level2-coding-workers"},
			wantErr: "run_id is required",
		},
		{
			name:    "grant_ttl_exceeds_max",
			req:     RunRequest{RunID: "run-v3", Profile: "level2-coding-workers", GrantTTL: MaxGrantTTL + time.Minute},
			wantErr: "exceeds maximum allowed",
		},
		{
			name:    "grant_ttl_huge_rejected",
			req:     RunRequest{RunID: "run-v4", Profile: "level2-coding-workers", GrantTTL: 100000 * time.Hour},
			wantErr: "exceeds maximum allowed",
		},
		{
			name:    "grant_ttl_exceeds_host_policy_cap",
			policy:  &GovernancePolicy{MaxGrantTTL: time.Hour},
			req:     RunRequest{RunID: "run-v5", Profile: "level2-coding-workers", GrantTTL: 2 * time.Hour},
			wantErr: "exceeds maximum allowed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ts testsuite.WorkflowTestSuite
			env := ts.NewTestWorkflowEnvironment()
			spawned := false
			acts := &Activities{
				Policy: tc.policy,
				AuthorizeAndSpawnFn: func(ctx context.Context, req SpawnRequest) (SandboxHandle, error) {
					spawned = true
					return SandboxHandle{SandboxID: "sbx", RunID: req.RunID, Profile: req.Profile}, nil
				},
			}
			registerAll(env, acts)
			env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

			env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, tc.req)
			if !env.IsWorkflowCompleted() {
				t.Fatal("workflow not completed")
			}
			err := env.GetWorkflowError()
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if spawned {
				t.Fatal("AuthorizeAndSpawn must not be called on invalid input")
			}
		})
	}
}

func TestSoftwareFactoryLevel2Workflow_SeparateApproverPolicy(t *testing.T) {
	t.Run("self_approval_rejected", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var destroyed bool
		var destroyCount int
		acts := testActivities(&destroyed, &destroyCount, nil, nil)
		acts.Policy = &GovernancePolicy{RequireSeparateApprover: true}
		registerAll(env, acts)
		env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

		env.RegisterDelayedCallback(func() {
			if !destroyed {
				t.Errorf("expected sandbox destroyed before pr-approval signal")
			}
			env.SignalWorkflow(SignalPRApproval, PRApprovalSignal{
				Approved:  true,
				Approver:  "alice",
				CommitSHA: "deadbeef",
			})
		}, time.Minute)

		env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
			RunID:     "run-sep-1",
			Initiator: "alice",
			Profile:   "level2-coding-workers",
			Commands:  []execpkg.ExecRequest{{RunID: "run-sep-1", Command: []string{"go", "test", "./..."}}},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res RunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Approved {
			t.Fatalf("expected self-approval to be rejected, got %+v", res)
		}
		if res.Approver != "alice" {
			t.Fatalf("expected rejected approver recorded for audit, got %+v", res)
		}
		if !destroyed || destroyCount != 1 {
			t.Fatalf("expected sandbox destroyed once, destroyed=%v count=%d", destroyed, destroyCount)
		}
	})

	t.Run("self_approval_case_insensitive_rejected", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var destroyed bool
		acts := testActivities(&destroyed, nil, nil, nil)
		acts.Policy = &GovernancePolicy{RequireSeparateApprover: true}
		registerAll(env, acts)
		env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalPRApproval, PRApprovalSignal{
				Approved: true,
				Approver: "Alice",
			})
		}, time.Minute)

		env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
			RunID:     "run-sep-ci",
			Initiator: "alice",
			Profile:   "level2-coding-workers",
			Commands:  []execpkg.ExecRequest{{RunID: "run-sep-ci", Command: []string{"go", "test", "./..."}}},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res RunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Approved {
			t.Fatalf("expected case-insensitive self-approval to be rejected, got %+v", res)
		}
	})

	t.Run("distinct_approver_with_commit_sha_approved", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var destroyed bool
		var destroyCount int
		acts := testActivities(&destroyed, &destroyCount, nil, nil)
		acts.Policy = &GovernancePolicy{RequireSeparateApprover: true}
		registerAll(env, acts)
		env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

		env.RegisterDelayedCallback(func() {
			if !destroyed {
				t.Errorf("expected sandbox destroyed before pr-approval signal")
			}
			env.SignalWorkflow(SignalPRApproval, PRApprovalSignal{
				Approved:  true,
				Approver:  "bob",
				CommitSHA: "abc1234",
			})
		}, time.Minute)

		env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
			RunID:     "run-sep-2",
			Initiator: "alice",
			Profile:   "level2-coding-workers",
			Commands:  []execpkg.ExecRequest{{RunID: "run-sep-2", Command: []string{"go", "test", "./..."}}},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res RunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if !res.Approved || res.Approver != "bob" || res.CommitSHA != "abc1234" || res.ExitCode != 0 {
			t.Fatalf("unexpected result %+v", res)
		}
		if !destroyed || destroyCount != 1 {
			t.Fatalf("expected sandbox destroyed once, destroyed=%v count=%d", destroyed, destroyCount)
		}
	})

	t.Run("plain_bool_rejected_when_identity_required", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var destroyed bool
		acts := testActivities(&destroyed, nil, nil, nil)
		acts.Policy = &GovernancePolicy{RequireApprovalIdentity: true}
		registerAll(env, acts)
		env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

		env.RegisterDelayedCallback(func() {
			if !destroyed {
				t.Errorf("expected sandbox destroyed before pr-approval signal")
			}
			env.SignalWorkflow(SignalPRApproval, true)
		}, time.Minute)

		env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
			RunID:     "run-id-req",
			Initiator: "alice",
			Profile:   "level2-coding-workers",
			Commands:  []execpkg.ExecRequest{{RunID: "run-id-req", Command: []string{"go", "test", "./..."}}},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res RunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Approved {
			t.Fatalf("expected plain bool approval to be rejected when RequireApprovalIdentity=true, got %+v", res)
		}
		if !destroyed {
			t.Fatal("sandbox not destroyed")
		}
	})

	t.Run("empty_approver_structured_signal_rejected", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		var destroyed bool
		acts := testActivities(&destroyed, nil, nil, nil)
		acts.Policy = &GovernancePolicy{RequireSeparateApprover: true}
		registerAll(env, acts)
		env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalPRApproval, PRApprovalSignal{Approved: true, Approver: "   "})
		}, time.Minute)

		env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
			RunID:     "run-empty-approver",
			Initiator: "alice",
			Profile:   "level2-coding-workers",
			Commands:  []execpkg.ExecRequest{{RunID: "run-empty-approver", Command: []string{"go", "test", "./..."}}},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res RunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Approved {
			t.Fatalf("expected empty approver to be rejected, got %+v", res)
		}
	})
}

func TestSoftwareFactoryLevel2Workflow_CommandFailureDestroysImmediately(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var destroyed bool
	var destroyCount int
	acts := &Activities{
		AuthorizeAndSpawnFn: func(ctx context.Context, req SpawnRequest) (SandboxHandle, error) {
			return SandboxHandle{SandboxID: "sbx-fail", RunID: req.RunID, Profile: req.Profile}, nil
		},
		ExecAgentLoopFn: func(ctx context.Context, h SandboxHandle, cmd execpkg.ExecRequest) (ExecResult, error) {
			return ExecResult{ExitCode: 2, Output: "build failed"}, nil
		},
		DestroySandboxFn: func(ctx context.Context, h SandboxHandle) error {
			destroyed = true
			destroyCount++
			return nil
		},
	}
	registerAll(env, acts)
	env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

	env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
		RunID:    "run-fail",
		Profile:  "level2-coding-workers",
		Commands: []execpkg.ExecRequest{{RunID: "run-fail", Command: []string{"go", "build", "./..."}}},
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var res RunResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Approved || res.ExitCode != 2 {
		t.Fatalf("expected failed command result, got %+v", res)
	}
	if !destroyed || destroyCount != 1 {
		t.Fatalf("expected immediate sandbox destroy on command failure, destroyed=%v count=%d", destroyed, destroyCount)
	}
}

func TestSoftwareFactoryLevel2Workflow_OptionalAuditHook(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var destroyed bool
	var events []WorkflowAuditEvent
	acts := testActivities(&destroyed, nil, nil, nil)
	acts.OnActivityEventFn = func(ctx context.Context, ev WorkflowAuditEvent) error {
		events = append(events, ev)
		return nil
	}
	registerAll(env, acts)
	env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalPRApproval, PRApprovalSignal{Approved: true, Approver: "bob", CommitSHA: "sha1"})
	}, time.Minute)

	env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
		RunID:     "run-audit",
		Initiator: "alice",
		Profile:   "level2-coding-workers",
		Commands:  []execpkg.ExecRequest{{RunID: "run-audit", Command: []string{"go", "test", "./..."}}},
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	if len(events) == 0 || events[len(events)-1].Outcome != "approved" || events[len(events)-1].Approver != "bob" {
		t.Fatalf("expected approved audit event, got %+v", events)
	}
}

func TestDecodePRApprovalSignal(t *testing.T) {
	sig, isBool, err := DecodePRApprovalSignal(true)
	if err != nil || !isBool || !sig.Approved {
		t.Fatalf("bool decode failed: sig=%+v isBool=%v err=%v", sig, isBool, err)
	}
	sig, isBool, err = DecodePRApprovalSignal(map[string]any{
		"approved":   true,
		"approver":   "alice",
		"commit_sha": "sha256:1234",
	})
	if err != nil || isBool || !sig.Approved || sig.Approver != "alice" || sig.CommitSHA != "sha256:1234" {
		t.Fatalf("map decode failed: sig=%+v isBool=%v err=%v", sig, isBool, err)
	}
	if _, _, err := DecodePRApprovalSignal(nil); err == nil {
		t.Fatal("expected error on nil signal")
	}
}

func TestStore(t *testing.T) {
	s := NewStore[string, int]()
	s.Set("a", 1)
	if v, ok := s.Get("a"); !ok || v != 1 {
		t.Fatal("get failed")
	}
	if len(s.List()) != 1 {
		t.Fatal("list failed")
	}
	s.Delete("a")
	if _, ok := s.Get("a"); ok {
		t.Fatal("delete failed")
	}
}
