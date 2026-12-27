package workflow

import (
	"context"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"

	execpkg "github.com/leow/agentbaseline/internal/exec"
)

func testActivities(t *testing.T, destroyed *bool, ran *[]string) *Activities {
	return &Activities{
		AuthorizeAndSpawnFn: func(ctx context.Context, req SpawnRequest) (SandboxHandle, error) {
			return SandboxHandle{SandboxID: req.SandboxID, RunID: req.RunID, Profile: req.Profile}, nil
		},
		ExecAgentLoopFn: func(ctx context.Context, h SandboxHandle, cmd execpkg.ExecRequest) (ExecResult, error) {
			*ran = append(*ran, cmd.Command[0])
			return ExecResult{ExitCode: 0, Output: "ok"}, nil
		},
		DestroySandboxFn: func(ctx context.Context, h SandboxHandle) error {
			*destroyed = true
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

func TestSoftwareFactoryLevel2Workflow_Approval(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var destroyed bool
	var ran []string
	registerAll(env, testActivities(t, &destroyed, &ran))
	env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("pr-approval", true)
	}, time.Minute)

	env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
		RunID: "run-1", SandboxID: "sbx-1", Profile: "level2-coding-workers",
		GrantTTL: time.Hour,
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
	if len(ran) != 2 {
		t.Fatalf("expected 2 commands, ran %v", ran)
	}
	if !destroyed {
		t.Fatal("sandbox not destroyed")
	}
}

func TestSoftwareFactoryLevel2Workflow_Timeout(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var destroyed bool
	var ran []string
	registerAll(env, testActivities(t, &destroyed, &ran))
	env.RegisterWorkflow(SoftwareFactoryLevel2Workflow)

	env.ExecuteWorkflow(SoftwareFactoryLevel2Workflow, RunRequest{
		RunID: "run-2", SandboxID: "sbx-2", Profile: "level2-coding-workers",
		GrantTTL: time.Hour,
		Commands: []execpkg.ExecRequest{
			{RunID: "run-2", Command: []string{"go", "build", "./..."}},
		},
	})

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow not completed")
	}
	var res RunResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Approved {
		t.Fatal("expected approval timeout")
	}
	if !destroyed {
		t.Fatal("sandbox not destroyed")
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
