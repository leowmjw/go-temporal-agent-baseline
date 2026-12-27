package polyglot

import (
	"context"
	"fmt"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"

	execpkg "github.com/leow/agentbaseline/internal/exec"
	wf "github.com/leow/agentbaseline/internal/workflow"
)

func TestPolyglotFactoryWorkflow(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	var spawns []string
	var destroyed []string
	acts := &wf.Activities{
		AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
			spawns = append(spawns, req.SandboxID+":"+req.Profile)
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
	for name, fn := range acts.ActivityNames() {
		if fn != nil {
			env.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name})
		}
	}
	env.RegisterWorkflow(PolyglotFactoryWorkflow)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("pr-approval", true)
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
	if !res.Approved {
		t.Fatal("expected approval")
	}
	if len(res.Services) != 4 {
		t.Fatalf("expected 4 sandboxes (3 services + offline), got %v", res.Services)
	}
	if len(destroyed) != len(spawns) {
		t.Fatalf("spawns %v but destroyed %v", spawns, destroyed)
	}
	seen := map[string]bool{}
	for _, s := range spawns {
		seen[s] = true
	}
	for _, spec := range append(Services, ServiceSpec{Name: "integration-offline", Profile: "profile-integration-offline"}) {
		want := fmt.Sprintf("run-poly-001-%s:%s", spec.Name, spec.Profile)
		if !seen[want] {
			t.Fatalf("missing spawn %s (spawns: %v)", want, spawns)
		}
	}
}
