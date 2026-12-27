// Package polyglot implements Example 2: a 3-service Go + Bun/TS +
// Python/uv pipeline where each service is built and verified inside its
// own least-privilege microVM, followed by an offline integration sandbox.
package polyglot

import (
	"fmt"
	"time"

	"go.temporal.io/sdk/workflow"

	execpkg "github.com/leow/agentbaseline/internal/exec"
	wf "github.com/leow/agentbaseline/internal/workflow"
)

// ServiceSpec describes one polyglot service sandbox.
type ServiceSpec struct {
	Name    string
	Profile string
	Workdir string
	Verify  []string
}

// Services is the fixed 3-service pipeline for Example 2.
var Services = []ServiceSpec{
	{
		Name: "checkout-api", Profile: "profile-go-api",
		Workdir: "/workspace/services/checkout-api",
		Verify:  []string{"go", "test", "-race", "./..."},
	},
	{
		Name: "risk-gateway", Profile: "profile-bun-ts",
		Workdir: "/workspace/services/risk-gateway",
		Verify:  []string{"bun", "test"},
	},
	{
		Name: "fraud-inference", Profile: "profile-python-uv",
		Workdir: "/workspace/services/fraud-inference",
		Verify:  []string{"uv", "run", "--no-progress", "score.py", "--self-test"},
	},
}

// PolyglotResult reports per-service verification status.
type PolyglotResult struct {
	RunID    string         `json:"run_id"`
	Services map[string]int `json:"services"` // name -> exit code
	Offline  int            `json:"offline_integration_exit_code"`
	Approved bool           `json:"approved"`
}

// PolyglotFactoryWorkflow spawns a separate microVM per service under its
// least-privilege Cedar profile, verifies each, destroys it, then runs an
// offline integration sandbox before waiting on "pr-approval".
func PolyglotFactoryWorkflow(ctx workflow.Context, runID string) (PolyglotResult, error) {
	logger := workflow.GetLogger(ctx)
	res := PolyglotResult{RunID: runID, Services: map[string]int{}, Offline: -1}
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
	})

	runService := func(spec ServiceSpec) error {
		sandboxID := fmt.Sprintf("%s-%s", runID, spec.Name)
		var handle wf.SandboxHandle
		if err := workflow.ExecuteActivity(actx, "AuthorizeAndSpawn", wf.SpawnRequest{
			RunID: runID, SandboxID: sandboxID, Profile: spec.Profile,
			GrantTTL: time.Hour,
		}).Get(ctx, &handle); err != nil {
			return err
		}
		defer func() {
			dctx, _ := workflow.NewDisconnectedContext(ctx)
			_ = workflow.ExecuteActivity(
				workflow.WithActivityOptions(dctx, workflow.ActivityOptions{StartToCloseTimeout: time.Minute}),
				"DestroySandbox", handle).Get(dctx, nil)
		}()

		var out wf.ExecResult
		err := workflow.ExecuteActivity(actx, "ExecAgentLoop", handle, execpkg.ExecRequest{
			RunID: runID, Command: spec.Verify, Workdir: spec.Workdir,
		}).Get(ctx, &out)
		if err != nil {
			return err
		}
		res.Services[spec.Name] = out.ExitCode
		if out.ExitCode != 0 {
			return fmt.Errorf("%s verification failed (%d)", spec.Name, out.ExitCode)
		}
		return nil
	}

	for _, spec := range Services {
		if err := runService(spec); err != nil {
			return res, err
		}
		logger.Info("service verified", "service", spec.Name)
	}

	// Offline integration sandbox: no permit rules for this profile means
	// enforce_deny on every egress attempt.
	if err := runService(ServiceSpec{
		Name: "integration-offline", Profile: "profile-integration-offline",
		Workdir: "/workspace/services",
		Verify:  []string{"go", "test", "-tags", "offline", "./integration/..."},
	}); err != nil {
		return res, err
	}
	res.Offline = res.Services["integration-offline"]

	// Wait for human merge approval.
	approved := false
	sig := workflow.GetSignalChannel(ctx, "pr-approval")
	sel := workflow.NewSelector(ctx)
	sel.AddReceive(sig, func(ch workflow.ReceiveChannel, more bool) {
		ch.Receive(ctx, &approved)
	})
	sel.AddFuture(workflow.NewTimer(ctx, 24*time.Hour), func(f workflow.Future) {
		_ = f.Get(ctx, nil)
	})
	sel.Select(ctx)
	res.Approved = approved
	return res, nil
}
