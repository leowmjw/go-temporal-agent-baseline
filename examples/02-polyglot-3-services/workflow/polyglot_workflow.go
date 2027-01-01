// Package polyglot implements Example 2: a 3-service Go + Bun/TS +
// Python/uv pipeline where each service is built and verified inside its
// own least-privilege microVM, followed by an offline integration sandbox.
package polyglot

import (
	"fmt"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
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

// PolyglotResult reports per-service verification status and PR approval outcome.
type PolyglotResult struct {
	RunID     string         `json:"run_id"`
	Services  map[string]int `json:"services"` // name -> exit code
	Offline   int            `json:"offline_integration_exit_code"`
	Approved  bool           `json:"approved"`
	Approver  string         `json:"approver,omitempty"`
	CommitSHA string         `json:"commit_sha,omitempty"`
}

// PolyglotFactoryWorkflow spawns a separate microVM per service under its
// least-privilege Cedar profile, verifies each, destroys it immediately in a
// disconnected defer (on both success and error paths), then runs an offline
// integration sandbox before waiting on "pr-approval".
func PolyglotFactoryWorkflow(ctx workflow.Context, runID string) (PolyglotResult, error) {
	runID = strings.TrimSpace(runID)
	res := PolyglotResult{RunID: runID, Services: map[string]int{}, Offline: -1}
	if runID == "" {
		return res, temporal.NewNonRetryableApplicationError("run_id is required", "ValidationError", nil)
	}

	logger := workflow.GetLogger(ctx)
	pol := wf.FetchGovernancePolicy(ctx)
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	})

	grantTTL := time.Hour
	maxGrantTTL := pol.MaxGrantTTL
	if maxGrantTTL <= 0 || maxGrantTTL > wf.MaxGrantTTL {
		maxGrantTTL = wf.MaxGrantTTL
	}
	if grantTTL > maxGrantTTL {
		grantTTL = maxGrantTTL
	}

	wfInfo := workflow.GetInfo(ctx)
	wfToken := fmt.Sprintf("%s/%s", wfInfo.WorkflowExecution.ID, string(wfInfo.WorkflowExecution.RunID))

	runService := func(spec ServiceSpec) error {
		sandboxID := fmt.Sprintf("%s-%s", runID, spec.Name)
		var handle wf.SandboxHandle
		if err := workflow.ExecuteActivity(actx, wf.ActivityAuthorizeAndSpawn, wf.SpawnRequest{
			RunID:         runID,
			SandboxID:     sandboxID,
			Profile:       spec.Profile,
			GrantTTL:      grantTTL,
			TokenBudget:   wf.DefaultTokenBudget,
			CostBudget:    wf.DefaultCostBudgetMicroUSD,
			ActivityToken: fmt.Sprintf("%s/%s", wfToken, spec.Name),
		}).Get(ctx, &handle); err != nil {
			return err
		}
		defer func() {
			dctx, _ := workflow.NewDisconnectedContext(ctx)
			if derr := workflow.ExecuteActivity(
				workflow.WithActivityOptions(dctx, workflow.ActivityOptions{
					StartToCloseTimeout: time.Minute,
					RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
				}),
				wf.ActivityDestroySandbox, handle,
			).Get(dctx, nil); derr != nil {
				logger.Error("sandbox destroy failed; VM may be leaked",
					"run_id", runID, "service", spec.Name, "sandbox_id", handle.SandboxID, "error", derr)
			}
		}()

		var out wf.ExecResult
		err := workflow.ExecuteActivity(actx, wf.ActivityExecAgentLoop, handle, execpkg.ExecRequest{
			RunID:   runID,
			Command: spec.Verify,
			Workdir: spec.Workdir,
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
		logger.Info("service verified", "run_id", runID, "service", spec.Name)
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

	// Wait for human merge approval after all 4 sandboxes have been destroyed.
	approved := false
	approver := ""
	commitSHA := ""
	sigCtx, cancelSig := workflow.WithCancel(ctx)
	sig := workflow.GetSignalChannel(sigCtx, wf.SignalPRApproval)
	sel := workflow.NewSelector(sigCtx)
	sel.AddReceive(sig, func(ch workflow.ReceiveChannel, more bool) {
		var raw any
		ch.Receive(sigCtx, &raw)
		decoded, isPlainBool, derr := wf.DecodePRApprovalSignal(raw)
		if derr != nil {
			logger.Warn("invalid pr-approval signal payload", "run_id", runID, "error", derr)
			return
		}
		decision := wf.EvaluatePRApproval(decoded, isPlainBool, pol, "")
		approved = decision.Approved
		approver = decision.Approver
		commitSHA = decision.CommitSHA
		if decision.Rejected {
			logger.Warn("pr-approval rejected",
				"run_id", runID, "approver", decision.Approver, "reason", decision.Reason)
		}
	})
	sel.AddFuture(workflow.NewTimer(sigCtx, wf.MaxApprovalTimeout), func(f workflow.Future) {
		_ = f.Get(sigCtx, nil)
	})
	sel.Select(sigCtx)
	cancelSig()

	res.Approved = approved
	res.Approver = approver
	res.CommitSHA = commitSHA
	return res, nil
}
