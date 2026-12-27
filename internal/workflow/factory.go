// Package workflow implements the AgentBaseline Level 2 Temporal workflows:
// the single-service factory run and the admin policy-governance loop.
// Activity dependencies are anonymous struct function fields so
// go.temporal.io/sdk/testsuite swaps hypervisor/filesystem calls inline.
package workflow

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	execpkg "github.com/leow/agentbaseline/internal/exec"
	"github.com/leow/agentbaseline/internal/policy"
)

// Store is a generic typed registry keyed by comparable K.
type Store[K comparable, V any] struct {
	mu sync.RWMutex
	m  map[K]V
}

// NewStore creates an empty store.
func NewStore[K comparable, V any]() *Store[K, V] {
	return &Store[K, V]{m: map[K]V{}}
}

// Get returns the value and whether it exists.
func (s *Store[K, V]) Get(k K) (V, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[k]
	return v, ok
}

// Set stores v under k.
func (s *Store[K, V]) Set(k K, v V) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
}

// Delete removes k.
func (s *Store[K, V]) Delete(k K) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
}

// List returns all keys.
func (s *Store[K, V]) List() []K {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]K, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	return out
}

// --- Contracts -----------------------------------------------------------

// SpawnRequest asks the host to claim and bind a sandbox for a run.
type SpawnRequest struct {
	RunID       string        `json:"run_id"`
	SandboxID   string        `json:"sandbox_id"`
	Profile     string        `json:"profile"`
	GrantTTL    time.Duration `json:"grant_ttl"`
	TokenBudget int64         `json:"token_budget"`
	CostBudget  int64         `json:"cost_budget_micro_usd"`
}

// SandboxHandle identifies a claimed microVM to subsequent activities.
type SandboxHandle struct {
	SandboxID string `json:"sandbox_id"`
	RunID     string `json:"run_id"`
	Profile   string `json:"profile"`
}

// ExecResult is the outcome of a guest command run.
type ExecResult struct {
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

// RunRequest is the input to SoftwareFactoryLevel2Workflow.
type RunRequest struct {
	RunID     string                `json:"run_id"`
	SandboxID string                `json:"sandbox_id"`
	Profile   string                `json:"profile"`
	GrantTTL  time.Duration         `json:"grant_ttl"`
	Commands  []execpkg.ExecRequest `json:"commands"`
}

// RunResult reports the aggregate exit status of the agent loop.
type RunResult struct {
	RunID    string `json:"run_id"`
	Approved bool   `json:"approved"`
	ExitCode int    `json:"exit_code"`
}

// ApplyRequest asks the host to write promoted rules to the policy file
// and hot-reload the runtime.
type ApplyRequest struct {
	TargetProfile   string   `json:"target_profile"`
	ApprovedRuleIDs []string `json:"approved_rule_ids"`
	PromoteGlobal   bool     `json:"promote_global"`
	TargetFile      string   `json:"target_policy_file"`
}

// Activities bundles host-touching operations as swappable hooks.
type Activities struct {
	AuthorizeAndSpawnFn     func(ctx context.Context, req SpawnRequest) (SandboxHandle, error)
	ExecAgentLoopFn         func(ctx context.Context, h SandboxHandle, cmd execpkg.ExecRequest) (ExecResult, error)
	DestroySandboxFn        func(ctx context.Context, h SandboxHandle) error
	GrantBaselineWindowFn   func(ctx context.Context, profile string, ttl time.Duration) (time.Time, error)
	RevokeBaselineWindowFn  func(ctx context.Context, profile string) error
	CollectCandidateRulesFn func(ctx context.Context, profile string) ([]policy.CandidateRule, error)
	ApplyAndReloadRulesFn   func(ctx context.Context, req ApplyRequest) error
}

// ActivityNames maps stable Temporal activity names to the hook fields
// that are actually configured; nil hooks are omitted.
func (a *Activities) ActivityNames() map[string]any {
	all := map[string]any{
		"AuthorizeAndSpawn":     a.AuthorizeAndSpawnFn,
		"ExecAgentLoop":         a.ExecAgentLoopFn,
		"DestroySandbox":        a.DestroySandboxFn,
		"GrantBaselineWindow":   a.GrantBaselineWindowFn,
		"RevokeBaselineWindow":  a.RevokeBaselineWindowFn,
		"CollectCandidateRules": a.CollectCandidateRulesFn,
		"ApplyAndReloadRules":   a.ApplyAndReloadRulesFn,
	}
	for name, fn := range all {
		if fn == nil {
			delete(all, name)
		}
	}
	return all
}

// SoftwareFactoryLevel2Workflow claims a warm microVM, executes the agent
// command loop, waits on the "pr-approval" signal (24h timeout), and
// destroys the sandbox in a disconnected defer.
func SoftwareFactoryLevel2Workflow(ctx workflow.Context, req RunRequest) (RunResult, error) {
	logger := workflow.GetLogger(ctx)
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		// VM-mutating activities must not retry blindly: a retry after a
		// partial Claim leaks warm-pool capacity.
		RetryPolicy: &temporal.RetryPolicy{MaximumAttempts: 3},
	})

	var handle SandboxHandle
	err := workflow.ExecuteActivity(actx, "AuthorizeAndSpawn", SpawnRequest{
		RunID:     req.RunID,
		SandboxID: req.SandboxID,
		Profile:   req.Profile,
		GrantTTL:  req.GrantTTL,
	}).Get(ctx, &handle)
	if err != nil {
		return RunResult{RunID: req.RunID, ExitCode: -1}, fmt.Errorf("spawn: %w", err)
	}
	defer func() {
		dctx, _ := workflow.NewDisconnectedContext(ctx)
		err := workflow.ExecuteActivity(
			workflow.WithActivityOptions(dctx, workflow.ActivityOptions{StartToCloseTimeout: time.Minute}),
			"DestroySandbox", handle).Get(dctx, nil)
		if err != nil {
			logger.Error("sandbox destroy failed; VM may be leaked",
				"sandbox_id", handle.SandboxID, "error", err)
		}
	}()

	exitCode := 0
	for _, cmd := range req.Commands {
		var res ExecResult
		if err := workflow.ExecuteActivity(actx, "ExecAgentLoop", handle, cmd).Get(ctx, &res); err != nil {
			return RunResult{RunID: req.RunID, ExitCode: -1}, fmt.Errorf("exec %v: %w", cmd.Command, err)
		}
		exitCode = res.ExitCode
		if exitCode != 0 {
			logger.Warn("agent command failed", "command", cmd.Command, "exit", exitCode)
			return RunResult{RunID: req.RunID, ExitCode: exitCode}, nil
		}
	}

	// Wait for human approval before reporting success.
	approved := false
	sig := workflow.GetSignalChannel(ctx, "pr-approval")
	timer := workflow.NewTimer(ctx, 24*time.Hour)
	sel := workflow.NewSelector(ctx)
	sel.AddReceive(sig, func(ch workflow.ReceiveChannel, more bool) {
		var v bool
		ch.Receive(ctx, &v)
		approved = v
	})
	sel.AddFuture(timer, func(f workflow.Future) {
		_ = f.Get(ctx, nil)
	})
	sel.Select(ctx)
	return RunResult{RunID: req.RunID, Approved: approved, ExitCode: exitCode}, nil
}
