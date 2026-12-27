//go:build darwin

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/worker"

	"github.com/leow/agentbaseline/internal/audit"
	execpkg "github.com/leow/agentbaseline/internal/exec"
	"github.com/leow/agentbaseline/internal/policy"
	"github.com/leow/agentbaseline/internal/pool"
	"github.com/leow/agentbaseline/internal/proxy"
	"github.com/leow/agentbaseline/internal/storage"
	"github.com/leow/agentbaseline/internal/telemetry"
	wf "github.com/leow/agentbaseline/internal/workflow"
)

// daemon bundles the host control-plane components.
type daemon struct {
	tel       *telemetry.Provider
	ledger    *audit.Ledger
	baseliner *policy.Baseliner
	runtime   *proxy.PolicyRuntime
	ca        *proxy.CertAuthority
	budgets   *proxy.BudgetTracker
	px        *proxy.MITMProxy
	warmPool  *pool.WarmPool
	act       *wf.Activities
	store     *wf.Store[string, *pool.WarmVM]
	dummies   *wf.Store[string, map[string]string]

	policyPath string
	poolSize   int
}

// PolicyPath returns the active Cedar policy file path.
func (d *daemon) PolicyPath() string { return d.policyPath }

// PoolSize returns the warm pool target size.
func (d *daemon) PoolSize() int { return d.poolSize }

func mustNewDaemon(ctx context.Context) *daemon {
	tel, err := telemetry.InitHoneycomb(ctx)
	if err != nil {
		slog.Error("telemetry init", "error", err)
		os.Exit(1)
	}
	log := slog.New(tel.Handler)
	slog.SetDefault(log)

	dbPath := getenv("SANDBOX_DB_PATH", "var/audit.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		log.Error("mkdir db dir", "error", err)
		os.Exit(1)
	}
	ledger, err := audit.Open(dbPath)
	if err != nil {
		log.Error("open audit ledger", "db", dbPath, "error", err)
		os.Exit(1)
	}
	baseliner, err := policy.NewBaseliner(ledger.DB())
	if err != nil {
		log.Error("baseliner", "error", err)
		os.Exit(1)
	}

	policyPath := getenv("SANDBOX_POLICY_PATH", "policy/egress.cedar")
	rt, err := proxy.NewPolicyRuntime(policyPath, baseliner, ledger, log)
	if err != nil {
		log.Error("policy runtime", "policy", policyPath, "error", err)
		os.Exit(1)
	}

	// The CA persists across restarts so the PEM baked into the guest
	// rootfs keeps matching the daemon. Delete both files to rotate, then
	// re-run `mise run rootfs`.
	workDir := getenv("SANDBOX_WORK_DIR", "var/sandboxes")
	_ = os.MkdirAll(workDir, 0o755)
	ca, err := proxy.LoadOrCreateCertAuthority(
		filepath.Join(workDir, "sandbox-root-ca.pem"),
		filepath.Join(workDir, "sandbox-root-ca-key.pem"))
	if err != nil {
		log.Error("cert authority", "error", err)
		os.Exit(1)
	}

	budgets := proxy.NewBudgetTracker()
	px := proxy.NewMITMProxy(ca, rt, budgets, nil, log)

	alloc, err := storage.NewAllocator("rootfs.img", workDir)
	if err != nil {
		log.Error("storage allocator", "error", err)
		os.Exit(1)
	}
	size, _ := strconv.Atoi(getenv("WARM_POOL_SIZE", "2"))
	wp := pool.New(pool.Config{
		Size:        size,
		VMLinuxPath: "vmlinux",
		InitrdPath:  "initrd.img",
	}, alloc, ledger, log)
	px.Resolve = wp.Resolver()

	d := &daemon{
		tel: tel, ledger: ledger, baseliner: baseliner, runtime: rt,
		ca: ca, budgets: budgets, px: px, warmPool: wp,
		policyPath: policyPath, poolSize: size,
		store:   wf.NewStore[string, *pool.WarmVM](),
		dummies: wf.NewStore[string, map[string]string](),
	}
	d.act = d.buildActivities()
	return d
}

// buildActivities binds the workflow hooks to the real host impls.
func (d *daemon) buildActivities() *wf.Activities {
	return &wf.Activities{
		AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
			w, err := d.warmPool.Claim(ctx, req.RunID, req.SandboxID, req.Profile)
			if err != nil {
				return wf.SandboxHandle{}, err
			}
			ttl := req.GrantTTL
			if ttl <= 0 {
				ttl = time.Hour
			}
			d.runtime.BindGrant(proxy.Grant{
				SandboxID: req.SandboxID, Profile: req.Profile, RunID: req.RunID,
				ExpiresAt: time.Now().Add(ttl),
			})
			d.budgets.SetBudget(req.SandboxID, proxy.Budget{
				TokenLimit: req.TokenBudget, CostMicro: req.CostBudget,
			})
			d.dummies.Set(req.SandboxID, d.bindDummySecrets(req.SandboxID))
			d.store.Set(req.SandboxID, w)
			return wf.SandboxHandle{SandboxID: req.SandboxID, RunID: req.RunID, Profile: req.Profile}, nil
		},
		ExecAgentLoopFn: func(ctx context.Context, h wf.SandboxHandle, cmd execpkg.ExecRequest) (wf.ExecResult, error) {
			w, ok := d.store.Get(h.SandboxID)
			if !ok {
				return wf.ExecResult{}, fmt.Errorf("no sandbox %s", h.SandboxID)
			}
			env := map[string]string{}
			for k, v := range cmd.Env {
				env[k] = v
			}
			// Per-run dummy tokens overwrite whatever the caller sent.
			if dm, ok := d.dummies.Get(h.SandboxID); ok {
				for k, v := range dm {
					env[k] = v
				}
			}
			telemetry.InjectTraceEnv(ctx, env) // TRACEPARENT wins last
			cmd.Env = env
			var out strings.Builder
			code, err := execpkg.NewRunner(w).Run(ctx, cmd, &out)
			return wf.ExecResult{ExitCode: code, Output: out.String()}, err
		},
		DestroySandboxFn: func(ctx context.Context, h wf.SandboxHandle) error {
			w, ok := d.store.Get(h.SandboxID)
			if !ok {
				return nil
			}
			d.store.Delete(h.SandboxID)
			d.dummies.Delete(h.SandboxID)
			d.runtime.UnbindGrant(h.SandboxID)
			d.px.Unbind(h.SandboxID)
			return d.warmPool.Destroy(ctx, w)
		},
		GrantBaselineWindowFn: func(ctx context.Context, profile string, ttl time.Duration) (time.Time, error) {
			return d.runtime.GrantBaselineWindow(profile, ttl), nil
		},
		RevokeBaselineWindowFn: func(ctx context.Context, profile string) error {
			d.runtime.RevokeBaselineWindow(profile)
			return nil
		},
		CollectCandidateRulesFn: func(ctx context.Context, profile string) ([]policy.CandidateRule, error) {
			return d.baseliner.Candidates(ctx, profile)
		},
		ApplyAndReloadRulesFn: func(ctx context.Context, req wf.ApplyRequest) error {
			cands, err := d.baseliner.Candidates(ctx, req.TargetProfile)
			if err != nil {
				return err
			}
			sel := make([]policy.CandidateRule, 0, len(req.ApprovedRuleIDs))
			byID := map[string]policy.CandidateRule{}
			for _, c := range cands {
				byID[c.ID] = c
			}
			for _, id := range req.ApprovedRuleIDs {
				if c, ok := byID[id]; ok {
					sel = append(sel, c)
				}
			}
			return d.runtime.ApplyAndReload(req.TargetFile, sel, req.PromoteGlobal)
		},
	}
}

// dummyEnv maps sandboxID -> guest env var -> per-run dummy token.
type dummyEnv map[string]map[string]string

func newDummyToken(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// bindDummySecrets mints per-run dummy tokens, installs dummy->real
// bindings for the sandbox, and returns the env overrides to inject into
// every ExecRequest so the guest presents the right placeholders.
func (d *daemon) bindDummySecrets(sandboxID string) map[string]string {
	env := map[string]string{}
	if key := os.Getenv("REAL_OPENAI_API_KEY"); key != "" {
		tok := newDummyToken("sbx_dummy_oai_")
		env["OPENAI_API_KEY"] = tok
		d.px.BindSecret(sandboxID, "api.openai.com", proxy.SecretBinding{
			Header: "Authorization", DummyToken: tok,
			HeaderVal: "Bearer " + key,
		})
	}
	if ght := os.Getenv("REAL_GITHUB_TOKEN"); ght != "" {
		tok := newDummyToken("sbx_dummy_gh_")
		env["GITHUB_TOKEN"] = tok
		d.px.BindSecret(sandboxID, "api.github.com", proxy.SecretBinding{
			Header: "Authorization", DummyToken: tok,
			HeaderVal: "Bearer " + ght,
		})
	}
	return env
}

// RegisterWorkflows wires workflows and activities onto the worker.
func (d *daemon) RegisterWorkflows(w worker.Worker) {
	w.RegisterWorkflow(wf.SoftwareFactoryLevel2Workflow)
	w.RegisterWorkflow(wf.AdminPolicyGovernanceWorkflow)
	for name, fn := range d.act.ActivityNames() {
		if fn != nil {
			w.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name})
		}
	}
}

// ReloadPolicy hot-reloads the policy file (SIGHUP path).
func (d *daemon) ReloadPolicy() error {
	return d.runtime.Reload(d.policyPath)
}

// Run fills the warm pool and serves egress. Blocks until ctx is done.
func (d *daemon) Run(ctx context.Context) error {
	d.warmPool.Fill(ctx)
	d.warmPool.ServeEgress(ctx, d.px)
	slog.Info("warm pool ready; serving egress", "size", d.poolSize)
	<-ctx.Done()
	d.warmPool.Close(context.Background())
	return nil
}

// Close releases host resources.
func (d *daemon) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = d.tel.Shutdown(ctx)
	_ = d.ledger.Close()
}
