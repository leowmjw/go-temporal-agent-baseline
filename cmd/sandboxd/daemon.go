//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/worker"

	polyglot "github.com/leow/agentbaseline/examples/02-polyglot-3-services/workflow"
	"github.com/leow/agentbaseline/internal/audit"
	execpkg "github.com/leow/agentbaseline/internal/exec"
	"github.com/leow/agentbaseline/internal/policy"
	"github.com/leow/agentbaseline/internal/pool"
	"github.com/leow/agentbaseline/internal/proxy"
	"github.com/leow/agentbaseline/internal/state"
	"github.com/leow/agentbaseline/internal/storage"
	"github.com/leow/agentbaseline/internal/telemetry"
	wf "github.com/leow/agentbaseline/internal/workflow"
)

// warmPoolDriver abstracts the warm pool operations used by daemon so unit
// tests can substitute a fake pool without booting real vz microVMs.
type warmPoolDriver interface {
	SetStateStore(st *state.Store)
	Fill(ctx context.Context) (int, error)
	Claim(ctx context.Context, runID, sandboxID, profile string) (*pool.WarmVM, error)
	ClaimIdempotent(ctx context.Context, runID, sandboxID, profile, activityToken string, expiresAt time.Time) (*pool.WarmVM, bool, error)
	Destroy(ctx context.Context, w *pool.WarmVM) error
	ReconcileOnStartup(ctx context.Context) error
	ServeEgress(ctx context.Context, px *proxy.MITMProxy)
	Close(ctx context.Context)
	Resolver() proxy.IdentityResolver
}

// daemon bundles the host control-plane components.
type daemon struct {
	cfg       daemonConfig
	log       *slog.Logger
	tel       *telemetry.Provider
	ledger    *audit.Ledger
	stateDB   *state.Store
	baseliner *policy.Baseliner
	runtime   *proxy.PolicyRuntime
	ca        *proxy.CertAuthority
	budgets   *proxy.BudgetTracker
	px        *proxy.MITMProxy
	warmPool  warmPoolDriver
	alloc     *storage.Allocator
	act       *wf.Activities
	store     *wf.Store[string, *pool.WarmVM]
	dummies   *wf.Store[string, map[string]string]

	policyPath string
	poolSize   int
	closeOnce  sync.Once
}

// PolicyPath returns the active Cedar policy file path.
func (d *daemon) PolicyPath() string { return d.policyPath }

// PoolSize returns the warm pool target size.
func (d *daemon) PoolSize() int { return d.poolSize }

func newDaemon(ctx context.Context) (*daemon, error) {
	temporalCfg := LoadTemporalConfigFromEnv()
	cfg, err := loadDaemonConfigFromEnv(temporalCfg)
	if err != nil {
		return nil, err
	}
	return newDaemonWithConfig(ctx, cfg)
}

func newDaemonWithConfig(ctx context.Context, cfg daemonConfig) (*daemon, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	// 1. Fail-fast startup validation before opening databases or booting anything.
	if err := validateStartupArtifacts(cfg); err != nil {
		return nil, err
	}

	// 2. Initialize OpenTelemetry / Honeycomb provider and redacted structured logger.
	tel, err := telemetry.InitHoneycomb(ctx)
	if err != nil {
		return nil, fmt.Errorf("sandboxd: init telemetry: %w", err)
	}
	log := slog.New(tel.Handler)
	slog.SetDefault(log)

	cleanupOnErr := func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = tel.Shutdown(shCtx)
	}

	// 3. Open tamper-evident SQLite audit ledger (isolated from runtime state DB).
	if dir := filepath.Dir(cfg.dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("sandboxd: mkdir audit db dir %s: %w", dir, err)
		}
	}
	ledger, err := audit.OpenWithOptions(cfg.dbPath, audit.Options{
		KeyPath:        cfg.auditKeyPath,
		RequireWitness: cfg.requireWitness,
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("sandboxd: open audit ledger %s: %w", cfg.dbPath, err)
	}

	closeOnErr := func() {
		_ = ledger.Close()
		cleanupOnErr()
	}

	// 4. Open durable SQLite state store (var/state.db, mode 0600) to keep runtime
	// state isolated from the append-only tamper-evident audit ledger.
	if dir := filepath.Dir(cfg.statePath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			closeOnErr()
			return nil, fmt.Errorf("sandboxd: mkdir state db dir %s: %w", dir, err)
		}
	}
	stateDB, err := state.Open(cfg.statePath)
	if err != nil {
		closeOnErr()
		return nil, fmt.Errorf("sandboxd: open state db %s: %w", cfg.statePath, err)
	}

	closeAllOnErr := func() {
		_ = stateDB.Close()
		closeOnErr()
	}

	baseliner, err := policy.NewBaseliner(ledger.DB())
	if err != nil {
		closeAllOnErr()
		return nil, fmt.Errorf("sandboxd: init baseliner: %w", err)
	}

	// 5. Initialize Cedar policy runtime and enforce strict policy path pinning + durable state store.
	rt, err := proxy.NewPolicyRuntime(cfg.policyPath, baseliner, ledger, log)
	if err != nil {
		closeAllOnErr()
		return nil, fmt.Errorf("sandboxd: init policy runtime (%s): %w", cfg.policyPath, err)
	}
	rt.SetAllowedPolicyPath(cfg.policyPath)
	rt.SetStateStore(stateDB)

	// 6. Load or create the persistent 30-day constrained ECDSA P-256 MITM Root CA.
	if err := os.MkdirAll(cfg.workDir, 0o755); err != nil {
		closeAllOnErr()
		return nil, fmt.Errorf("sandboxd: mkdir work dir %s: %w", cfg.workDir, err)
	}
	ca, err := proxy.LoadOrCreateCertAuthority(
		filepath.Join(cfg.workDir, "sandbox-root-ca.pem"),
		filepath.Join(cfg.workDir, "sandbox-root-ca-key.pem"),
	)
	if err != nil {
		closeAllOnErr()
		return nil, fmt.Errorf("sandboxd: init cert authority: %w", err)
	}

	// 7. Initialize persistent budget tracker and MITM proxy with strict Temporal egress lockdown.
	budgets := proxy.NewBudgetTracker()
	budgets.SetStateStore(stateDB)

	px := proxy.NewMITMProxy(ca, rt, budgets, nil, log)
	px.SetAllowedPorts(map[string]bool{"443": true})
	if err := configureProxyTemporalBlock(px, cfg.temporalAddr); err != nil {
		closeAllOnErr()
		return nil, fmt.Errorf("sandboxd: configure temporal egress lockdown: %w", err)
	}

	// 8. Initialize CoW storage allocator and warm VM pool wired to durable state store.
	alloc, err := storage.NewAllocator(cfg.rootfsPath, cfg.workDir)
	if err != nil {
		closeAllOnErr()
		return nil, fmt.Errorf("sandboxd: init storage allocator: %w", err)
	}
	wp := pool.New(pool.Config{
		Size:             cfg.poolSize,
		VMLinuxPath:      cfg.vmLinuxPath,
		InitrdPath:       cfg.initrdPath,
		CPUCount:         cfg.cpuCount,
		MemoryBytes:      cfg.memoryBytes,
		KernelCmdline:    cfg.kernelCmdline,
		ReadOnlyRootFS:   cfg.readOnlyRootFS,
		AllowRWRootFS:    !cfg.readOnlyRootFS,
		ReadinessTimeout: cfg.readinessTimeout,
	}, alloc, ledger, log)
	wp.SetStateStore(stateDB)
	px.Resolve = wp.Resolver()

	// Clean up orphaned CoW disks and stale sandbox records from any prior crash.
	if err := wp.ReconcileOnStartup(ctx); err != nil {
		closeAllOnErr()
		return nil, fmt.Errorf("sandboxd: reconcile startup state: %w", err)
	}

	d := &daemon{
		cfg:        cfg,
		log:        log,
		tel:        tel,
		ledger:     ledger,
		stateDB:    stateDB,
		baseliner:  baseliner,
		runtime:    rt,
		ca:         ca,
		budgets:    budgets,
		px:         px,
		warmPool:   wp,
		alloc:      alloc,
		policyPath: cfg.policyPath,
		poolSize:   cfg.poolSize,
		store:      wf.NewStore[string, *pool.WarmVM](),
		dummies:    wf.NewStore[string, map[string]string](),
	}
	d.act = d.buildActivities()
	return d, nil
}

// buildActivities binds the Temporal workflow activity hooks to the hardened
// host control-plane implementations.
func (d *daemon) buildActivities() *wf.Activities {
	govPolicyPtr := buildGovernancePolicy(d.cfg)

	recordWorkflowAudit := func(ctx context.Context, ev wf.WorkflowAuditEvent) error {
		d.recordWorkflowAuditEvent(ctx, ev)
		return nil
	}

	return &wf.Activities{
		Policy: &govPolicyPtr,
		AuthorizeAndSpawnFn: func(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
			return d.authorizeAndSpawn(ctx, req)
		},
		ExecAgentLoopFn: func(ctx context.Context, h wf.SandboxHandle, cmd execpkg.ExecRequest) (wf.ExecResult, error) {
			return d.execAgentLoop(ctx, h, cmd)
		},
		DestroySandboxFn: func(ctx context.Context, h wf.SandboxHandle) error {
			return d.destroySandbox(ctx, h)
		},
		GrantBaselineWindowFn: func(ctx context.Context, req wf.GrantWindowRequest) (time.Time, error) {
			return d.grantBaselineWindow(ctx, req)
		},
		RevokeBaselineWindowFn: func(ctx context.Context, profile, leaseID string) error {
			return d.revokeBaselineWindow(ctx, profile, leaseID)
		},
		CollectCandidateRulesFn: func(ctx context.Context, profile string, since time.Time) ([]policy.CandidateRule, error) {
			if since.IsZero() {
				return d.baseliner.Candidates(ctx, profile)
			}
			return d.baseliner.CandidatesSince(ctx, profile, since)
		},
		ApplyAndReloadRulesFn: func(ctx context.Context, req wf.ApplyRequest) error {
			return d.applyAndReloadRules(ctx, req)
		},
		RecordWorkflowAuditFn: recordWorkflowAudit,
		OnActivityEventFn:     recordWorkflowAudit,
	}
}

func (d *daemon) effectiveGovernancePolicy() wf.GovernancePolicy {
	if d.act != nil && d.act.Policy != nil {
		return *d.act.Policy
	}
	return buildGovernancePolicy(d.cfg)
}

func (d *daemon) authorizeAndSpawn(ctx context.Context, req wf.SpawnRequest) (wf.SandboxHandle, error) {
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		return wf.SandboxHandle{}, fmt.Errorf("spawn: run_id is required")
	}
	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = "level2-coding-workers"
	}
	if profile == "*" || !isValidProfileName(profile) {
		return wf.SandboxHandle{}, fmt.Errorf("spawn: invalid profile %q", req.Profile)
	}

	maxTTL := d.effectiveGovernancePolicy().MaxGrantTTL
	if maxTTL <= 0 {
		maxTTL = wf.MaxGrantTTL
	}
	ttl := req.GrantTTL
	if ttl <= 0 {
		ttl = wf.DefaultGrantTTL
		if ttl > maxTTL {
			ttl = maxTTL
		}
	} else if ttl > maxTTL {
		d.appendAudit(ctx, audit.Record{
			RunID:     runID,
			SandboxID: strings.TrimSpace(req.SandboxID),
			Boundary:  audit.BoundarySandbox,
			Profile:   profile,
			Decision:  "enforce_deny",
			Reason:    fmt.Sprintf("grant_ttl %s exceeds host maximum %s", ttl, maxTTL),
		})
		return wf.SandboxHandle{}, fmt.Errorf("spawn: grant_ttl %s exceeds host maximum %s", ttl, maxTTL)
	}

	// Derive deterministic idempotency token for Temporal retries.
	activityToken := strings.TrimSpace(req.ActivityToken)
	if activityToken == "" {
		if info, ok := safeActivityInfo(ctx); ok && info.ActivityID != "" {
			activityToken = fmt.Sprintf("%s/%s/%s", info.WorkflowExecution.ID, info.WorkflowExecution.RunID, info.ActivityID)
		} else {
			tok, err := newRandomHex(16)
			if err != nil {
				return wf.SandboxHandle{}, fmt.Errorf("spawn: generate activity token: %w", err)
			}
			activityToken = "act-" + tok
		}
	}

	now := time.Now().UTC().Round(0)
	expiresAt := now.Add(ttl)

	// Check if this activity token already claimed a sandbox (Temporal retry idempotency).
	var sandboxID string
	if d.stateDB != nil {
		if existing, found, err := d.stateDB.GetSandboxByActivityToken(ctx, activityToken); err == nil && found && existing.SandboxID != "" {
			if existing.RunID == runID && existing.Profile == profile {
				sandboxID = existing.SandboxID
			}
		}
	}
	// Never overwrite an active sandbox via an untrusted caller-supplied SandboxID:
	// always mint a host-side collision-free ID on fresh spawns.
	if sandboxID == "" {
		minted, err := d.mintHostSandboxID(ctx, runID, req.SandboxID)
		if err != nil {
			return wf.SandboxHandle{}, fmt.Errorf("spawn: mint sandbox ID: %w", err)
		}
		sandboxID = minted
	}

	claimStart := time.Now()
	w, reused, err := d.warmPool.ClaimIdempotent(ctx, runID, sandboxID, profile, activityToken, expiresAt)
	claimDurMS := float64(time.Since(claimStart).Microseconds()) / 1000.0
	if err != nil {
		telemetry.RecordVMClaim(ctx, d.log, runID, sandboxID, profile, claimDurMS, err)
		return wf.SandboxHandle{}, fmt.Errorf("spawn: claim VM: %w", err)
	}
	if reused {
		if bound := w.BoundID(); bound != "" {
			sandboxID = bound
		} else if id := w.ID(); id != "" {
			sandboxID = id
		}
	}

	// Guarantee full cleanup if any post-claim step fails so no VM, grant, budget,
	// dummy secret, or state record ever leaks.
	cleanupOnErr := func() {
		if d.store != nil {
			d.store.Delete(sandboxID)
		}
		if d.dummies != nil {
			d.dummies.Delete(sandboxID)
		}
		if d.runtime != nil {
			d.runtime.UnbindGrant(sandboxID)
		}
		if d.px != nil {
			d.px.Unbind(sandboxID)
		}
		if d.budgets != nil {
			d.budgets.DeleteBudget(sandboxID)
		}
		if d.stateDB != nil {
			bg := context.Background()
			_ = d.stateDB.DeleteSandbox(bg, sandboxID)
			_ = d.stateDB.DeleteGrant(bg, sandboxID)
			_ = d.stateDB.DeleteBudget(bg, sandboxID)
		}
		if d.warmPool != nil {
			_ = d.warmPool.Destroy(context.Background(), w)
		}
	}

	// Bind time-bounded Cedar grant.
	d.runtime.BindGrant(proxy.Grant{
		SandboxID: sandboxID,
		Profile:   profile,
		RunID:     runID,
		ExpiresAt: expiresAt,
	})

	// Set per-sandbox LLM budget with non-zero host defaults when caller omits them.
	tokenBudget := req.TokenBudget
	if tokenBudget <= 0 {
		tokenBudget = d.cfg.defaultTokenBudget
		if tokenBudget <= 0 {
			tokenBudget = wf.DefaultTokenBudget
		}
	}
	costBudget := req.CostBudget
	if costBudget <= 0 {
		costBudget = d.cfg.defaultCostMicro
		if costBudget <= 0 {
			costBudget = wf.DefaultCostBudgetMicroUSD
		}
	}
	d.budgets.SetBudget(sandboxID, proxy.Budget{
		TokenLimit: tokenBudget,
		CostMicro:  costBudget,
	})

	// Bind scoped fail-closed dummy credentials (OpenAI, GitHub, Anthropic).
	dm, err := d.bindDummySecrets(ctx, sandboxID, runID, profile)
	if err != nil {
		cleanupOnErr()
		return wf.SandboxHandle{}, fmt.Errorf("spawn: bind dummy secrets: %w", err)
	}
	d.dummies.Set(sandboxID, dm)
	d.store.Set(sandboxID, w)

	// Persist grant/budget state explicitly in stateDB in case custom stores are attached.
	if d.stateDB != nil {
		bg := context.Background()
		_ = d.stateDB.SaveGrant(bg, state.GrantRecord{
			SandboxID: sandboxID,
			Profile:   profile,
			RunID:     runID,
			ExpiresAt: expiresAt,
		})
		_ = d.stateDB.SaveBudget(bg, state.BudgetRecord{
			SandboxID:  sandboxID,
			TokenLimit: tokenBudget,
			CostMicro:  costBudget,
		})
	}

	// Record sandbox authorization audit event with TraceID/SpanID + wide event.
	var auditRec audit.Record
	if d.ledger != nil {
		traceID, spanID := telemetry.TraceIDs(ctx)
		var aerr error
		auditRec, aerr = d.ledger.Append(ctx, audit.Record{
			RunID:     runID,
			SandboxID: sandboxID,
			TraceID:   traceID,
			SpanID:    spanID,
			Boundary:  audit.BoundarySandbox,
			Profile:   profile,
			Decision:  "permitted",
			Reason:    fmt.Sprintf("spawned ttl=%s token_budget=%d cost_micro_usd=%d reused=%t", ttl, tokenBudget, costBudget, reused),
		})
		if aerr != nil {
			cleanupOnErr()
			return wf.SandboxHandle{}, fmt.Errorf("spawn: append audit record: %w", aerr)
		}
	}
	traceID, spanID := telemetry.TraceIDs(ctx)
	telemetry.RecordWideEvent(ctx, d.log, "sandbox_authorized",
		slog.String("trace_id", traceID),
		slog.String("span_id", spanID),
		slog.String("run_id", runID),
		slog.String("sandbox_id", sandboxID),
		slog.String("boundary", audit.BoundarySandbox),
		slog.String("policy.profile", profile),
		slog.String("policy.decision", "permitted"),
		slog.Float64("grant_ttl_sec", ttl.Seconds()),
		slog.Int64("token_budget", tokenBudget),
		slog.Int64("cost_budget_micro_usd", costBudget),
		slog.Bool("reused", reused),
		slog.Int64("audit.seq", auditRec.Seq),
		slog.String("audit.hash", auditRec.Hash),
	)

	return wf.SandboxHandle{
		SandboxID: sandboxID,
		RunID:     runID,
		Profile:   profile,
	}, nil
}

func (d *daemon) execAgentLoop(ctx context.Context, h wf.SandboxHandle, cmd execpkg.ExecRequest) (wf.ExecResult, error) {
	w, ok := d.store.Get(h.SandboxID)
	if !ok || w == nil {
		return wf.ExecResult{}, fmt.Errorf("exec: no sandbox %s", h.SandboxID)
	}

	if strings.TrimSpace(cmd.RunID) == "" {
		cmd.RunID = h.RunID
	}

	// Sanitize untrusted caller-provided env vars: strip dynamic-loader keys,
	// proxy overrides, and host-controlled credential/trace keys.
	sanitized, err := execpkg.ValidateAndSanitizeEnv(cmd.Env, []string{
		"OPENAI_API_KEY", "GITHUB_TOKEN", "ANTHROPIC_API_KEY",
		"TRACEPARENT", "TRACESTATE",
	})
	if err != nil {
		return wf.ExecResult{}, fmt.Errorf("exec: invalid caller env: %w", err)
	}

	// Inject per-run dummy tokens (overwrite anything caller sent).
	if dm, ok := d.dummies.Get(h.SandboxID); ok {
		for k, v := range dm {
			sanitized[k] = v
		}
	}
	telemetry.InjectTraceEnv(ctx, sanitized)
	cmd.Env = sanitized

	execStart := time.Now()
	var out strings.Builder
	runner := execpkg.NewRunner(w)
	outcome, runErr := runner.RunWithOutcome(ctx, cmd, &out)
	durationMS := float64(time.Since(execStart).Microseconds()) / 1000.0

	traceID, spanID := telemetry.TraceIDs(ctx)
	attrs := []slog.Attr{
		slog.String("trace_id", traceID),
		slog.String("span_id", spanID),
		slog.String("run_id", h.RunID),
		slog.String("sandbox_id", h.SandboxID),
		slog.String("boundary", audit.BoundarySandbox),
		slog.String("policy.profile", h.Profile),
		slog.Int("exit_code", outcome.ExitCode),
		slog.Bool("output_truncated", outcome.Truncated),
		slog.Int64("output_bytes", outcome.BytesWritten),
		slog.Float64("duration_ms", durationMS),
		slog.Bool("error", runErr != nil),
	}
	if runErr != nil {
		attrs = append(attrs, slog.String("error.message", telemetry.RedactError(runErr)))
	}
	telemetry.RecordWideEvent(ctx, d.log, "exec_agent_loop", attrs...)

	return wf.ExecResult{ExitCode: outcome.ExitCode, Output: out.String()}, runErr
}

func (d *daemon) destroySandbox(ctx context.Context, h wf.SandboxHandle) error {
	sandboxID := strings.TrimSpace(h.SandboxID)
	if sandboxID == "" {
		return nil
	}

	w, ok := d.store.Get(sandboxID)
	d.store.Delete(sandboxID)
	d.dummies.Delete(sandboxID)
	d.runtime.UnbindGrant(sandboxID)
	d.px.Unbind(sandboxID)
	d.budgets.DeleteBudget(sandboxID)

	var destroyErr error
	cleanedOrphan := false
	if ok && w != nil {
		destroyErr = d.warmPool.Destroy(ctx, w)
	} else if d.stateDB != nil {
		// VM not in RAM (e.g. after daemon restart): clean up any orphaned CoW disk and state record.
		if rec, found, err := d.stateDB.GetSandbox(ctx, sandboxID); err == nil && found {
			if rec.DiskPath != "" && d.alloc != nil {
				if rmErr := d.alloc.Destroy(rec.DiskPath); rmErr != nil {
					destroyErr = errors.Join(destroyErr, rmErr)
				}
			}
			cleanedOrphan = true
		}
		_ = d.stateDB.DeleteSandbox(ctx, sandboxID)
	}
	if d.stateDB != nil {
		_ = d.stateDB.DeleteGrant(ctx, sandboxID)
		_ = d.stateDB.DeleteBudget(ctx, sandboxID)
	}

	if cleanedOrphan {
		d.appendAudit(ctx, audit.Record{
			RunID:     h.RunID,
			SandboxID: sandboxID,
			Boundary:  audit.BoundarySandbox,
			Profile:   h.Profile,
			Decision:  "vm_teardown",
			Reason:    "cleaned orphaned CoW disk/state after daemon restart",
		})
	}

	traceID, spanID := telemetry.TraceIDs(ctx)
	attrs := []slog.Attr{
		slog.String("trace_id", traceID),
		slog.String("span_id", spanID),
		slog.String("run_id", h.RunID),
		slog.String("sandbox_id", sandboxID),
		slog.String("boundary", audit.BoundarySandbox),
		slog.String("policy.profile", h.Profile),
		slog.Bool("cleaned_orphan", cleanedOrphan),
		slog.Bool("error", destroyErr != nil),
	}
	if destroyErr != nil {
		attrs = append(attrs, slog.String("error.message", telemetry.RedactError(destroyErr)))
	}
	telemetry.RecordWideEvent(ctx, d.log, "sandbox_destroyed", attrs...)
	return destroyErr
}

func (d *daemon) grantBaselineWindow(ctx context.Context, req wf.GrantWindowRequest) (time.Time, error) {
	profile := strings.TrimSpace(req.Profile)
	leaseID := strings.TrimSpace(req.LeaseID)
	approver := strings.TrimSpace(req.Approver)
	traceID, spanID := telemetry.TraceIDs(ctx)

	deny := func(reason string, err error) (time.Time, error) {
		rec := d.appendAudit(ctx, audit.Record{
			TraceID:  traceID,
			SpanID:   spanID,
			Boundary: audit.BoundaryPolicy,
			Profile:  profile,
			Decision: "enforce_deny",
			Reason:   reason,
		})
		telemetry.RecordWideEvent(ctx, d.log, "baseline_window_rejected",
			slog.String("trace_id", traceID),
			slog.String("span_id", spanID),
			slog.String("boundary", audit.BoundaryPolicy),
			slog.String("policy.profile", profile),
			slog.String("policy.decision", "enforce_deny"),
			slog.String("lease_id", leaseID),
			slog.String("approver", approver),
			slog.String("reason", reason),
			slog.Int64("audit.seq", rec.Seq),
			slog.String("audit.hash", rec.Hash),
		)
		return time.Time{}, err
	}

	pol := d.effectiveGovernancePolicy()
	if err := validateGrantWindowRequest(req, pol, d.cfg.allowWildcardWin); err != nil {
		return deny(err.Error(), err)
	}

	allowWildcard := req.AllowWildcard && d.cfg.allowWildcardWin
	exp := d.runtime.GrantBaselineWindowWithLease(profile, leaseID, approver, req.TTL, allowWildcard)
	if exp.IsZero() {
		return deny("policy runtime rejected baseline window",
			fmt.Errorf("policy: failed to grant baseline window for profile %q", profile))
	}

	rec := d.appendAudit(ctx, audit.Record{
		TraceID:  traceID,
		SpanID:   spanID,
		Boundary: audit.BoundaryPolicy,
		Profile:  profile,
		Decision: "baseline_expand",
		Reason:   fmt.Sprintf("lease=%s approver=%s ttl=%s wildcard=%t unapproved=%t", leaseID, approver, req.TTL, allowWildcard, req.Unapproved),
	})
	telemetry.RecordWideEvent(ctx, d.log, "baseline_window_granted",
		slog.String("trace_id", traceID),
		slog.String("span_id", spanID),
		slog.String("boundary", audit.BoundaryPolicy),
		slog.String("policy.profile", profile),
		slog.String("policy.decision", "baseline_expand"),
		slog.String("lease_id", leaseID),
		slog.String("approver", approver),
		slog.Float64("ttl_sec", req.TTL.Seconds()),
		slog.Bool("allow_wildcard", allowWildcard),
		slog.Bool("unapproved", req.Unapproved),
		slog.Time("expires_at", exp),
		slog.Int64("audit.seq", rec.Seq),
		slog.String("audit.hash", rec.Hash),
	)
	return exp, nil
}

func (d *daemon) revokeBaselineWindow(ctx context.Context, profile, leaseID string) error {
	profile = strings.TrimSpace(profile)
	leaseID = strings.TrimSpace(leaseID)
	if profile == "" {
		return fmt.Errorf("policy: profile is required to revoke baseline window")
	}

	if leaseID == "" {
		d.runtime.RevokeBaselineWindow(profile)
	} else {
		d.runtime.RevokeBaselineWindowLease(profile, leaseID)
	}

	traceID, spanID := telemetry.TraceIDs(ctx)
	rec := d.appendAudit(ctx, audit.Record{
		TraceID:  traceID,
		SpanID:   spanID,
		Boundary: audit.BoundaryPolicy,
		Profile:  profile,
		Decision: "permitted",
		Reason:   fmt.Sprintf("baseline window revoked lease=%s", leaseID),
	})
	telemetry.RecordWideEvent(ctx, d.log, "baseline_window_revoked",
		slog.String("trace_id", traceID),
		slog.String("span_id", spanID),
		slog.String("boundary", audit.BoundaryPolicy),
		slog.String("policy.profile", profile),
		slog.String("lease_id", leaseID),
		slog.String("policy.decision", "revoked"),
		slog.Int64("audit.seq", rec.Seq),
		slog.String("audit.hash", rec.Hash),
	)
	return nil
}

func (d *daemon) applyAndReloadRules(ctx context.Context, req wf.ApplyRequest) error {
	targetProfile := strings.TrimSpace(req.TargetProfile)
	targetFile := d.policyPath
	approver := strings.TrimSpace(req.Approver)
	traceID, spanID := telemetry.TraceIDs(ctx)

	deny := func(reason string, err error) error {
		rec := d.appendAudit(ctx, audit.Record{
			TraceID:  traceID,
			SpanID:   spanID,
			Boundary: audit.BoundaryPolicy,
			Profile:  targetProfile,
			Decision: "enforce_deny",
			Reason:   reason,
		})
		telemetry.RecordWideEvent(ctx, d.log, "policy_apply_rejected",
			slog.String("trace_id", traceID),
			slog.String("span_id", spanID),
			slog.String("boundary", audit.BoundaryPolicy),
			slog.String("policy.profile", targetProfile),
			slog.String("policy.decision", "enforce_deny"),
			slog.String("approver", approver),
			slog.String("reason", reason),
			slog.Int64("audit.seq", rec.Seq),
			slog.String("audit.hash", rec.Hash),
		)
		return err
	}

	pol := d.effectiveGovernancePolicy()
	if err := validateApplyRequest(req, targetFile, pol); err != nil {
		return deny(err.Error(), err)
	}

	cands, err := d.baseliner.Candidates(ctx, targetProfile)
	if err != nil {
		return err
	}
	byID := make(map[string]policy.CandidateRule, len(cands))
	for _, c := range cands {
		byID[c.ID] = c
	}
	sel := make([]policy.CandidateRule, 0, len(req.ApprovedRuleIDs))
	for _, id := range req.ApprovedRuleIDs {
		if c, ok := byID[id]; ok {
			sel = append(sel, c)
		}
	}

	allowGlobal := req.PromoteGlobal && pol.AllowGlobalPromotion && req.ConfirmGlobalPromotion
	if err := d.runtime.ApplyAndReloadWithGuard(targetFile, sel, req.PromoteGlobal, allowGlobal); err != nil {
		return deny("policy apply/reload failed: "+err.Error(), err)
	}

	rec := d.appendAudit(ctx, audit.Record{
		TraceID:  traceID,
		SpanID:   spanID,
		Boundary: audit.BoundaryPolicy,
		Profile:  targetProfile,
		Decision: "permitted",
		Reason:   fmt.Sprintf("applied rules=%d global=%t approver=%s file=%s", len(sel), req.PromoteGlobal, approver, targetFile),
	})
	telemetry.RecordWideEvent(ctx, d.log, "policy_rules_applied",
		slog.String("trace_id", traceID),
		slog.String("span_id", spanID),
		slog.String("boundary", audit.BoundaryPolicy),
		slog.String("policy.profile", targetProfile),
		slog.String("policy.path", targetFile),
		slog.String("policy.decision", "permitted"),
		slog.Int("rules_applied", len(sel)),
		slog.Bool("promote_global", req.PromoteGlobal),
		slog.String("approver", approver),
		slog.Int64("audit.seq", rec.Seq),
		slog.String("audit.hash", rec.Hash),
	)
	return nil
}

func (d *daemon) recordWorkflowAuditEvent(ctx context.Context, ev wf.WorkflowAuditEvent) {
	boundary := audit.BoundaryPolicy
	if strings.HasPrefix(ev.Event, "factory.") {
		boundary = audit.BoundarySandbox
	}
	decision := ev.Outcome
	if decision == "" {
		decision = "permitted"
	}
	reason := ev.Event
	if ev.Approver != "" {
		reason += " approver=" + ev.Approver
	}
	if ev.LeaseID != "" {
		reason += " lease=" + ev.LeaseID
	}
	if ev.Reason != "" {
		reason += ": " + ev.Reason
	}
	rec := d.appendAudit(ctx, audit.Record{
		RunID:     ev.RunID,
		SandboxID: ev.SandboxID,
		Boundary:  boundary,
		Profile:   ev.Profile,
		Decision:  decision,
		Reason:    reason,
	})
	traceID, spanID := telemetry.TraceIDs(ctx)
	telemetry.RecordWideEvent(ctx, d.log, "workflow_audit",
		slog.String("trace_id", traceID),
		slog.String("span_id", spanID),
		slog.String("event", ev.Event),
		slog.String("boundary", boundary),
		slog.String("run_id", ev.RunID),
		slog.String("sandbox_id", ev.SandboxID),
		slog.String("policy.profile", ev.Profile),
		slog.String("lease_id", ev.LeaseID),
		slog.String("approver", ev.Approver),
		slog.String("outcome", ev.Outcome),
		slog.String("reason", ev.Reason),
		slog.Int64("audit.seq", rec.Seq),
		slog.String("audit.hash", rec.Hash),
	)
}

// bindDummySecrets mints per-run dummy tokens for OpenAI, GitHub, and Anthropic,
// installs method/path-scoped dummy->real bindings in the host credential broker,
// records an identity-boundary audit event whenever credentials are bound, and
// returns the guest environment placeholder overrides.
func (d *daemon) bindDummySecrets(ctx context.Context, sandboxID, runID, profile string) (map[string]string, error) {
	env := map[string]string{}
	specs := dummySecretSpecsFromEnv()
	providers := make([]string, 0, len(specs))

	for _, spec := range specs {
		realVal := strings.TrimSpace(os.Getenv(spec.EnvVar))
		if realVal == "" {
			continue
		}
		tok, err := newDummyToken(spec.Prefix)
		if err != nil {
			return nil, err
		}
		env[spec.EnvName] = tok
		d.px.BindScopedSecret(sandboxID, spec.Host, spec.Methods, spec.PathPrefixes, proxy.SecretBinding{
			Header:     spec.Header,
			DummyToken: tok,
			HeaderVal:  spec.HeaderPrefix + realVal,
		})
		providers = append(providers, spec.Provider)
	}

	if len(providers) > 0 {
		traceID, spanID := telemetry.TraceIDs(ctx)
		rec := d.appendAudit(ctx, audit.Record{
			RunID:     runID,
			SandboxID: sandboxID,
			TraceID:   traceID,
			SpanID:    spanID,
			Boundary:  audit.BoundaryIdentity,
			Profile:   profile,
			Decision:  "permitted",
			Reason:    "bound scoped dummy credentials: " + strings.Join(providers, ","),
		})
		telemetry.RecordWideEvent(ctx, d.log, "identity_secrets_bound",
			slog.String("trace_id", traceID),
			slog.String("span_id", spanID),
			slog.String("run_id", runID),
			slog.String("sandbox_id", sandboxID),
			slog.String("boundary", audit.BoundaryIdentity),
			slog.String("policy.profile", profile),
			slog.String("policy.decision", "permitted"),
			slog.Any("providers", providers),
			slog.Int64("audit.seq", rec.Seq),
			slog.String("audit.hash", rec.Hash),
		)
	}
	return env, nil
}

// RegisterWorkflows wires ALL THREE Level 2 workflows (single-service factory,
// admin policy governance, and 3-service polyglot factory) plus activities onto
// the Temporal worker.
func (d *daemon) RegisterWorkflows(w worker.Worker) {
	w.RegisterWorkflow(wf.SoftwareFactoryLevel2Workflow)
	w.RegisterWorkflow(wf.AdminPolicyGovernanceWorkflow)
	w.RegisterWorkflow(polyglot.PolyglotFactoryWorkflow)
	for name, fn := range d.act.ActivityNames() {
		if fn != nil {
			w.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name})
		}
	}
}

// ReloadPolicy strictly validates and atomically hot-reloads the active policy
// file (SIGHUP path).
func (d *daemon) ReloadPolicy() error {
	return d.runtime.Reload(d.policyPath)
}

// Run fills the warm pool, verifies at least one VM actually booted, and serves
// egress over vsock until ctx is canceled.
func (d *daemon) Run(ctx context.Context) error {
	if d.warmPool == nil {
		return fmt.Errorf("sandboxd: warm pool not initialized")
	}
	booted, err := d.warmPool.Fill(ctx)
	if err != nil {
		return fmt.Errorf("sandboxd: warm pool fill failed (booted=%d/%d): %w", booted, d.poolSize, err)
	}
	if booted == 0 {
		return fmt.Errorf("sandboxd: warm pool boot failed: booted 0 of %d requested VMs", d.poolSize)
	}
	d.warmPool.ServeEgress(ctx, d.px)
	telemetry.RecordWideEvent(ctx, d.log, "warm pool ready; serving egress",
		slog.Int("booted", booted),
		slog.Int("target_size", d.poolSize),
		slog.Bool("read_only_rootfs", d.cfg.readOnlyRootFS),
		slog.String("policy.path", d.policyPath),
	)
	<-ctx.Done()
	closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d.warmPool.Close(closeCtx)
	return nil
}

// Shutdown drains the warm pool, closes state and audit databases, and flushes
// telemetry. Safe to call multiple times.
func (d *daemon) Shutdown(ctx context.Context) error {
	var shutdownErr error
	d.closeOnce.Do(func() {
		if ctx == nil {
			ctx = context.Background()
		}
		if d.warmPool != nil {
			d.warmPool.Close(ctx)
		}
		if d.stateDB != nil {
			if err := d.stateDB.Close(); err != nil {
				shutdownErr = errors.Join(shutdownErr, err)
			}
		}
		if d.ledger != nil {
			if err := d.ledger.Close(); err != nil {
				shutdownErr = errors.Join(shutdownErr, err)
			}
		}
		if d.tel != nil {
			if err := d.tel.Shutdown(ctx); err != nil {
				shutdownErr = errors.Join(shutdownErr, err)
			}
		}
	})
	return shutdownErr
}

// Close releases host resources with a 5-second shutdown budget.
func (d *daemon) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = d.Shutdown(ctx)
}

// --- internal helpers -------------------------------------------------------

func (d *daemon) appendAudit(ctx context.Context, rec audit.Record) audit.Record {
	if d.ledger == nil {
		return rec
	}
	if rec.TraceID == "" && rec.SpanID == "" {
		rec.TraceID, rec.SpanID = telemetry.TraceIDs(ctx)
	}
	saved, err := d.ledger.Append(ctx, rec)
	if err != nil {
		if d.log != nil {
			d.log.ErrorContext(ctx, "audit append failed",
				"boundary", rec.Boundary,
				"decision", rec.Decision,
				"error", err)
		}
		return rec
	}
	return saved
}

// mintHostSandboxID generates a host-side collision-free SandboxID prefixed
// with a sanitized label. Caller-supplied IDs are never adopted verbatim so an
// untrusted workflow cannot overwrite or hijack an active sandbox.
func (d *daemon) mintHostSandboxID(ctx context.Context, runID, requested string) (string, error) {
	for range 8 {
		suffix, err := newRandomHex(6)
		if err != nil {
			return "", err
		}
		cand := mintSandboxIDCandidate(runID, requested, suffix)
		if _, exists := d.store.Get(cand); exists {
			continue
		}
		if d.stateDB != nil {
			if _, found, err := d.stateDB.GetSandbox(ctx, cand); err == nil && found {
				continue
			}
		}
		return cand, nil
	}
	return "", fmt.Errorf("failed to generate collision-free sandbox ID")
}

func newDummyToken(prefix string) (string, error) {
	suffix, err := newRandomHex(12)
	if err != nil {
		return "", err
	}
	return prefix + suffix, nil
}

func safeActivityInfo(ctx context.Context) (info activity.Info, ok bool) {
	defer func() {
		if recover() != nil {
			info = activity.Info{}
			ok = false
		}
	}()
	if !activity.IsActivity(ctx) {
		return activity.Info{}, false
	}
	return activity.GetInfo(ctx), true
}
