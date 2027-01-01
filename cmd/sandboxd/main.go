// sandboxd is the host control plane: warm vz/v4 microVM pool, MITM egress
// proxy over vsock, Cedar policy runtime with SIGHUP reload, durable SQLite
// state & tamper-evident audit ledger, OTel/Honeycomb telemetry, and the
// Temporal worker hosting Level 2 workflows (including polyglot & policy governance).
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.temporal.io/sdk/client"
	temporalLog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/worker"

	"github.com/leow/agentbaseline/internal/policy"
	"github.com/leow/agentbaseline/internal/proxy"
	wf "github.com/leow/agentbaseline/internal/workflow"
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// daemonConfig holds validated host control-plane startup and governance config.
type daemonConfig struct {
	dbPath             string
	statePath          string
	auditKeyPath       string
	requireWitness     bool
	workDir            string
	policyPath         string
	poolSize           int
	vmLinuxPath        string
	initrdPath         string
	rootfsPath         string
	kernelCmdline      string
	readOnlyRootFS     bool
	skipVMCheck        bool
	cpuCount           uint
	memoryBytes        uint64
	readinessTimeout   time.Duration
	temporalAddr       string
	allowUnapprovedWin bool
	allowGlobalProm    bool
	allowWildcardWin   bool
	reqApprovalIdent   bool
	reqSeparateApprvr  bool
	maxGrantTTL        time.Duration
	maxObservationWin  time.Duration
	defaultTokenBudget int64
	defaultCostMicro   int64
}

func loadDaemonConfigFromEnv(temporalCfg TemporalConfig) (daemonConfig, error) {
	cfg := daemonConfig{
		dbPath:             getenv("SANDBOX_DB_PATH", "var/audit.db"),
		statePath:          getenv("SANDBOX_STATE_PATH", "var/state.db"),
		auditKeyPath:       strings.TrimSpace(os.Getenv("SANDBOX_AUDIT_KEY_PATH")),
		requireWitness:     parseBoolEnv("SANDBOX_AUDIT_REQUIRE_WITNESS", false),
		workDir:            getenv("SANDBOX_WORK_DIR", "var/sandboxes"),
		policyPath:         getenv("SANDBOX_POLICY_PATH", "policy/egress.cedar"),
		poolSize:           2,
		vmLinuxPath:        getenv("VMLINUX_PATH", "vmlinux"),
		initrdPath:         getenv("INITRD_PATH", "initrd.img"),
		rootfsPath:         getenv("ROOTFS_PATH", "rootfs.img"),
		kernelCmdline:      strings.TrimSpace(os.Getenv("SANDBOX_KERNEL_CMDLINE")),
		readOnlyRootFS:     parseBoolEnv("READONLY_ROOTFS", true),
		skipVMCheck:        parseBoolEnv("SANDBOX_SKIP_VM_CHECK", false),
		cpuCount:           2,
		memoryBytes:        1 << 30, // 1 GiB
		readinessTimeout:   15 * time.Second,
		temporalAddr:       temporalCfg.Address,
		allowUnapprovedWin: parseBoolEnv("SANDBOX_ALLOW_UNAPPROVED_WINDOW", false),
		allowGlobalProm:    parseBoolEnv("SANDBOX_ALLOW_GLOBAL_PROMOTION", false),
		allowWildcardWin:   parseBoolEnv("SANDBOX_ALLOW_WILDCARD_WINDOW", false),
		reqApprovalIdent:   parseBoolEnv("SANDBOX_REQUIRE_APPROVAL_IDENTITY", false) || temporalCfg.RequireMTLS,
		reqSeparateApprvr:  parseBoolEnv("SANDBOX_REQUIRE_SEPARATE_APPROVER", false) || temporalCfg.RequireMTLS,
		maxGrantTTL:        wf.MaxGrantTTL,       // 4h ceiling
		maxObservationWin:  wf.MaxObservationWin, // 1h ceiling
		defaultTokenBudget: wf.DefaultTokenBudget,
		defaultCostMicro:   wf.DefaultCostBudgetMicroUSD,
	}

	if raw := strings.TrimSpace(os.Getenv("WARM_POOL_SIZE")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return daemonConfig{}, fmt.Errorf("sandboxd: invalid WARM_POOL_SIZE %q (must be >= 1)", raw)
		}
		cfg.poolSize = n
	}
	if raw := strings.TrimSpace(os.Getenv("SANDBOX_VM_CPU")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return daemonConfig{}, fmt.Errorf("sandboxd: invalid SANDBOX_VM_CPU %q", raw)
		}
		cfg.cpuCount = uint(n)
	}
	if raw := strings.TrimSpace(os.Getenv("SANDBOX_VM_MEMORY_MB")); raw != "" {
		mb, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || mb < 128 {
			return daemonConfig{}, fmt.Errorf("sandboxd: invalid SANDBOX_VM_MEMORY_MB %q (must be >= 128)", raw)
		}
		cfg.memoryBytes = mb << 20
	}
	if raw := strings.TrimSpace(os.Getenv("SANDBOX_READINESS_TIMEOUT_SEC")); raw != "" {
		sec, err := strconv.Atoi(raw)
		if err != nil || sec < 1 {
			return daemonConfig{}, fmt.Errorf("sandboxd: invalid SANDBOX_READINESS_TIMEOUT_SEC %q", raw)
		}
		cfg.readinessTimeout = time.Duration(sec) * time.Second
	}
	if raw := strings.TrimSpace(os.Getenv("SANDBOX_MAX_GRANT_TTL")); raw != "" {
		dur, err := parseDurationEnv(raw)
		if err != nil || dur <= 0 || dur > wf.MaxGrantTTL {
			return daemonConfig{}, fmt.Errorf("sandboxd: invalid SANDBOX_MAX_GRANT_TTL %q (must be > 0 and <= %s)", raw, wf.MaxGrantTTL)
		}
		cfg.maxGrantTTL = dur
	}
	if raw := strings.TrimSpace(os.Getenv("SANDBOX_MAX_OBSERVATION_WIN")); raw != "" {
		dur, err := parseDurationEnv(raw)
		if err != nil || dur <= 0 || dur > wf.MaxObservationWin {
			return daemonConfig{}, fmt.Errorf("sandboxd: invalid SANDBOX_MAX_OBSERVATION_WIN %q (must be > 0 and <= %s)", raw, wf.MaxObservationWin)
		}
		cfg.maxObservationWin = dur
	}
	if raw := strings.TrimSpace(os.Getenv("SANDBOX_DEFAULT_TOKEN_BUDGET")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return daemonConfig{}, fmt.Errorf("sandboxd: invalid SANDBOX_DEFAULT_TOKEN_BUDGET %q (must be > 0)", raw)
		}
		cfg.defaultTokenBudget = v
	}
	if raw := strings.TrimSpace(os.Getenv("SANDBOX_DEFAULT_COST_MICRO_USD")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return daemonConfig{}, fmt.Errorf("sandboxd: invalid SANDBOX_DEFAULT_COST_MICRO_USD %q (must be > 0)", raw)
		}
		cfg.defaultCostMicro = v
	}
	if cfg.temporalAddr == "" {
		cfg.temporalAddr = defaultTemporalAddress
	}
	return cfg, nil
}

func parseDurationEnv(raw string) (time.Duration, error) {
	if d, err := time.ParseDuration(raw); err == nil {
		return d, nil
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		return time.Duration(secs) * time.Second, nil
	}
	return 0, fmt.Errorf("invalid duration %q", raw)
}

func validateStartupArtifacts(cfg daemonConfig) error {
	// Always validate the active Cedar policy strictly (schema + mandatory hard forbid guardrails).
	if err := policy.ValidatePolicyFileStrict(cfg.policyPath); err != nil {
		return fmt.Errorf("sandboxd: active Cedar policy %q failed strict validation: %w", cfg.policyPath, err)
	}
	if cfg.skipVMCheck {
		return nil
	}
	for _, art := range []struct {
		label string
		path  string
		hint  string
	}{
		{"VMLINUX_PATH", cfg.vmLinuxPath, "run 'mise run fetch-kernel'"},
		{"INITRD_PATH", cfg.initrdPath, "run 'mise run fetch-kernel'"},
		{"ROOTFS_PATH", cfg.rootfsPath, "run 'mise run rootfs'"},
	} {
		if strings.TrimSpace(art.path) == "" {
			return fmt.Errorf("sandboxd: %s is empty (set %s or set SANDBOX_SKIP_VM_CHECK=true for dry-run)", art.label, art.label)
		}
		fi, err := os.Stat(art.path)
		if err != nil {
			return fmt.Errorf("sandboxd: required VM artifact %s (%q) missing (%s, or set SANDBOX_SKIP_VM_CHECK=true for dry-run): %w",
				art.label, art.path, art.hint, err)
		}
		if fi.IsDir() || fi.Size() == 0 {
			return fmt.Errorf("sandboxd: required VM artifact %s (%q) must be a non-empty regular file (%s)", art.label, art.path, art.hint)
		}
	}
	return nil
}

func buildGovernancePolicy(cfg daemonConfig) wf.GovernancePolicy {
	pol := wf.GovernancePolicy{
		AllowUnapprovedWindow:   cfg.allowUnapprovedWin,
		AllowGlobalPromotion:    cfg.allowGlobalProm,
		RequireApprovalIdentity: cfg.reqApprovalIdent,
		RequireSeparateApprover: cfg.reqSeparateApprvr,
		MaxGrantTTL:             cfg.maxGrantTTL,
		MaxObservationWin:       cfg.maxObservationWin,
	}
	if pol.MaxGrantTTL <= 0 {
		pol.MaxGrantTTL = wf.MaxGrantTTL
	}
	if pol.MaxObservationWin <= 0 {
		pol.MaxObservationWin = wf.MaxObservationWin
	}
	return pol
}

func validateGrantWindowRequest(req wf.GrantWindowRequest, pol wf.GovernancePolicy, allowWildcardHost bool) error {
	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		return fmt.Errorf("policy: target profile is required for baseline window")
	}
	if req.TTL <= 0 {
		return fmt.Errorf("policy: baseline window TTL must be positive")
	}
	if req.Unapproved && !pol.AllowUnapprovedWindow {
		return fmt.Errorf("policy: unapproved baseline window rejected (set SANDBOX_ALLOW_UNAPPROVED_WINDOW=true only for local dev)")
	}
	if pol.RequireApprovalIdentity && strings.TrimSpace(req.Approver) == "" {
		return fmt.Errorf("policy: approver identity is required for baseline window")
	}
	if pol.MaxObservationWin > 0 && req.TTL > pol.MaxObservationWin {
		return fmt.Errorf("policy: baseline window TTL %s exceeds host maximum %s", req.TTL, pol.MaxObservationWin)
	}
	if (profile == "*" || req.AllowWildcard) && !allowWildcardHost {
		return fmt.Errorf("policy: wildcard baseline window rejected (set SANDBOX_ALLOW_WILDCARD_WINDOW=true to permit)")
	}
	return nil
}

func validateApplyRequest(req wf.ApplyRequest, activePolicyPath string, pol wf.GovernancePolicy) error {
	if strings.TrimSpace(activePolicyPath) == "" {
		return fmt.Errorf("policy: daemon policy path is empty")
	}
	if strings.TrimSpace(req.TargetProfile) == "" {
		return fmt.Errorf("policy: target_profile is required")
	}
	callerFile := strings.TrimSpace(req.TargetFile)
	if callerFile != "" && filepath.Clean(callerFile) != filepath.Clean(activePolicyPath) {
		return fmt.Errorf("policy: target_policy_file %q is not allowed; active policy path is %q", callerFile, activePolicyPath)
	}
	if pol.RequireApprovalIdentity && strings.TrimSpace(req.Approver) == "" {
		return fmt.Errorf("policy: approver identity is required to apply rules")
	}
	if req.PromoteGlobal && (!pol.AllowGlobalPromotion || !req.ConfirmGlobalPromotion) {
		return fmt.Errorf("policy: global promotion rejected (host_allow=%t, confirm_global_promotion=%t)", pol.AllowGlobalPromotion, req.ConfirmGlobalPromotion)
	}
	return nil
}

type dummySecretSpec struct {
	Provider     string
	EnvVar       string
	Host         string
	Methods      []string
	PathPrefixes []string
	Header       string
	HeaderPrefix string
	EnvName      string
	Prefix       string
}

func dummySecretSpecsFromEnv() []dummySecretSpec {
	var specs []dummySecretSpec
	if strings.TrimSpace(os.Getenv("REAL_OPENAI_API_KEY")) != "" {
		specs = append(specs, dummySecretSpec{
			Provider:     "openai",
			EnvVar:       "REAL_OPENAI_API_KEY",
			EnvName:      "OPENAI_API_KEY",
			Prefix:       "sbx_dummy_oai_",
			Host:         "api.openai.com",
			Methods:      []string{"POST"},
			PathPrefixes: []string{"/v1/chat/completions", "/v1/responses"},
			Header:       "Authorization",
			HeaderPrefix: "Bearer ",
		})
	}
	if strings.TrimSpace(os.Getenv("REAL_GITHUB_TOKEN")) != "" {
		specs = append(specs, dummySecretSpec{
			Provider:     "github",
			EnvVar:       "REAL_GITHUB_TOKEN",
			EnvName:      "GITHUB_TOKEN",
			Prefix:       "sbx_dummy_gh_",
			Host:         "api.github.com",
			Methods:      []string{"GET"},
			PathPrefixes: nil,
			Header:       "Authorization",
			HeaderPrefix: "Bearer ",
		})
	}
	if strings.TrimSpace(os.Getenv("REAL_ANTHROPIC_API_KEY")) != "" {
		specs = append(specs, dummySecretSpec{
			Provider:     "anthropic",
			EnvVar:       "REAL_ANTHROPIC_API_KEY",
			EnvName:      "ANTHROPIC_API_KEY",
			Prefix:       "sbx_dummy_ant_",
			Host:         "api.anthropic.com",
			Methods:      []string{"POST"},
			PathPrefixes: []string{"/v1/messages"},
			Header:       "x-api-key",
			HeaderPrefix: "",
		})
	}
	return specs
}

func sanitizeIDPrefix(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s) && b.Len() < 24; i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
			prevDash = false
		case c == '-' || c == '_':
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func mintSandboxIDCandidate(runID, requested, randHex string) string {
	prefix := sanitizeIDPrefix(runID)
	if prefix == "" {
		prefix = sanitizeIDPrefix(requested)
	}
	if prefix == "" {
		prefix = "sbx"
	} else if !strings.HasPrefix(prefix, "sbx-") {
		prefix = "sbx-" + prefix
	}
	return prefix + "-" + randHex
}

func isValidProfileName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	if s[0] == '.' || s[0] == '-' || s[len(s)-1] == '.' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.':
		default:
			return false
		}
	}
	return true
}

func newRandomHex(nBytes int) (string, error) {
	if nBytes <= 0 {
		nBytes = 8
	}
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `usage: sandboxd [subcommand]

Control plane daemon (default):
  sandboxd                            Run host control plane daemon + Temporal worker (darwin/arm64)

Subcommands (cross-platform):
  sandboxd audit verify --db PATH [--key PATH] [--require-witness]
  sandboxd policy validate [--all] [--policy PATH]
  sandboxd policy synthesize [--db PATH] [--profile PROFILE]
  sandboxd ca init [--dir PATH] [--rotate]`)
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "audit":
			os.Exit(runAuditCLI(args[1:]))
		case "policy":
			os.Exit(runPolicyCLI(args[1:]))
		case "ca":
			os.Exit(runCACLIfn(args[1:]))
		case "-h", "--help", "help":
			printUsage()
			return
		default:
			if strings.HasPrefix(args[0], "-") {
				printUsage()
				os.Exit(2)
			}
		}
	}
	runDaemon()
}

func runDaemon() {
	// Required by Code-Hex/vz for Virtualization.framework dispatch when running
	// the daemon (CLI subcommands exit above without pinning the OS thread).
	runtime.LockOSThread()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	temporalCfg := LoadTemporalConfigFromEnv()
	taskQueue := getenv("TEMPORAL_TASK_QUEUE", "agent-factory-level2")

	d, err := newDaemon(ctx)
	if err != nil {
		slog.Error("sandboxd initialization failed", "error", err)
		os.Exit(1)
	}
	defer d.Close()

	// SIGHUP hot-reloads the active Cedar policy file cleanly until shutdown.
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighup:
				if err := d.ReloadPolicy(); err != nil {
					slog.Error("policy reload failed", "error", err)
				}
			}
		}
	}()

	temporalOpts, err := BuildTemporalClientOptions(temporalCfg, temporalLog.NewStructuredLogger(slog.Default()))
	if err != nil {
		slog.Error("invalid Temporal configuration", "error", err)
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = d.Shutdown(shutdownCtx)
		shutdownCancel()
		os.Exit(1)
	}

	c, err := client.DialContext(ctx, temporalOpts)
	if err != nil {
		slog.Error("temporal dial failed",
			"address", temporalOpts.HostPort,
			"namespace", temporalOpts.Namespace,
			"require_mtls", temporalCfg.RequireMTLS,
			"error", err)
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = d.Shutdown(shutdownCtx)
		shutdownCancel()
		os.Exit(1)
	}
	defer c.Close()

	fatalErrCh := make(chan error, 1)
	w := worker.New(c, taskQueue, worker.Options{
		OnFatalError: func(err error) {
			select {
			case fatalErrCh <- err:
			default:
			}
		},
	})
	d.RegisterWorkflows(w)
	if err := w.Start(); err != nil {
		slog.Error("temporal worker start failed", "error", err)
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = d.Shutdown(shutdownCtx)
		shutdownCancel()
		os.Exit(1)
	}

	slog.Info("sandboxd starting",
		"temporal", temporalOpts.HostPort,
		"namespace", temporalOpts.Namespace,
		"require_mtls", temporalCfg.RequireMTLS,
		"task_queue", taskQueue,
		"policy", d.PolicyPath(),
		"warm_pool", d.PoolSize())

	daemonErrCh := make(chan error, 1)
	go func() { daemonErrCh <- d.Run(ctx) }()

	var runErr error
	select {
	case <-ctx.Done():
		slog.Info("shutdown signal received; draining worker and warm pool")
	case err := <-fatalErrCh:
		slog.Error("temporal worker fatal error", "error", err)
		runErr = err
		cancel()
	case err := <-daemonErrCh:
		if err != nil {
			slog.Error("sandboxd daemon exited with error", "error", err)
			runErr = err
		}
		cancel()
	}

	w.Stop()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := d.Shutdown(shutdownCtx); err != nil {
		slog.Error("sandboxd shutdown error", "error", err)
	}
	if runErr != nil {
		os.Exit(1)
	}
}

// Keep proxy import explicitly verified for cross-platform blocked addr wiring.
var _ = proxy.DefaultAllowedPorts
