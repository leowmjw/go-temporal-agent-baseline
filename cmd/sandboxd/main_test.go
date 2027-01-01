package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/proxy"
	wf "github.com/leow/agentbaseline/internal/workflow"
)

func chdirRepoRoot(t *testing.T) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "policy", "egress.cedar")); err == nil {
			t.Chdir(dir)
			return
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate repository root from %s", wd)
		}
		dir = parent
	}
}

func TestPolicyCLI_StrictValidationAndAllFlag(t *testing.T) {
	chdirRepoRoot(t)
	var out bytes.Buffer
	code := runPolicyCLIWithOutput([]string{"validate", "--all"}, &out)
	if code != 0 {
		t.Fatalf("policy validate --all failed with code %d: %s", code, out.String())
	}
	got := out.String()
	if !strings.Contains(got, "policy/egress.cedar") || !strings.Contains(got, "policy/baseline_allow_all.cedar") {
		t.Fatalf("expected both default policies validated, got: %s", got)
	}

	// Policy missing mandatory hard forbid guardrails must be rejected strictly.
	dir := t.TempDir()
	unsafePolicy := filepath.Join(dir, "unsafe.cedar")
	if err := os.WriteFile(unsafePolicy, []byte(`
@id("allow-all")
permit(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.tls == true
};
`), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := runPolicyCLIWithOutput([]string{"validate", "--policy", unsafePolicy}, &out); code == 0 {
		t.Fatal("expected strict policy validate to reject policy missing mandatory hard forbid guardrails")
	}
}

func TestCACLIfn_InitAndRotate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca-dir")
	if code := runCACLIfn([]string{"init", "--dir", dir}); code != 0 {
		t.Fatalf("ca init failed with code %d", code)
	}
	certPath := filepath.Join(dir, "sandbox-root-ca.pem")
	keyPath := filepath.Join(dir, "sandbox-root-ca-key.pem")
	firstCert, err := os.ReadFile(certPath)
	if err != nil || len(firstCert) == 0 {
		t.Fatalf("expected root CA cert at %s: %v", certPath, err)
	}
	firstKey, err := os.ReadFile(keyPath)
	if err != nil || len(firstKey) == 0 {
		t.Fatalf("expected root CA key at %s: %v", keyPath, err)
	}

	// Alternate flag order: `sandboxd ca --dir PATH init` must also work cleanly.
	dir2 := filepath.Join(t.TempDir(), "ca-dir-2")
	if code := runCACLIfn([]string{"--dir", dir2, "init"}); code != 0 {
		t.Fatalf("ca --dir init failed with code %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir2, "sandbox-root-ca.pem")); err != nil {
		t.Fatalf("expected cert in dir2: %v", err)
	}

	// Rotation mints a distinct Root CA.
	if code := runCACLIfn([]string{"init", "--dir", dir, "--rotate"}); code != 0 {
		t.Fatalf("ca init --rotate failed with code %d", code)
	}
	rotatedCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(firstCert, rotatedCert) {
		t.Fatal("expected rotated CA certificate to differ from original")
	}
}

func TestAuditAndPolicySynthesizeCLI(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	ledger, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	ctx := context.Background()
	if _, err := ledger.Append(ctx, audit.Record{
		RunID:     "run-1",
		SandboxID: "sbx-1",
		Boundary:  audit.BoundaryNetwork,
		Profile:   "profile-go-api",
		Method:    "GET",
		Host:      "proxy.golang.org",
		Decision:  "baseline_allow",
		Reason:    "permitted",
	}); err != nil {
		t.Fatalf("ledger.Append: %v", err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatalf("ledger.Close: %v", err)
	}

	if code := runAuditCLI([]string{"verify", "--db", dbPath}); code != 0 {
		t.Fatalf("audit verify failed with code %d", code)
	}
	if code := runPolicyCLI([]string{"synthesize", "--db", dbPath, "--profile", "profile-go-api"}); code != 0 {
		t.Fatalf("policy synthesize failed with code %d", code)
	}
}

func TestLoadDaemonConfigFromEnv_SecureDefaultsAndMTLSHardening(t *testing.T) {
	for _, k := range []string{
		"SANDBOX_ALLOW_UNAPPROVED_WINDOW",
		"SANDBOX_ALLOW_GLOBAL_PROMOTION",
		"SANDBOX_ALLOW_WILDCARD_WINDOW",
		"SANDBOX_REQUIRE_APPROVAL_IDENTITY",
		"SANDBOX_REQUIRE_SEPARATE_APPROVER",
		"READONLY_ROOTFS",
		"SANDBOX_MAX_GRANT_TTL",
		"SANDBOX_MAX_OBSERVATION_WIN",
		"WARM_POOL_SIZE",
	} {
		t.Setenv(k, "")
	}

	cfg, err := loadDaemonConfigFromEnv(TemporalConfig{Address: "127.0.0.1:7233", RequireMTLS: false})
	if err != nil {
		t.Fatalf("loadDaemonConfigFromEnv: %v", err)
	}
	if !cfg.readOnlyRootFS {
		t.Fatal("expected READONLY_ROOTFS default true")
	}
	if cfg.allowUnapprovedWin || cfg.allowGlobalProm || cfg.allowWildcardWin {
		t.Fatalf("expected fail-closed governance defaults, got %+v", cfg)
	}
	if cfg.reqApprovalIdent || cfg.reqSeparateApprvr {
		t.Fatalf("expected local dev approval flags false by default, got %+v", cfg)
	}
	if cfg.maxGrantTTL != 4*time.Hour || cfg.maxObservationWin != time.Hour {
		t.Fatalf("unexpected default ceilings: grant=%s obs=%s", cfg.maxGrantTTL, cfg.maxObservationWin)
	}
	if cfg.defaultTokenBudget <= 0 || cfg.defaultCostMicro <= 0 {
		t.Fatalf("expected non-zero default budgets, got tokens=%d cost=%d", cfg.defaultTokenBudget, cfg.defaultCostMicro)
	}

	// Staging/prod RequireMTLS=true automatically tightens approver identity & separation.
	mtlsCfg, err := loadDaemonConfigFromEnv(TemporalConfig{Address: "temporal.prod:7233", RequireMTLS: true})
	if err != nil {
		t.Fatalf("loadDaemonConfigFromEnv(mTLS): %v", err)
	}
	if !mtlsCfg.reqApprovalIdent || !mtlsCfg.reqSeparateApprvr {
		t.Fatalf("expected RequireMTLS=true to enable approval identity & separate approver, got %+v", mtlsCfg)
	}
}

func TestValidateStartupArtifacts_FailFast(t *testing.T) {
	chdirRepoRoot(t)
	dir := t.TempDir()
	vmlinux := filepath.Join(dir, "vmlinux")
	initrd := filepath.Join(dir, "initrd.img")
	rootfs := filepath.Join(dir, "rootfs.img")
	polCopy := filepath.Join(dir, "egress.cedar")
	polBytes, err := os.ReadFile("policy/egress.cedar")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polCopy, polBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := daemonConfig{
		policyPath:     polCopy,
		vmLinuxPath:    vmlinux,
		initrdPath:     initrd,
		rootfsPath:     rootfs,
		skipVMCheck:    false,
		readOnlyRootFS: true,
	}

	// Missing VM artifacts fail fast.
	if err := validateStartupArtifacts(cfg); err == nil {
		t.Fatal("expected fail-fast error when VM artifacts are missing")
	}

	// Empty artifact fails fast.
	if err := os.WriteFile(vmlinux, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateStartupArtifacts(cfg); err == nil {
		t.Fatal("expected fail-fast error when vmlinux is empty")
	}

	// Missing hard guardrails in Cedar policy fails fast even with skipVMCheck=true.
	badPol := filepath.Join(dir, "bad.cedar")
	if err := os.WriteFile(badPol, []byte(`permit(principal is Sandbox, action == Action::"GET", resource is Endpoint);`), 0o644); err != nil {
		t.Fatal(err)
	}
	badCfg := cfg
	badCfg.policyPath = badPol
	badCfg.skipVMCheck = true
	if err := validateStartupArtifacts(badCfg); err == nil {
		t.Fatal("expected fail-fast error when Cedar policy omits mandatory forbid guardrails")
	}

	// Valid artifacts + strict Cedar policy succeed.
	for _, p := range []string{vmlinux, initrd, rootfs} {
		if err := os.WriteFile(p, []byte("ok"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateStartupArtifacts(cfg); err != nil {
		t.Fatalf("expected valid artifacts to pass startup validation, got: %v", err)
	}
}

func TestGovernanceValidation_GrantWindowAndApplyRules(t *testing.T) {
	strictPol := buildGovernancePolicy(daemonConfig{
		allowUnapprovedWin: false,
		allowGlobalProm:    false,
		allowWildcardWin:   false,
		reqApprovalIdent:   true,
		maxGrantTTL:        4 * time.Hour,
		maxObservationWin:  time.Hour,
	})

	// Unapproved window rejected by default.
	if err := validateGrantWindowRequest(wf.GrantWindowRequest{
		Profile: "profile-go-api", LeaseID: "l1", Approver: "alice", TTL: 10 * time.Minute, Unapproved: true,
	}, strictPol, false); err == nil {
		t.Fatal("expected unapproved baseline window to be rejected by default")
	}

	// Missing approver rejected when RequireApprovalIdentity=true.
	if err := validateGrantWindowRequest(wf.GrantWindowRequest{
		Profile: "profile-go-api", LeaseID: "l1", TTL: 10 * time.Minute,
	}, strictPol, false); err == nil {
		t.Fatal("expected missing approver to be rejected when RequireApprovalIdentity=true")
	}

	// Wildcard profile rejected unless host allows wildcard.
	if err := validateGrantWindowRequest(wf.GrantWindowRequest{
		Profile: "*", LeaseID: "l1", Approver: "alice", TTL: 10 * time.Minute, AllowWildcard: true,
	}, strictPol, false); err == nil {
		t.Fatal("expected wildcard baseline window to be rejected when SANDBOX_ALLOW_WILDCARD_WINDOW=false")
	}

	// Valid approved non-wildcard window passes.
	if err := validateGrantWindowRequest(wf.GrantWindowRequest{
		Profile: "profile-go-api", LeaseID: "l1", Approver: "alice", TTL: 15 * time.Minute,
	}, strictPol, false); err != nil {
		t.Fatalf("expected valid approved baseline window, got: %v", err)
	}

	activePolPath := "/var/app/policy/egress.cedar"

	// Arbitrary TargetFile differing from active policyPath is rejected.
	if err := validateApplyRequest(wf.ApplyRequest{
		TargetProfile: "profile-go-api", Approver: "alice", TargetFile: "/tmp/evil.cedar",
	}, activePolPath, strictPol); err == nil {
		t.Fatal("expected arbitrary TargetFile to be rejected")
	}

	// Global promotion rejected when host disallows it OR ConfirmGlobalPromotion=false.
	if err := validateApplyRequest(wf.ApplyRequest{
		TargetProfile: "profile-go-api", Approver: "alice", PromoteGlobal: true, ConfirmGlobalPromotion: true,
	}, activePolPath, strictPol); err == nil {
		t.Fatal("expected global promotion to be rejected when host AllowGlobalPromotion=false")
	}
	allowGlobalPol := strictPol
	allowGlobalPol.AllowGlobalPromotion = true
	if err := validateApplyRequest(wf.ApplyRequest{
		TargetProfile: "profile-go-api", Approver: "alice", PromoteGlobal: true, ConfirmGlobalPromotion: false,
	}, activePolPath, allowGlobalPol); err == nil {
		t.Fatal("expected global promotion to be rejected when ConfirmGlobalPromotion=false")
	}
	if err := validateApplyRequest(wf.ApplyRequest{
		TargetProfile: "profile-go-api", Approver: "alice", PromoteGlobal: true, ConfirmGlobalPromotion: true, TargetFile: activePolPath,
	}, activePolPath, allowGlobalPol); err != nil {
		t.Fatalf("expected authorized global promotion to pass, got: %v", err)
	}
}

func TestDummySecretSpecs_AllThreeProvidersScoped(t *testing.T) {
	t.Setenv("REAL_OPENAI_API_KEY", "sk-openai-real-secret")
	t.Setenv("REAL_GITHUB_TOKEN", "ghp_github_real_secret")
	t.Setenv("REAL_ANTHROPIC_API_KEY", "sk-ant-real-secret")

	specs := dummySecretSpecsFromEnv()
	if len(specs) != 3 {
		t.Fatalf("expected 3 dummy secret specs (OpenAI, GitHub, Anthropic), got %d", len(specs))
	}
	byProvider := map[string]dummySecretSpec{}
	for _, s := range specs {
		byProvider[s.Provider] = s
	}

	oai := byProvider["openai"]
	if oai.Host != "api.openai.com" || oai.Header != "Authorization" || oai.HeaderPrefix != "Bearer " ||
		len(oai.Methods) != 1 || oai.Methods[0] != "POST" ||
		len(oai.PathPrefixes) != 2 || oai.PathPrefixes[0] != "/v1/chat/completions" || oai.PathPrefixes[1] != "/v1/responses" {
		t.Fatalf("unexpected openai spec: %+v", oai)
	}

	gh := byProvider["github"]
	if gh.Host != "api.github.com" || gh.Header != "Authorization" || gh.HeaderPrefix != "Bearer " ||
		len(gh.Methods) != 1 || gh.Methods[0] != "GET" {
		t.Fatalf("unexpected github spec: %+v", gh)
	}

	ant := byProvider["anthropic"]
	if ant.Host != "api.anthropic.com" || ant.Header != "x-api-key" || ant.HeaderPrefix != "" ||
		len(ant.Methods) != 1 || ant.Methods[0] != "POST" ||
		len(ant.PathPrefixes) != 1 || ant.PathPrefixes[0] != "/v1/messages" {
		t.Fatalf("unexpected anthropic spec: %+v", ant)
	}
}

func TestMintSandboxIDCandidate_HostGeneratedAndSanitized(t *testing.T) {
	id := mintSandboxIDCandidate("run-standalone-001", "victim-id", "abcdef012345")
	if id != "sbx-run-standalone-001-abcdef012345" {
		t.Fatalf("unexpected minted ID: %q", id)
	}
	if strings.Contains(id, "victim-id") {
		t.Fatalf("minted ID must not adopt caller-supplied SandboxID verbatim: %q", id)
	}
	if isValidProfileName("*") || isValidProfileName("../evil") || !isValidProfileName("profile-go-api") {
		t.Fatal("profile name validation mismatch")
	}
}

func TestMITMProxyBlocksLoopbackTemporalCONNECTBefore200(t *testing.T) {
	ca, err := proxy.NewCertAuthority()
	if err != nil {
		t.Fatal(err)
	}
	px := proxy.NewMITMProxy(ca, nil, nil, nil, nil)
	// Explicitly allow port 7233 too so this test proves SetBlockedAddrs + SSRF
	// defense block loopback/Temporal targets independently of port allowlist.
	px.SetAllowedPorts(map[string]bool{"443": true, "7233": true})
	if err := configureProxyTemporalBlock(px, "127.0.0.1:7233"); err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{"127.0.0.1:7233", "localhost:7233"} {
		t.Run(target, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			go px.ServeConnWithID(context.Background(), serverConn, "sbx-test-1")

			req, err := http.NewRequest(http.MethodConnect, "http://"+target, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := req.Write(clientConn); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(clientConn)
			resp, err := http.ReadResponse(br, req)
			if err == nil && resp.StatusCode == http.StatusOK {
				_ = resp.Body.Close()
				t.Fatalf("CONNECT %s unexpectedly succeeded with 200 Connection Established", target)
			}
		})
	}
	_ = json.Valid
}
