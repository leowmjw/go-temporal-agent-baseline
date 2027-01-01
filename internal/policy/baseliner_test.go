package policy

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cedar-policy/cedar-go"
	_ "modernc.org/sqlite"
)

func newBaseliner(t *testing.T) *Baseliner {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	b, err := NewBaseliner(db)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func evalPolicy(t *testing.T, ps *cedar.PolicySet, profile, method, host, path string, tls bool, model, pkgName string) (cedar.Decision, cedar.Diagnostic) {
	t.Helper()
	principal := cedar.NewEntityUID("Sandbox", cedar.String("sbx-test"))
	resource := cedar.NewEntityUID("Endpoint", cedar.String(host))
	action := cedar.NewEntityUID("Action", cedar.String(method))

	entities := cedar.EntityMap{
		principal: {
			UID: principal,
			Attributes: cedar.NewRecord(cedar.RecordMap{
				"run_id":     cedar.String("run-test"),
				"profile":    cedar.String(profile),
				"expires_at": cedar.Long(time.Now().Add(time.Hour).Unix()),
			}),
			Parents: cedar.NewEntityUIDSet(cedar.NewEntityUID("SandboxGroup", "all-workers")),
		},
		resource: {
			UID: resource,
			Attributes: cedar.NewRecord(cedar.RecordMap{
				"category": cedar.String("test"),
			}),
		},
	}

	tlsVal := cedar.False
	if tls {
		tlsVal = cedar.True
	}
	ctxMap := cedar.RecordMap{
		"host": cedar.String(host),
		"path": cedar.String(path),
		"tls":  tlsVal,
		"now":  cedar.Long(time.Now().Unix()),
	}
	if model != "" {
		ctxMap["model"] = cedar.String(model)
	}
	if pkgName != "" {
		ctxMap["package_name"] = cedar.String(pkgName)
	}

	dec, diag := cedar.Authorize(ps, entities, cedar.Request{
		Principal: principal,
		Action:    action,
		Resource:  resource,
		Context:   cedar.NewRecord(ctxMap),
	})
	if len(diag.Errors) > 0 {
		t.Fatalf("unexpected Cedar evaluation errors for (%s, %s, %s, %s): %v", profile, method, host, path, diag.Errors)
	}
	return dec, diag
}

func TestSchemaValid(t *testing.T) {
	if _, err := Schema(); err != nil {
		t.Fatal(err)
	}
}

func TestStrictSchemaValidationRejectsInvalidPolicies(t *testing.T) {
	invalidCases := []struct {
		name string
		doc  string
	}{
		{
			name: "unguarded optional context.model access",
			doc: `
permit(
    principal is Sandbox,
    action == Action::"POST",
    resource is Endpoint
) when {
    context.host == "api.openai.com" && context.model == "gpt-4o"
};`,
		},
		{
			name: "unrecognized HTTP action",
			doc: `
permit(
    principal is Sandbox,
    action == Action::"CONNECT",
    resource is Endpoint
) when {
    context.tls == true
};`,
		},
		{
			name: "unknown context attribute",
			doc: `
permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when {
    context.bogus == "x"
};`,
		},
		{
			name: "type mismatch on tls",
			doc: `
permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when {
    context.tls == "true"
};`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := cedar.NewPolicySetFromBytes("bad.cedar", []byte(tc.doc))
			if err != nil {
				t.Fatalf("expected parseable cedar, got: %v", err)
			}
			if err := ValidatePolicySet(ps); err == nil {
				t.Fatalf("strict validation should have rejected %s", tc.name)
			}
		})
	}
}

func TestPolicyFilesStrictValidate(t *testing.T) {
	for _, f := range []string{
		"../../policy/baseline_allow_all.cedar",
		"../../policy/egress.cedar",
	} {
		if err := ValidatePolicyFile(f); err != nil {
			t.Fatalf("ValidatePolicyFile(%s): %v", f, err)
		}
		if err := ValidatePolicyFileStrict(f); err != nil {
			t.Fatalf("ValidatePolicyFileStrict(%s): %v", f, err)
		}
	}
}

func TestBaselineAllowAllScopedDiscoveryAndGuardrails(t *testing.T) {
	ps, err := LoadPolicySet("../../policy/baseline_allow_all.cedar")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePolicySet(ps); err != nil {
		t.Fatal(err)
	}
	if err := HasRequiredGuardrails(ps); err != nil {
		t.Fatalf("baseline_allow_all missing guardrails: %v", err)
	}

	allowed := []struct {
		method, host, path string
	}{
		{"GET", "pypi.org", "/simple/requests/"},
		{"GET", "files.pythonhosted.org", "/packages/requests.whl"},
		{"POST", "api.openai.com", "/v1/chat/completions"},
		{"GET", "api.openai.com", "/v1/models"},
		{"POST", "api.anthropic.com", "/v1/messages"},
		{"GET", "proxy.golang.org", "/github.com/stretchr/testify/@v/list"},
		{"GET", "sum.golang.org", "/lookup/mod@v1.0.0"},
		{"GET", "registry.npmjs.org", "/lodash"},
		{"GET", "github.com", "/org/repo"},
		{"GET", "objects.githubusercontent.com", "/asset"},
	}
	for _, tc := range allowed {
		dec, _ := evalPolicy(t, ps, "any-profile", tc.method, tc.host, tc.path, true, "", "")
		if dec != cedar.Allow {
			t.Errorf("baseline_allow_all should ALLOW %s %s, got %s", tc.method, tc.host, dec)
		}
	}

	// Non-TLS must be denied even to approved discovery hosts.
	if dec, _ := evalPolicy(t, ps, "any-profile", "GET", "pypi.org", "/", false, "", ""); dec != cedar.Deny {
		t.Errorf("baseline_allow_all should DENY non-TLS pypi.org, got %s", dec)
	}

	// Arbitrary external domains must be denied (scoped discovery, NOT unconditional allow-all).
	denied := []struct {
		method, host string
	}{
		{"GET", "evil.example"},
		{"POST", "exfil.attacker.com"},
		{"GET", "example.com"},
		{"POST", "pypi.org"},
	}
	for _, tc := range denied {
		dec, diag := evalPolicy(t, ps, "any-profile", tc.method, tc.host, "/", true, "", "")
		if dec != cedar.Deny || len(diag.Reasons) != 0 {
			t.Errorf("baseline_allow_all should default-DENY %s %s (without forbid), got dec=%s reasons=%d",
				tc.method, tc.host, dec, len(diag.Reasons))
		}
	}

	// Hard guardrails must explicitly forbid IMDS, cloud metadata, loopback, and DELETE.
	forbidden := []struct {
		method, host string
	}{
		{"GET", "169.254.169.254"},
		{"GET", "169.254.169.254."},
		{"GET", "fd00:ec2::254"},
		{"GET", "100.100.100.200"},
		{"GET", "0.0.0.0"},
		{"GET", "metadata.google.internal"},
		{"GET", "metadata.goog"},
		{"GET", "metadata.azure.internal"},
		{"GET", "localhost"},
		{"GET", "localhost."},
		{"GET", "127.0.0.1"},
		{"GET", "::1"},
		{"GET", "[::1]"},
		{"DELETE", "example.com"},
		{"DELETE", "pypi.org"},
		{"DELETE", "api.openai.com"},
	}
	for _, tc := range forbidden {
		dec, diag := evalPolicy(t, ps, "any-profile", tc.method, tc.host, "/", true, "", "")
		if dec != cedar.Deny || len(diag.Reasons) == 0 {
			t.Errorf("baseline_allow_all should FORBID %s %s, got dec=%s reasons=%d",
				tc.method, tc.host, dec, len(diag.Reasons))
		}
	}
}

func TestEgressPolicyLeastPrivilegeAndGuardrails(t *testing.T) {
	ps, err := LoadPolicySet("../../policy/egress.cedar")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePolicySet(ps); err != nil {
		t.Fatal(err)
	}
	if err := HasRequiredGuardrails(ps); err != nil {
		t.Fatalf("egress.cedar missing guardrails: %v", err)
	}

	// Scoped permits must allow matching profile + method + host + path + TLS + model.
	allowCases := []struct {
		name, profile, method, host, path, model string
	}{
		{"openai chat completions", "level2-coding-workers", "POST", "api.openai.com", "/v1/chat/completions", "gpt-4o"},
		{"openai responses", "level2-coding-workers", "POST", "api.openai.com", "/v1/responses", "gpt-4o"},
		{"anthropic messages", "level2-coding-workers", "POST", "api.anthropic.com", "/v1/messages", "claude-sonnet"},
		{"go module proxy", "profile-go-api", "GET", "proxy.golang.org", "/mod/@v/list", ""},
		{"go checksum db", "profile-go-api", "GET", "sum.golang.org", "/lookup/mod", ""},
		{"npm registry", "profile-bun-ts", "GET", "registry.npmjs.org", "/pkg", ""},
		{"pypi index", "profile-python-uv", "GET", "pypi.org", "/simple/requests/", ""},
		{"pypi wheels", "profile-python-uv", "GET", "files.pythonhosted.org", "/packages/x.whl", ""},
	}
	for _, tc := range allowCases {
		dec, _ := evalPolicy(t, ps, tc.profile, tc.method, tc.host, tc.path, true, tc.model, "")
		if dec != cedar.Allow {
			t.Errorf("egress.cedar should ALLOW %s (%s %s %s %s), got %s", tc.name, tc.profile, tc.method, tc.host, tc.path, dec)
		}
	}

	// Default-denied cases: wrong profile, wrong path, missing model, empty model, non-TLS, unapproved host.
	denyCases := []struct {
		name, profile, method, host, path, model string
		tls                                     bool
		omitModel                               bool
	}{
		{"wrong profile for openai", "profile-go-api", "POST", "api.openai.com", "/v1/chat/completions", "gpt-4o", true, false},
		{"wrong path for openai", "level2-coding-workers", "POST", "api.openai.com", "/v1/files", "gpt-4o", true, false},
		{"missing model for openai", "level2-coding-workers", "POST", "api.openai.com", "/v1/chat/completions", "", true, true},
		{"empty model for openai", "level2-coding-workers", "POST", "api.openai.com", "/v1/chat/completions", "", true, false},
		{"missing model for anthropic", "level2-coding-workers", "POST", "api.anthropic.com", "/v1/messages", "", true, true},
		{"wrong profile for sum.golang.org", "level2-coding-workers", "GET", "sum.golang.org", "/", "", true, true},
		{"wrong profile for pypi", "profile-go-api", "GET", "files.pythonhosted.org", "/pkg.whl", "", true, true},
		{"non-TLS pypi", "profile-python-uv", "GET", "pypi.org", "/", "", false, true},
		{"arbitrary domain", "level2-coding-workers", "GET", "evil.example", "/", "", true, true},
	}
	for _, tc := range denyCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.omitModel {
				principal := cedar.NewEntityUID("Sandbox", cedar.String("sbx-test"))
				resource := cedar.NewEntityUID("Endpoint", cedar.String(tc.host))
				entities := cedar.EntityMap{
					principal: {
						UID: principal,
						Attributes: cedar.NewRecord(cedar.RecordMap{
							"run_id":     cedar.String("r"),
							"profile":    cedar.String(tc.profile),
							"expires_at": cedar.Long(time.Now().Add(time.Hour).Unix()),
						}),
						Parents: cedar.NewEntityUIDSet(cedar.NewEntityUID("SandboxGroup", "all-workers")),
					},
					resource: {UID: resource, Attributes: cedar.NewRecord(cedar.RecordMap{"category": cedar.String("test")})},
				}
				tlsVal := cedar.False
				if tc.tls {
					tlsVal = cedar.True
				}
				dec, diag := cedar.Authorize(ps, entities, cedar.Request{
					Principal: principal,
					Action:    cedar.NewEntityUID("Action", cedar.String(tc.method)),
					Resource:  resource,
					Context: cedar.NewRecord(cedar.RecordMap{
						"host": cedar.String(tc.host),
						"path": cedar.String(tc.path),
						"tls":  tlsVal,
						"now":  cedar.Long(time.Now().Unix()),
					}),
				})
				if len(diag.Errors) > 0 || dec != cedar.Deny || len(diag.Reasons) != 0 {
					t.Errorf("egress.cedar should default-DENY %s, got dec=%s reasons=%d errs=%v",
						tc.name, dec, len(diag.Reasons), diag.Errors)
				}
				return
			}
			dec, diag := evalPolicy(t, ps, tc.profile, tc.method, tc.host, tc.path, tc.tls, tc.model, "")
			if dec != cedar.Deny || len(diag.Reasons) != 0 {
				t.Errorf("egress.cedar should default-DENY %s, got dec=%s reasons=%d", tc.name, dec, len(diag.Reasons))
			}
		})
	}

	// Hard guardrails must explicitly forbid IMDS, cloud metadata, loopback, and DELETE.
	forbidden := []struct {
		method, host string
	}{
		{"GET", "169.254.169.254"},
		{"GET", "169.254.169.254."},
		{"GET", "fd00:ec2::254"},
		{"GET", "100.100.100.200"},
		{"GET", "0.0.0.0"},
		{"GET", "metadata.google.internal"},
		{"GET", "metadata.goog"},
		{"GET", "metadata.azure.internal"},
		{"GET", "localhost"},
		{"GET", "localhost."},
		{"GET", "127.0.0.1"},
		{"GET", "::1"},
		{"GET", "[::1]"},
		{"DELETE", "example.com"},
		{"DELETE", "pypi.org"},
	}
	for _, tc := range forbidden {
		dec, diag := evalPolicy(t, ps, "level2-coding-workers", tc.method, tc.host, "/", true, "", "")
		if dec != cedar.Deny || len(diag.Reasons) == 0 {
			t.Errorf("egress.cedar should FORBID %s %s, got dec=%s reasons=%d",
				tc.method, tc.host, dec, len(diag.Reasons))
		}
	}
}

func TestHasRequiredGuardrailsRejectsStrippedPolicies(t *testing.T) {
	// Policy with forbid rules completely stripped (permits only).
	strippedAll := `
@id("allow-all")
permit(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.tls == true
};`
	ps, err := cedar.NewPolicySetFromBytes("stripped.cedar", []byte(strippedAll))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePolicySet(ps); err != nil {
		t.Fatalf("schema validation should pass: %v", err)
	}
	if err := HasRequiredGuardrails(ps); err == nil {
		t.Fatal("HasRequiredGuardrails must reject policy with stripped forbid rules")
	}

	// Empty policy set must also fail (default-deny has no explicit forbid reasons).
	emptyPS, err := cedar.NewPolicySetFromBytes("empty.cedar", []byte(""))
	if err != nil {
		t.Fatal(err)
	}
	if err := HasRequiredGuardrails(emptyPS); err == nil {
		t.Fatal("HasRequiredGuardrails must reject empty policy set")
	}

	// Policies missing individual guardrails must fail.
	missingVariants := []struct {
		name string
		doc  string
	}{
		{
			name: "missing trailing dot IMDS",
			doc: `
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "169.254.169.254" };
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "metadata.google.internal" };
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "localhost" || context.host == "127.0.0.1" };
forbid(principal is Sandbox, action == Action::"DELETE", resource is Endpoint);`,
		},
		{
			name: "missing cloud metadata",
			doc: `
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "169.254.169.254" || context.host == "169.254.169.254." };
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "localhost" || context.host == "127.0.0.1" };
forbid(principal is Sandbox, action == Action::"DELETE", resource is Endpoint);`,
		},
		{
			name: "missing loopback",
			doc: `
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "169.254.169.254" || context.host == "169.254.169.254." };
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "metadata.google.internal" };
forbid(principal is Sandbox, action == Action::"DELETE", resource is Endpoint);`,
		},
		{
			name: "missing delete forbid",
			doc: `
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "169.254.169.254" || context.host == "169.254.169.254." };
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "metadata.google.internal" };
forbid(principal is Sandbox, action, resource is Endpoint) when { context.host == "localhost" || context.host == "127.0.0.1" };`,
		},
	}

	for _, tc := range missingVariants {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := cedar.NewPolicySetFromBytes("partial.cedar", []byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			if err := HasRequiredGuardrails(ps); err == nil {
				t.Fatalf("expected HasRequiredGuardrails to reject %s", tc.name)
			}
		})
	}

	// ValidatePromotedDocument must also reject stripped guardrails.
	if err := ValidatePromotedDocument(strippedAll); err == nil {
		t.Fatal("ValidatePromotedDocument must reject document with stripped guardrails")
	}
}

func TestBaselinerRecordValidationAndNormalization(t *testing.T) {
	b := newBaseliner(t)
	ctx := context.Background()

	// Valid observation with uppercase host, trailing dot, lowercase method, and query string.
	err := b.Record(ctx, Observation{
		RunID:       "run-1",
		SandboxID:   "sbx-1",
		Profile:     "level2-coding-workers",
		Method:      "post",
		Host:        "API.OPENAI.COM.",
		Path:        "/v1/chat/completions",
		Query:       "trace=1",
		Model:       "gpt-4o",
		Reason:      "permitted",
		Mode:        ModeBaselineAllow,
	})
	if err != nil {
		t.Fatalf("expected valid observation to record cleanly, got: %v", err)
	}

	// Verify normalization persisted lowercase host without trailing dot and uppercase method.
	cands, err := b.Candidates(ctx, "level2-coding-workers")
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("expected 1 candidate, got %d: %+v", len(cands), cands)
	}
	if cands[0].Host != "api.openai.com" || cands[0].Method != "POST" {
		t.Fatalf("expected normalized api.openai.com/POST, got %s/%s", cands[0].Host, cands[0].Method)
	}

	// Unsafe or forbidden fields must be rejected with explicit errors.
	badObs := []struct {
		name string
		obs  Observation
	}{
		{"empty profile", Observation{Profile: "", Method: "GET", Host: "pypi.org", Mode: ModeBaselineAllow}},
		{"unsafe profile injection", Observation{Profile: `p" || true`, Method: "GET", Host: "pypi.org", Mode: ModeBaselineAllow}},
		{"invalid method", Observation{Profile: "p1", Method: "BREW", Host: "pypi.org", Mode: ModeBaselineAllow}},
		{"empty method", Observation{Profile: "p1", Method: "", Host: "pypi.org", Mode: ModeBaselineAllow}},
		{"empty host", Observation{Profile: "p1", Method: "GET", Host: "", Mode: ModeBaselineAllow}},
		{"host injection quote", Observation{Profile: "p1", Method: "GET", Host: `evil" || true`, Mode: ModeBaselineAllow}},
		{"host injection semicolon", Observation{Profile: "p1", Method: "GET", Host: `evil.com; permit(principal,action,resource)`, Mode: ModeBaselineAllow}},
		{"host newline", Observation{Profile: "p1", Method: "GET", Host: "evil.example\n", Mode: ModeBaselineAllow}},
		{"host wildcard", Observation{Profile: "p1", Method: "GET", Host: "*", Mode: ModeBaselineAllow}},
		{"forbidden IMDS", Observation{Profile: "p1", Method: "GET", Host: "169.254.169.254", Mode: ModeBaselineAllow}},
		{"forbidden IMDS trailing dot", Observation{Profile: "p1", Method: "GET", Host: "169.254.169.254.", Mode: ModeBaselineAllow}},
		{"forbidden localhost", Observation{Profile: "p1", Method: "GET", Host: "LOCALHOST.", Mode: ModeBaselineAllow}},
		{"forbidden 127.0.0.1", Observation{Profile: "p1", Method: "GET", Host: "127.0.0.1", Mode: ModeBaselineAllow}},
		{"forbidden metadata", Observation{Profile: "p1", Method: "GET", Host: "metadata.google.internal", Mode: ModeBaselineAllow}},
		{"unsafe model quote", Observation{Profile: "p1", Method: "POST", Host: "api.openai.com", Model: `gpt" || true`, Mode: ModeBaselineAllow}},
		{"unsafe package quote", Observation{Profile: "p1", Method: "GET", Host: "pypi.org", PackageName: `req" || true`, Mode: ModeBaselineAllow}},
	}

	for _, tc := range badObs {
		t.Run(tc.name, func(t *testing.T) {
			if err := b.Record(ctx, tc.obs); err == nil {
				t.Fatalf("Record should have rejected %s", tc.name)
			}
		})
	}
}

func TestBaselinerRecordCandidatesSynthesizeAndSince(t *testing.T) {
	b := newBaseliner(t)
	ctx := context.Background()

	early := []Observation{
		{
			Profile: "level2-coding-workers", Method: "POST", Host: "api.openai.com",
			Path: "/v1/chat/completions", Model: "gpt-4o", Mode: ModeBaselineAllow,
		},
		{
			Profile: "level2-coding-workers", Method: "POST", Host: "api.openai.com",
			Path: "/v1/chat/completions", Model: "gpt-4o", Mode: ModeBaselineAllow,
		},
		{
			Profile: "level2-coding-workers", Method: "GET", Host: "pypi.org",
			Path: "/pypi/requests/json", PackageName: "requests", Mode: ModeBaselineExpand,
		},
		{
			Profile: "level2-coding-workers", Method: "GET", Host: "evil.example",
			Path: "/", Mode: ModeEnforceDeny,
		},
		{
			Profile: "other", Method: "GET", Host: "sum.golang.org",
			Path: "/lookup/mod", Mode: ModePermitted,
		},
	}
	for _, o := range early {
		if err := b.Record(ctx, o); err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(5 * time.Millisecond)
	cutoff := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)

	late := []Observation{
		{
			Profile: "level2-coding-workers", Method: "GET", Host: "files.pythonhosted.org",
			Path: "/packages/ab/cd/httpx-0.27.0.whl", PackageName: "httpx", Mode: ModePermitted,
		},
		{
			Profile: "level2-coding-workers", Method: "GET", Host: "internal.api.example",
			Path: "/v1/messages", Mode: ModeBaselineExpand,
		},
	}
	for _, o := range late {
		if err := b.Record(ctx, o); err != nil {
			t.Fatal(err)
		}
	}

	// Full Candidates for level2-coding-workers excludes ModeEnforceDeny and other profile.
	cands, err := b.Candidates(ctx, "level2-coding-workers")
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 4 {
		t.Fatalf("expected 4 candidates, got %d: %+v", len(cands), cands)
	}

	// Verify specific API path included for api.openai.com, dynamic path omitted for pypi.org & files.pythonhosted.org.
	var sawOpenAI, sawPyPI, sawWheel, sawMessages bool
	for _, c := range cands {
		switch c.Host {
		case "api.openai.com":
			sawOpenAI = true
			if c.Seen != 2 {
				t.Fatalf("expected Seen=2 for api.openai.com, got %d", c.Seen)
			}
			if !strings.Contains(c.Cedar, `context.tls == true`) ||
				!strings.Contains(c.Cedar, `context.path == "/v1/chat/completions"`) ||
				!strings.Contains(c.Cedar, `context has model`) ||
				!strings.Contains(c.Cedar, `context.model == "gpt-4o"`) {
				t.Fatalf("unexpected openai candidate cedar:\n%s", c.Cedar)
			}
		case "pypi.org":
			sawPyPI = true
			if c.Path != "" || strings.Contains(c.Cedar, `context.path`) {
				t.Fatalf("dynamic pypi path should not be constrained:\n%s", c.Cedar)
			}
			if !strings.Contains(c.Cedar, `context has package_name`) || !strings.Contains(c.Cedar, `context.package_name == "requests"`) {
				t.Fatalf("expected package_name constraint in pypi rule:\n%s", c.Cedar)
			}
		case "files.pythonhosted.org":
			sawWheel = true
			if c.Path != "" || strings.Contains(c.Cedar, `context.path`) {
				t.Fatalf("wheel path should not be constrained:\n%s", c.Cedar)
			}
		case "internal.api.example":
			sawMessages = true
			if !strings.Contains(c.Cedar, `context.path == "/v1/messages"`) {
				t.Fatalf("expected /v1/messages path constraint:\n%s", c.Cedar)
			}
		}
	}
	if !sawOpenAI || !sawPyPI || !sawWheel || !sawMessages {
		t.Fatalf("missing expected candidates: openai=%v pypi=%v wheel=%v messages=%v", sawOpenAI, sawPyPI, sawWheel, sawMessages)
	}

	// Wildcard profile returns all profiles (5 total).
	allCands, err := b.Candidates(ctx, "*")
	if err != nil {
		t.Fatal(err)
	}
	if len(allCands) != 5 {
		t.Fatalf("expected 5 total candidates across *, got %d", len(allCands))
	}

	// CandidatesSince returns only the 2 late observations.
	sinceCands, err := b.CandidatesSince(ctx, "level2-coding-workers", cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if len(sinceCands) != 2 {
		t.Fatalf("expected 2 candidates since cutoff, got %d: %+v", len(sinceCands), sinceCands)
	}
	for _, c := range sinceCands {
		if c.Host != "files.pythonhosted.org" && c.Host != "internal.api.example" {
			t.Fatalf("unexpected host in CandidatesSince: %+v", c)
		}
	}

	// Same-millisecond boundary check for CandidatesSince.
	b2 := newBaseliner(t)
	if err := b2.Record(ctx, Observation{
		Profile: "p", Method: "GET", Host: "before.example", Mode: ModeBaselineAllow,
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	mid := time.Now().UTC()
	time.Sleep(2 * time.Millisecond)
	if err := b2.Record(ctx, Observation{
		Profile: "p", Method: "GET", Host: "after.example", Mode: ModeBaselineAllow,
	}); err != nil {
		t.Fatal(err)
	}
	bounded, err := b2.CandidatesSince(ctx, "p", mid)
	if err != nil {
		t.Fatal(err)
	}
	if len(bounded) != 1 || bounded[0].Host != "after.example" {
		t.Fatalf("expected only after.example since mid, got %+v", bounded)
	}

	// SynthesizeCedar produces valid strict Cedar policy.
	doc, err := b.SynthesizeCedar(ctx, "level2-coding-workers")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(doc, "api.openai.com") || !strings.Contains(doc, "pypi.org") {
		t.Fatalf("synthesized doc missing hosts:\n%s", doc)
	}
	ps, err := cedar.NewPolicySetFromBytes("synth.cedar", []byte(doc))
	if err != nil {
		t.Fatalf("synthesized doc does not parse: %v\n%s", err, doc)
	}
	if err := ValidatePolicySet(ps); err != nil {
		t.Fatalf("synthesized doc fails strict schema validation: %v\n%s", err, doc)
	}

	// SynthesizeCedar for empty profile still returns strictly valid Cedar.
	emptyDoc, err := b.SynthesizeCedar(ctx, "nonexistent-profile")
	if err != nil {
		t.Fatal(err)
	}
	emptyPS, err := cedar.NewPolicySetFromBytes("empty-synth.cedar", []byte(emptyDoc))
	if err != nil {
		t.Fatalf("empty synthesized doc failed to parse: %v", err)
	}
	if err := ValidatePolicySet(emptyPS); err != nil {
		t.Fatalf("empty synthesized doc failed strict validation: %v", err)
	}
}

func TestPromoteRulesGlobalScopedAndDedup(t *testing.T) {
	// Verify ModeIdentityDeny constant exists and matches specification.
	if ModeIdentityDeny != "identity_deny" {
		t.Fatalf("expected ModeIdentityDeny=identity_deny, got %q", ModeIdentityDeny)
	}

	// 1. Global promotion from empty doc must rewrite principal, enforce TLS, and include hard guardrails.
	c := CandidateRule{ID: "abc", Profile: "p", Method: "GET", Host: "h.example"}
	c.Cedar = synthesizePermit(c)
	out := PromoteRules("", []CandidateRule{c}, true)
	if !strings.Contains(out, `principal in SandboxGroup::"all-workers"`) {
		t.Fatalf("global promotion missing group rewrite:\n%s", out)
	}
	if !strings.Contains(out, `context.tls == true`) {
		t.Fatalf("global promotion missing tls guard:\n%s", out)
	}
	if err := ValidatePromotedDocument(out); err != nil {
		t.Fatalf("global promoted doc failed ValidatePromotedDocument: %v\n%s", err, out)
	}

	// Verify globally promoted rule actually authorizes any sandbox in SandboxGroup::"all-workers".
	ps, err := cedar.NewPolicySetFromBytes("merged.cedar", []byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if dec, _ := evalPolicy(t, ps, "unrelated-profile", "GET", "h.example", "/", true, "", ""); dec != cedar.Allow {
		t.Fatalf("expected global permit to allow unrelated-profile, got %s", dec)
	}
	if dec, _ := evalPolicy(t, ps, "unrelated-profile", "GET", "h.example", "/", false, "", ""); dec != cedar.Deny {
		t.Fatalf("expected global permit to deny non-TLS, got %s", dec)
	}

	// 2. Idempotent dedupe by @id on second promotion call.
	out2 := PromoteRules(out, []CandidateRule{c}, true)
	if strings.Count(out2, `@id("synth-abc")`) != 1 {
		t.Fatalf("expected @id dedupe, got:\n%s", out2)
	}

	// 3. Profile-scoped promotion onto egress.cedar preserves forbid guardrails and dedupes existing permits.
	egressRaw := mustReadFile(t, "../../policy/egress.cedar")

	cands := []CandidateRule{
		// Already permitted by permit-go-module-proxy -> should dedupe.
		{ID: "dup1", Profile: "profile-go-api", Method: "GET", Host: "proxy.golang.org"},
		// New host for profile-go-api -> should be appended.
		{ID: "new1", Profile: "profile-go-api", Method: "GET", Host: "github.com"},
		// Identical duplicate with different ID -> should dedupe against new1.
		{ID: "new2", Profile: "profile-go-api", Method: "GET", Host: "github.com"},
	}
	merged := PromoteRules(egressRaw, cands, false)
	if strings.Contains(merged, `@id("synth-dup1")`) {
		t.Fatalf("expected existing profile/method/host permit to dedupe, got:\n%s", merged)
	}
	if !strings.Contains(merged, `@id("synth-new1")`) {
		t.Fatalf("expected new github.com permit to be added, got:\n%s", merged)
	}
	if strings.Contains(merged, `@id("synth-new2")`) {
		t.Fatalf("expected duplicate candidate within cands to dedupe, got:\n%s", merged)
	}
	if !strings.Contains(merged, `@id("forbid-imds")`) || !strings.Contains(merged, `@id("forbid-delete")`) {
		t.Fatalf("existing forbid guardrails must be preserved:\n%s", merged)
	}
	if err := ValidatePromotedDocument(merged); err != nil {
		t.Fatalf("promoted egress.cedar failed ValidatePromotedDocument: %v\n%s", err, merged)
	}

	// Re-promoting onto merged must be a complete no-op.
	mergedAgain := PromoteRules(merged, cands, false)
	if strings.Count(mergedAgain, `@id("synth-new1")`) != 1 || strings.Count(mergedAgain, `@id("synth-new2")`) != 0 {
		t.Fatalf("re-promotion should be idempotent:\n%s", mergedAgain)
	}

	// 4. Promoting an existing profile-scoped rule globally (global=true) MUST add a global permit.
	globalOnEgress := PromoteRules(egressRaw, []CandidateRule{
		{ID: "glob1", Profile: "profile-go-api", Method: "GET", Host: "proxy.golang.org"},
	}, true)
	if !strings.Contains(globalOnEgress, `principal in SandboxGroup::"all-workers"`) {
		t.Fatalf("expected global promotion to add SandboxGroup rule:\n%s", globalOnEgress)
	}
	if err := ValidatePromotedDocument(globalOnEgress); err != nil {
		t.Fatalf("globalOnEgress failed ValidatePromotedDocument: %v\n%s", err, globalOnEgress)
	}

	// 5. Global promotion preserves model, package_name, and fixed API path constraints.
	richCand := CandidateRule{
		ID:          "rich1",
		Profile:     "level2-coding-workers",
		Method:      "POST",
		Host:        "api.openai.com",
		Path:        "/v1/chat/completions",
		Model:       "gpt-4o",
		PackageName: "custom-pkg",
	}
	globalRich := PromoteRules(egressRaw, []CandidateRule{richCand}, true)
	if err := ValidatePromotedDocument(globalRich); err != nil {
		t.Fatalf("globalRich failed ValidatePromotedDocument: %v\n%s", err, globalRich)
	}
	richPS, err := cedar.NewPolicySetFromBytes("rich.cedar", []byte(globalRich))
	if err != nil {
		t.Fatal(err)
	}
	if dec, _ := evalPolicy(t, richPS, "other-profile", "POST", "api.openai.com", "/v1/chat/completions", true, "gpt-4o", "custom-pkg"); dec != cedar.Allow {
		t.Fatalf("expected rich global permit to allow matching model/pkg/path, got %s", dec)
	}
	if dec, _ := evalPolicy(t, richPS, "other-profile", "POST", "api.openai.com", "/v1/chat/completions", true, "wrong-model", "custom-pkg"); dec != cedar.Deny {
		t.Fatalf("expected rich global permit to deny wrong model, got %s", dec)
	}

	// 6. Partial doc without forbid guardrails gets guardrails re-injected so ValidatePromotedDocument succeeds.
	partialDoc := `@id("only-permit")
permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when {
    principal.profile == "p" && context.tls == true && context.host == "ok.example"
};`
	repaired := PromoteRules(partialDoc, []CandidateRule{{ID: "r1", Profile: "p", Method: "GET", Host: "extra.example"}}, false)
	if err := ValidatePromotedDocument(repaired); err != nil {
		t.Fatalf("repaired doc failed ValidatePromotedDocument: %v\n%s", err, repaired)
	}

	// 7. ValidatePromotedDocument rejects syntactically invalid Cedar and schema-invalid Cedar.
	if err := ValidatePromotedDocument("this is not valid cedar"); err == nil {
		t.Fatal("ValidatePromotedDocument must reject syntax errors")
	}
	if err := ValidatePromotedDocument(`permit(principal is Sandbox, action == Action::"NOPE", resource is Endpoint);`); err == nil {
		t.Fatal("ValidatePromotedDocument must reject schema-invalid policies")
	}
}

func TestValidatePolicyFileStrictRejectsStrippedFile(t *testing.T) {
	dir := t.TempDir()
	strippedPath := filepath.Join(dir, "stripped.cedar")
	if err := os.WriteFile(strippedPath, []byte(`
@id("allow-all")
permit(
    principal is Sandbox,
    action,
    resource is Endpoint
) when { context.tls == true };
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePolicyFile(strippedPath); err != nil {
		t.Fatalf("ValidatePolicyFile should pass schema-only check: %v", err)
	}
	if err := ValidatePolicyFileStrict(strippedPath); err == nil {
		t.Fatal("ValidatePolicyFileStrict must reject file missing required guardrails")
	}
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
