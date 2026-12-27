package policy

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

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

func TestSchemaValid(t *testing.T) {
	if _, err := Schema(); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyFilesValidate(t *testing.T) {
	for _, f := range []string{
		"../../policy/baseline_allow_all.cedar",
		"../../policy/egress.cedar",
	} {
		if err := ValidatePolicyFile(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
}

func TestBaselinerRecordAndSynthesize(t *testing.T) {
	b := newBaseliner(t)
	ctx := context.Background()
	obs := []Observation{
		{Profile: "level2-coding-workers", Method: "POST", Host: "api.openai.com", Model: "gpt-4o", Mode: ModeBaselineAllow},
		{Profile: "level2-coding-workers", Method: "POST", Host: "api.openai.com", Model: "gpt-4o", Mode: ModeBaselineAllow},
		{Profile: "level2-coding-workers", Method: "GET", Host: "pypi.org", PackageName: "requests", Mode: ModeBaselineExpand},
		{Profile: "level2-coding-workers", Method: "GET", Host: "evil.example", Mode: ModeEnforceDeny},
		{Profile: "other", Method: "GET", Host: "other.example", Mode: ModeBaselineAllow},
	}
	for _, o := range obs {
		if err := b.Record(ctx, o); err != nil {
			t.Fatal(err)
		}
	}

	cands, err := b.Candidates(ctx, "level2-coding-workers")
	if err != nil {
		t.Fatal(err)
	}
	// 2 eligible (allow/expand) distinct host+method pairs; deny excluded.
	if len(cands) != 2 {
		t.Fatalf("expected 2 candidates, got %d: %+v", len(cands), cands)
	}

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
		t.Fatalf("synthesized doc fails schema validation: %v\n%s", err, doc)
	}
}

func TestPromoteRulesGlobal(t *testing.T) {
	c := CandidateRule{ID: "abc", Profile: "p", Method: "GET", Host: "h.example"}
	c.Cedar = synthesizePermit(c)
	out := PromoteRules("", []CandidateRule{c}, true)
	if !strings.Contains(out, `principal in SandboxGroup::"all-workers"`) {
		t.Fatalf("global promotion missing group rewrite:\n%s", out)
	}
	ps, err := cedar.NewPolicySetFromBytes("merged.cedar", []byte(out))
	if err != nil {
		t.Fatalf("merged doc does not parse: %v", err)
	}
	if err := ValidatePolicySet(ps); err != nil {
		t.Fatalf("merged doc invalid: %v", err)
	}
}
