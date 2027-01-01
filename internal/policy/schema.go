// Package policy provides the Cedar schema, validation, and the egress
// baseliner for the two-phase (discovery -> enforcement) policy lifecycle.
package policy

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cedar-policy/cedar-go"
	xexpast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema"
	"github.com/cedar-policy/cedar-go/x/exp/schema/validate"
)

// SandboxSchema is the Cedar schema governing egress requests (TECHSPEC 2.3).
const SandboxSchema = `
entity SandboxGroup;

entity Sandbox in [SandboxGroup] = {
    run_id: String,
    profile: String,
    expires_at: Long,
};

entity Endpoint = {
    category: String,
};

action "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS" appliesTo {
    principal: [Sandbox],
    resource: [Endpoint],
    context: {
        host: String,
        path: String,
        tls: Bool,
        now: Long,
        model?: String,
        package_name?: String,
    }
};
`

// DefaultHardGuardrails is the canonical set of mandatory Cedar forbid rules
// that must remain present in every active policy document.
const DefaultHardGuardrails = `
// --- Hard guardrails: always block (even during discovery or baseline expansion) ---

@id("forbid-imds")
forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "169.254.169.254" ||
    context.host == "169.254.169.254." ||
    context.host == "fd00:ec2::254" ||
    context.host == "100.100.100.200" ||
    context.host == "0.0.0.0"
};

@id("forbid-cloud-metadata")
forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "metadata.google.internal" ||
    context.host == "metadata.goog" ||
    context.host == "metadata.azure.internal"
};

@id("forbid-loopback-temporal")
forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "localhost" ||
    context.host == "localhost." ||
    context.host == "127.0.0.1" ||
    context.host == "::1" ||
    context.host == "[::1]"
};

@id("forbid-delete")
forbid(
    principal is Sandbox,
    action == Action::"DELETE",
    resource is Endpoint
);
`

// Schema returns the parsed and resolved SandboxSchema.
func Schema() (*schema.Schema, error) {
	var s schema.Schema
	if err := s.UnmarshalCedar([]byte(SandboxSchema)); err != nil {
		return nil, fmt.Errorf("policy: parse schema: %w", err)
	}
	return &s, nil
}

// LoadPolicySet parses a Cedar policy document from disk.
func LoadPolicySet(path string) (*cedar.PolicySet, error) {
	doc, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ps, err := cedar.NewPolicySetFromBytes(path, doc)
	if err != nil {
		return nil, fmt.Errorf("policy: parse %s: %w", path, err)
	}
	return ps, nil
}

// ValidatePolicySet strictly validates every policy in ps against SandboxSchema.
func ValidatePolicySet(ps *cedar.PolicySet) error {
	if ps == nil {
		return fmt.Errorf("policy: nil policy set")
	}
	s, err := Schema()
	if err != nil {
		return err
	}
	resolved, err := s.Resolve()
	if err != nil {
		return fmt.Errorf("policy: resolve schema: %w", err)
	}
	// Strict validation mode (default in validate.New; never permissive).
	v := validate.New(resolved)

	type entry struct {
		id  string
		pol *cedar.Policy
	}
	var entries []entry
	for id, pol := range ps.All() {
		entries = append(entries, entry{id: string(id), pol: pol})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return strings.Compare(a.id, b.id)
	})

	for _, e := range entries {
		if err := v.Policy(e.id, (*xexpast.Policy)(e.pol.AST())); err != nil {
			return fmt.Errorf("policy %q: %w", e.id, err)
		}
	}
	return nil
}

// ValidatePolicyFile loads and validates a .cedar file against SandboxSchema.
func ValidatePolicyFile(path string) error {
	ps, err := LoadPolicySet(path)
	if err != nil {
		return err
	}
	return ValidatePolicySet(ps)
}

type guardrailProbe struct {
	name   string
	method string
	host   string
	path   string
}

var requiredGuardrailProbes = []guardrailProbe{
	{name: "IMDS", method: "GET", host: "169.254.169.254", path: "/"},
	{name: "IMDS trailing dot", method: "GET", host: "169.254.169.254.", path: "/"},
	{name: "cloud metadata", method: "GET", host: "metadata.google.internal", path: "/"},
	{name: "loopback hostname", method: "GET", host: "localhost", path: "/"},
	{name: "loopback IPv4", method: "GET", host: "127.0.0.1", path: "/"},
	{name: "destructive DELETE", method: "DELETE", host: "example.com", path: "/"},
}

// HasRequiredGuardrails verifies that ps still enforces mandatory explicit
// forbid guardrails by running Cedar authorization probes against it.
func HasRequiredGuardrails(ps *cedar.PolicySet) error {
	if ps == nil {
		return fmt.Errorf("policy: nil policy set")
	}
	now := time.Now().Unix()
	principal := cedar.NewEntityUID("Sandbox", cedar.String("guardrail-probe"))
	principalEntity := cedar.Entity{
		UID: principal,
		Attributes: cedar.NewRecord(cedar.RecordMap{
			"run_id":     cedar.String("guardrail-probe-run"),
			"profile":    cedar.String("guardrail-probe-profile"),
			"expires_at": cedar.Long(now + 3600),
		}),
		Parents: cedar.NewEntityUIDSet(cedar.NewEntityUID("SandboxGroup", "all-workers")),
	}

	for _, probe := range requiredGuardrailProbes {
		resource := cedar.NewEntityUID("Endpoint", cedar.String(probe.host))
		action := cedar.NewEntityUID("Action", cedar.String(probe.method))
		entities := cedar.EntityMap{
			principal: principalEntity,
			resource: {
				UID: resource,
				Attributes: cedar.NewRecord(cedar.RecordMap{
					"category": cedar.String("probe"),
				}),
			},
		}
		req := cedar.Request{
			Principal: principal,
			Action:    action,
			Resource:  resource,
			Context: cedar.NewRecord(cedar.RecordMap{
				"host": cedar.String(probe.host),
				"path": cedar.String(probe.path),
				"tls":  cedar.True,
				"now":  cedar.Long(now),
			}),
		}

		decision, diag := cedar.Authorize(ps, entities, req)
		if len(diag.Errors) > 0 {
			return fmt.Errorf("policy: guardrail probe %s (%s %s) failed evaluation: %v",
				probe.name, probe.method, probe.host, diag.Errors)
		}
		if decision != cedar.Deny || len(diag.Reasons) == 0 {
			return fmt.Errorf("policy: missing required forbid guardrail for %s (%s %s): expected explicit forbid deny, got decision=%s (reasons=%d)",
				probe.name, probe.method, probe.host, decision, len(diag.Reasons))
		}
	}
	return nil
}

// ValidatePolicyFileStrict loads path, validates strict schema conformance,
// and verifies that mandatory forbid guardrails are enforced.
func ValidatePolicyFileStrict(path string) error {
	ps, err := LoadPolicySet(path)
	if err != nil {
		return err
	}
	if err := ValidatePolicySet(ps); err != nil {
		return err
	}
	return HasRequiredGuardrails(ps)
}

// ValidatePromotedDocument parses doc, validates strict schema conformance,
// and verifies that mandatory forbid guardrails are enforced.
func ValidatePromotedDocument(doc string) error {
	ps, err := cedar.NewPolicySetFromBytes("promoted.cedar", []byte(doc))
	if err != nil {
		return fmt.Errorf("policy: parse promoted document: %w", err)
	}
	if err := ValidatePolicySet(ps); err != nil {
		return err
	}
	return HasRequiredGuardrails(ps)
}
