// Package policy provides the Cedar schema, validation, and the egress
// baseliner for the two-phase (discovery -> enforcement) policy lifecycle.
package policy

import (
	"fmt"
	"os"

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

action "GET", "POST", "PUT", "DELETE" appliesTo {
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

// ValidatePolicySet validates every policy in ps against SandboxSchema.
func ValidatePolicySet(ps *cedar.PolicySet) error {
	s, err := Schema()
	if err != nil {
		return err
	}
	resolved, err := s.Resolve()
	if err != nil {
		return fmt.Errorf("policy: resolve schema: %w", err)
	}
	v := validate.New(resolved, validate.WithPermissive())
	for id, pol := range ps.All() {
		if err := v.Policy(string(id), (*xexpast.Policy)(pol.AST())); err != nil {
			return fmt.Errorf("policy %q: %w", id, err)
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
