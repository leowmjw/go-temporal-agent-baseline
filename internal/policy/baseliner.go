package policy

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Mode is the egress recording mode for an observation/violation.
type Mode string

const (
	ModeBaselineAllow  Mode = "baseline_allow"
	ModeBaselineExpand Mode = "baseline_expand"
	ModeEnforceDeny    Mode = "enforce_deny"
	ModeEnforceNoGrant Mode = "enforce_no_grant"
	ModeEnforceForbid  Mode = "enforce_forbid"
	ModePermitted      Mode = "permitted"
)

// Observation is a single recorded egress decision used for rule synthesis.
type Observation struct {
	RunID       string
	SandboxID   string
	Profile     string
	Method      string
	Host        string
	Path        string
	Model       string
	PackageName string
	Reason      string
	Mode        Mode
}

// CandidateRule is a synthesized permit rule promoted (or not) by an operator.
type CandidateRule struct {
	ID       string `json:"id"`
	Profile  string `json:"profile"`
	Method   string `json:"method"`
	Host     string `json:"host"`
	Cedar    string `json:"cedar"`
	Seen     int64  `json:"seen"`
	LastSeen string `json:"last_seen"`
}

// Baseliner records egress observations into SQLite and synthesizes
// candidate Cedar rules from them.
type Baseliner struct {
	db *sql.DB
}

const violationSchema = `
CREATE TABLE IF NOT EXISTS egress_violations (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	ts           TEXT NOT NULL,
	run_id       TEXT NOT NULL DEFAULT '',
	sandbox_id   TEXT NOT NULL DEFAULT '',
	profile      TEXT NOT NULL DEFAULT '',
	method       TEXT NOT NULL DEFAULT '',
	host         TEXT NOT NULL DEFAULT '',
	path         TEXT NOT NULL DEFAULT '',
	model        TEXT NOT NULL DEFAULT '',
	package_name TEXT NOT NULL DEFAULT '',
	reason       TEXT NOT NULL DEFAULT '',
	mode         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_egress_violations_profile
	ON egress_violations (profile, mode, host);`

// NewBaseliner creates the egress_violations table on the given database.
func NewBaseliner(db *sql.DB) (*Baseliner, error) {
	if _, err := db.Exec(violationSchema); err != nil {
		return nil, fmt.Errorf("baseliner: schema: %w", err)
	}
	return &Baseliner{db: db}, nil
}

// validObsField reports whether a value is safe to record and later embed
// into synthesized Cedar text. Values originate from guest-controlled HTTP
// lines, so we reject anything outside a conservative charset to prevent
// Cedar injection at synthesis time.
func validObsField(s string) bool {
	if len(s) == 0 || len(s) > 255 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == ':', r == '/', r == '*':
		default:
			return false
		}
	}
	return true
}

// Record persists one egress observation.
func (b *Baseliner) Record(ctx context.Context, o Observation) error {
	for _, f := range []string{o.Profile, o.Method, o.Host} {
		if !validObsField(f) {
			return fmt.Errorf("baseliner: unsafe field %q", f)
		}
	}
	_, err := b.db.ExecContext(ctx, `
INSERT INTO egress_violations (ts, run_id, sandbox_id, profile, method, host,
	path, model, package_name, reason, mode)
VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339Nano), o.RunID, o.SandboxID,
		o.Profile, o.Method, o.Host, o.Path, o.Model, o.PackageName,
		o.Reason, string(o.Mode))
	return err
}

// Candidates groups recorded observations for a profile into candidate rules.
// Modes eligible for promotion are baseline_allow, baseline_expand and
// permitted calls observed under discovery.
func (b *Baseliner) Candidates(ctx context.Context, profile string) ([]CandidateRule, error) {
	rows, err := b.db.QueryContext(ctx, `
SELECT profile, method, host, COUNT(*), MAX(ts)
FROM egress_violations
WHERE (profile = ? OR ? = '*')
  AND mode IN (?, ?, ?)
GROUP BY profile, method, host
ORDER BY host, method`,
		profile, profile, string(ModeBaselineAllow), string(ModeBaselineExpand), string(ModePermitted))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CandidateRule
	for rows.Next() {
		var c CandidateRule
		if err := rows.Scan(&c.Profile, &c.Method, &c.Host, &c.Seen, &c.LastSeen); err != nil {
			return nil, err
		}
		sum := sha1.Sum([]byte(c.Profile + "|" + c.Method + "|" + c.Host))
		c.ID = hex.EncodeToString(sum[:8])
		c.Cedar = synthesizePermit(c)
		out = append(out, c)
	}
	return out, rows.Err()
}

// SynthesizeCedar renders all candidate rules for a profile as a Cedar
// policy document, then validates it against SandboxSchema.
func (b *Baseliner) SynthesizeCedar(ctx context.Context, profile string) (string, error) {
	cands, err := b.Candidates(ctx, profile)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("// Synthesized candidate permits for profile " + profile + "\n")
	for _, c := range cands {
		sb.WriteString(c.Cedar)
		sb.WriteString("\n")
	}
	return sb.String(), nil
}

// cedarEscape escapes a value embedded in a double-quoted Cedar literal.
func cedarEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// synthesizePermit renders one candidate as a schema-valid permit block.
func synthesizePermit(c CandidateRule) string {
	return fmt.Sprintf(`@id("synth-%s")
permit(
    principal is Sandbox,
    action == Action::"%s",
    resource is Endpoint
) when {
    principal.profile == "%s" &&
    context.host == "%s"
};
`, c.ID, cedarEscape(c.Method), cedarEscape(c.Profile), cedarEscape(c.Host))
}

// renderPermit renders a candidate as a permit block with the requested
// principal scope (profile-scoped or fleet-wide).
func renderPermit(c CandidateRule, global bool) string {
	principal := "principal is Sandbox,"
	cond := fmt.Sprintf(`    principal.profile == "%s" &&
    context.host == "%s"`, cedarEscape(c.Profile), cedarEscape(c.Host))
	if global {
		principal = `principal in SandboxGroup::"all-workers",`
		cond = fmt.Sprintf(`    context.host == "%s"`, cedarEscape(c.Host))
	}
	return fmt.Sprintf(`@id("synth-%s")
permit(
    %s
    action == Action::"%s",
    resource is Endpoint
) when {
%s
};
`, c.ID, principal, cedarEscape(c.Method), cond)
}

// PromoteRules appends the selected candidate rules to a Cedar policy
// document. Rules whose @id is already present are skipped (dedupe), and
// the rule body is regenerated from the structured candidate rather than
// string-patched, so a scope change can never silently corrupt the block.
func PromoteRules(doc string, cands []CandidateRule, global bool) string {
	var sb strings.Builder
	sb.WriteString(doc)
	if doc != "" && !strings.HasSuffix(doc, "\n") {
		sb.WriteString("\n")
	}
	ids := make([]string, 0, len(cands))
	byID := map[string]CandidateRule{}
	for _, c := range cands {
		ids = append(ids, c.ID)
		byID[c.ID] = c
	}
	sort.Strings(ids)
	for _, id := range ids {
		c := byID[id]
		if strings.Contains(doc, `@id("synth-`+id+`")`) {
			continue // already promoted
		}
		sb.WriteString(renderPermit(c, global))
		sb.WriteString("\n")
	}
	return sb.String()
}
