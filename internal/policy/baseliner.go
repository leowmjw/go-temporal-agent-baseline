package policy

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
	xexpast "github.com/cedar-policy/cedar-go/x/exp/ast"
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
	ModeIdentityDeny   Mode = "identity_deny"
)

// Observation is a single recorded egress decision used for rule synthesis.
type Observation struct {
	RunID       string
	SandboxID   string
	Profile     string
	Method      string
	Host        string
	Path        string
	Query       string
	Model       string
	PackageName string
	Reason      string
	Mode        Mode
}

// CandidateRule is a synthesized permit rule promoted (or not) by an operator.
type CandidateRule struct {
	ID          string `json:"id"`
	Profile     string `json:"profile"`
	Method      string `json:"method"`
	Host        string `json:"host"`
	Path        string `json:"path,omitempty"`
	Model       string `json:"model,omitempty"`
	PackageName string `json:"package_name,omitempty"`
	Cedar       string `json:"cedar"`
	Seen        int64  `json:"seen"`
	LastSeen    string `json:"last_seen"`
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
	query        TEXT NOT NULL DEFAULT '',
	model        TEXT NOT NULL DEFAULT '',
	package_name TEXT NOT NULL DEFAULT '',
	reason       TEXT NOT NULL DEFAULT '',
	mode         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_egress_violations_profile
	ON egress_violations (profile, mode, host);
CREATE INDEX IF NOT EXISTS idx_egress_violations_ts
	ON egress_violations (ts);`

// NewBaseliner creates the egress_violations table on the given database.
func NewBaseliner(db *sql.DB) (*Baseliner, error) {
	if db == nil {
		return nil, fmt.Errorf("baseliner: nil db")
	}
	if _, err := db.Exec(violationSchema); err != nil {
		return nil, fmt.Errorf("baseliner: schema: %w", err)
	}
	// Best-effort migration for databases created before the query column existed.
	_, _ = db.Exec(`ALTER TABLE egress_violations ADD COLUMN query TEXT NOT NULL DEFAULT ''`)
	return &Baseliner{db: db}, nil
}

// formatTimestamp formats t in UTC RFC3339Nano with fixed 9-digit fractional
// seconds so lexicographical SQLite comparisons (ts >= ?) are exact.
func formatTimestamp(t time.Time) string {
	u := t.UTC()
	return fmt.Sprintf("%s.%09dZ", u.Format("2006-01-02T15:04:05"), u.Nanosecond())
}

func validProfile(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	if s[0] == '.' || s[0] == '-' || s[len(s)-1] == '.' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

func validHTTPMethod(m string) bool {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	default:
		return false
	}
}

func validHost(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	if strings.Contains(h, "..") {
		return false
	}
	if h[0] == '.' || h[0] == '-' || h[len(h)-1] == '.' || h[len(h)-1] == '-' {
		return false
	}
	if strings.Contains(h, "[") != strings.Contains(h, "]") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}
	return true
}

func isForbiddenHost(host string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return true
	}
	switch h {
	case "localhost",
		"ip6-localhost",
		"ip6-loopback",
		"127.0.0.1",
		"::1",
		"[::1]",
		"0:0:0:0:0:0:0:1",
		"[0:0:0:0:0:0:0:1]",
		"::",
		"[::]",
		"0.0.0.0",
		"169.254.169.254",
		"fd00:ec2::254",
		"100.100.100.200",
		"metadata.google.internal",
		"metadata.goog",
		"metadata.azure.internal",
		"metadata.internal",
		"host.docker.internal":
		return true
	}
	if strings.HasPrefix(h, "127.") ||
		strings.HasPrefix(h, "169.254.") ||
		strings.HasPrefix(h, "fe80:") ||
		strings.HasSuffix(h, ".localhost") {
		return true
	}
	return false
}

func isSafeModel(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	if strings.Contains(s, "..") || s[0] == '.' || s[0] == '/' || s[len(s)-1] == '.' || s[len(s)-1] == '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == ':', c == '/':
		default:
			return false
		}
	}
	return true
}

func isSafePackageName(s string) bool {
	if len(s) == 0 || len(s) > 214 {
		return false
	}
	if strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == '@', c == '/', c == '+':
		default:
			return false
		}
	}
	return true
}

func hasControlOrNonPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// Record normalizes, strictly validates, and persists one egress observation.
func (b *Baseliner) Record(ctx context.Context, o Observation) error {
	o.Host = strings.ToLower(strings.TrimSuffix(o.Host, "."))
	o.Method = strings.ToUpper(o.Method)

	if !validProfile(o.Profile) {
		return fmt.Errorf("baseliner: unsafe profile %q", o.Profile)
	}
	if !validHTTPMethod(o.Method) {
		return fmt.Errorf("baseliner: invalid HTTP method %q", o.Method)
	}
	if !validHost(o.Host) {
		return fmt.Errorf("baseliner: unsafe host %q", o.Host)
	}
	if isForbiddenHost(o.Host) {
		return fmt.Errorf("baseliner: forbidden host %q", o.Host)
	}
	if o.Model != "" && !isSafeModel(o.Model) {
		return fmt.Errorf("baseliner: unsafe model %q", o.Model)
	}
	if o.PackageName != "" && !isSafePackageName(o.PackageName) {
		return fmt.Errorf("baseliner: unsafe package_name %q", o.PackageName)
	}
	if len(o.Path) > 2048 || hasControlOrNonPrintable(o.Path) {
		return fmt.Errorf("baseliner: unsafe path")
	}
	if len(o.Query) > 2048 || hasControlOrNonPrintable(o.Query) {
		return fmt.Errorf("baseliner: unsafe query")
	}
	if len(o.Reason) > 512 || hasControlOrNonPrintable(o.Reason) {
		return fmt.Errorf("baseliner: unsafe reason")
	}
	if len(o.RunID) > 128 || hasControlOrNonPrintable(o.RunID) {
		return fmt.Errorf("baseliner: unsafe run_id")
	}
	if len(o.SandboxID) > 128 || hasControlOrNonPrintable(o.SandboxID) {
		return fmt.Errorf("baseliner: unsafe sandbox_id")
	}

	_, err := b.db.ExecContext(ctx, `
INSERT INTO egress_violations (ts, run_id, sandbox_id, profile, method, host,
	path, query, model, package_name, reason, mode)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		formatTimestamp(time.Now()), o.RunID, o.SandboxID,
		o.Profile, o.Method, o.Host, o.Path, o.Query, o.Model, o.PackageName,
		o.Reason, string(o.Mode))
	return err
}

func candidateID(c CandidateRule) string {
	key := c.Profile + "|" + c.Method + "|" + c.Host + "|" + c.Path + "|" + c.Model + "|" + c.PackageName
	sum := sha1.Sum([]byte(key))
	return hex.EncodeToString(sum[:8])
}

// Candidates groups recorded observations for a profile into candidate rules.
// Modes eligible for promotion are baseline_allow, baseline_expand and
// permitted calls observed under discovery.
func (b *Baseliner) Candidates(ctx context.Context, profile string) ([]CandidateRule, error) {
	return b.queryCandidates(ctx, profile, nil)
}

// CandidatesSince is like Candidates, restricted to observations with ts >= since
// (compared lexicographically in fixed-width 9-digit RFC3339Nano UTC format).
func (b *Baseliner) CandidatesSince(ctx context.Context, profile string, since time.Time) ([]CandidateRule, error) {
	return b.queryCandidates(ctx, profile, &since)
}

func (b *Baseliner) queryCandidates(ctx context.Context, profile string, since *time.Time) ([]CandidateRule, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if since == nil {
		rows, err = b.db.QueryContext(ctx, `
SELECT profile, method, host,
       COALESCE(model, ''),
       COALESCE(package_name, ''),
       COALESCE(MAX(path), ''),
       COUNT(*),
       MAX(ts)
FROM egress_violations
WHERE (profile = ? OR ? = '*')
  AND mode IN (?, ?, ?)
GROUP BY profile, method, host, COALESCE(model, ''), COALESCE(package_name, '')
ORDER BY host, method, model, package_name`,
			profile, profile, string(ModeBaselineAllow), string(ModeBaselineExpand), string(ModePermitted))
	} else {
		rows, err = b.db.QueryContext(ctx, `
SELECT profile, method, host,
       COALESCE(model, ''),
       COALESCE(package_name, ''),
       COALESCE(MAX(path), ''),
       COUNT(*),
       MAX(ts)
FROM egress_violations
WHERE (profile = ? OR ? = '*')
  AND mode IN (?, ?, ?)
  AND ts >= ?
GROUP BY profile, method, host, COALESCE(model, ''), COALESCE(package_name, '')
ORDER BY host, method, model, package_name`,
			profile, profile, string(ModeBaselineAllow), string(ModeBaselineExpand), string(ModePermitted),
			formatTimestamp(*since))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CandidateRule
	for rows.Next() {
		var (
			c       CandidateRule
			rawPath string
		)
		if err := rows.Scan(&c.Profile, &c.Method, &c.Host, &c.Model, &c.PackageName, &rawPath, &c.Seen, &c.LastSeen); err != nil {
			return nil, err
		}
		c.Method = strings.ToUpper(c.Method)
		c.Host = strings.ToLower(strings.TrimSuffix(c.Host, "."))
		if !validProfile(c.Profile) || !validHTTPMethod(c.Method) || !validHost(c.Host) || isForbiddenHost(c.Host) {
			continue
		}
		if c.Model != "" && !isSafeModel(c.Model) {
			continue
		}
		if c.PackageName != "" && !isSafePackageName(c.PackageName) {
			continue
		}
		if shouldConstrainPath(c.Host, rawPath) {
			c.Path = rawPath
		} else {
			c.Path = ""
		}
		c.ID = candidateID(c)
		c.Cedar = synthesizePermit(c)
		if err := validateCedarPolicyDoc("cand-"+c.ID+".cedar", c.Cedar); err != nil {
			return nil, fmt.Errorf("baseliner: synthesized invalid rule for %s %s: %w", c.Method, c.Host, err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SynthesizeCedar renders all candidate rules for a profile as a Cedar
// policy document, then validates it strictly against SandboxSchema.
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
	doc := sb.String()
	if err := validateCedarPolicyDoc("synth.cedar", doc); err != nil {
		return "", fmt.Errorf("baseliner: synthesized document failed strict validation: %w", err)
	}
	return doc, nil
}

func validateCedarPolicyDoc(name, doc string) error {
	ps, err := cedar.NewPolicySetFromBytes(name, []byte(doc))
	if err != nil {
		return fmt.Errorf("parse cedar: %w", err)
	}
	if err := ValidatePolicySet(ps); err != nil {
		return err
	}
	return nil
}

var versionedAPIPathRe = regexp.MustCompile(`^/v[0-9]+(/[a-z][a-z0-9_-]*)+$`)

func isSafeFixedPath(path string) bool {
	if len(path) < 2 || len(path) > 128 || !strings.HasPrefix(path, "/") {
		return false
	}
	if strings.Contains(path, "..") || strings.Contains(path, "//") {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '/', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func isDynamicRegistryHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	switch h {
	case "pypi.org",
		"files.pythonhosted.org",
		"registry.npmjs.org",
		"proxy.golang.org",
		"sum.golang.org",
		"github.com",
		"api.github.com",
		"objects.githubusercontent.com":
		return true
	default:
		return false
	}
}

func isSpecificAPIPath(path string) bool {
	switch path {
	case "/v1/chat/completions",
		"/v1/responses",
		"/v1/messages",
		"/v1/messages/count_tokens",
		"/v1/completions",
		"/v1/embeddings",
		"/v1/models":
		return true
	}
	return versionedAPIPathRe.MatchString(path)
}

// shouldConstrainPath reports whether path is a clean fixed API path worth
// pinning in a synthesized Cedar rule, versus a dynamic/per-item registry or
// tarball path that should remain unconstrained.
func shouldConstrainPath(host, path string) bool {
	if !isSafeFixedPath(path) {
		return false
	}
	if isDynamicRegistryHost(host) {
		return false
	}
	return isSpecificAPIPath(path)
}

// cedarEscape escapes a value embedded in a double-quoted Cedar literal.
func cedarEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return s
}

// synthesizePermit renders one candidate as a strictly schema-valid permit block.
func synthesizePermit(c CandidateRule) string {
	return renderPermit(c, false)
}

// renderPermit renders a candidate as a permit block with the requested
// principal scope (profile-scoped or fleet-wide SandboxGroup::"all-workers").
func renderPermit(c CandidateRule, global bool) string {
	method := strings.ToUpper(c.Method)
	host := strings.ToLower(strings.TrimSuffix(c.Host, "."))

	var principal string
	var conds []string
	if global {
		principal = `principal in SandboxGroup::"all-workers",`
		conds = append(conds,
			`    context.tls == true`,
			fmt.Sprintf(`    context.host == "%s"`, cedarEscape(host)),
		)
	} else {
		principal = `principal is Sandbox,`
		conds = append(conds,
			fmt.Sprintf(`    principal.profile == "%s"`, cedarEscape(c.Profile)),
			`    context.tls == true`,
			fmt.Sprintf(`    context.host == "%s"`, cedarEscape(host)),
		)
	}
	if shouldConstrainPath(host, c.Path) {
		conds = append(conds, fmt.Sprintf(`    context.path == "%s"`, cedarEscape(c.Path)))
	}
	if c.Model != "" && isSafeModel(c.Model) {
		conds = append(conds,
			`    context has model`,
			fmt.Sprintf(`    context.model == "%s"`, cedarEscape(c.Model)),
		)
	}
	if c.PackageName != "" && isSafePackageName(c.PackageName) {
		conds = append(conds,
			`    context has package_name`,
			fmt.Sprintf(`    context.package_name == "%s"`, cedarEscape(c.PackageName)),
		)
	}
	cond := strings.Join(conds, " &&\n")
	return fmt.Sprintf(`@id("synth-%s")
permit(
    %s
    action == Action::"%s",
    resource is Endpoint
) when {
%s
};
`, c.ID, principal, cedarEscape(method), cond)
}

// --- AST inspection for PromoteRules deduplication -------------------------

type existingPermit struct {
	globalPrincipal bool
	profiles        map[string]bool
	allMethods      bool
	methods         map[string]bool
	allHosts        bool
	hosts           map[string]bool
	paths           map[string]bool
	models          map[string]bool
	packageNames    map[string]bool
}

type existingPolicyInfo struct {
	ids     map[string]bool
	permits []existingPermit
}

func (ep existingPermit) covers(c CandidateRule, global bool) bool {
	// Principal scope check.
	if global {
		if !ep.globalPrincipal {
			return false
		}
	} else {
		if !ep.globalPrincipal && !ep.profiles[c.Profile] {
			return false
		}
	}

	// Action / method check.
	if !ep.allMethods && !ep.methods[c.Method] {
		return false
	}

	// Host check.
	if !ep.allHosts && !ep.hosts[c.Host] {
		return false
	}

	// Path check.
	candPath := ""
	if shouldConstrainPath(c.Host, c.Path) {
		candPath = c.Path
	}
	if candPath != "" {
		if len(ep.paths) > 0 && !ep.paths[candPath] {
			return false
		}
	} else if len(ep.paths) > 0 {
		return false
	}

	// Model check.
	if c.Model != "" && isSafeModel(c.Model) {
		if len(ep.models) > 0 && !ep.models[c.Model] {
			return false
		}
	} else if len(ep.models) > 0 {
		return false
	}

	// PackageName check.
	if c.PackageName != "" && isSafePackageName(c.PackageName) {
		if len(ep.packageNames) > 0 && !ep.packageNames[c.PackageName] {
			return false
		}
	} else if len(ep.packageNames) > 0 {
		return false
	}

	return true
}

func isASTVar(n xexpast.IsNode, name types.String) bool {
	v, ok := n.(xexpast.NodeTypeVariable)
	return ok && v.Name == name
}

func isASTAttrAccess(n xexpast.IsNode, varName, attrName types.String) bool {
	acc, ok := n.(xexpast.NodeTypeAccess)
	return ok && acc.Value == attrName && isASTVar(acc.Arg, varName)
}

func collectStringValues(n xexpast.IsNode, dst map[string]bool) {
	switch node := n.(type) {
	case xexpast.NodeValue:
		if s, ok := node.Value.(types.String); ok {
			dst[string(s)] = true
		}
	case xexpast.NodeTypeSet:
		for _, elem := range node.Elements {
			collectStringValues(elem, dst)
		}
	case xexpast.NodeTypeOr:
		collectStringValues(node.Left, dst)
		collectStringValues(node.Right, dst)
	}
}

func collectEqStrings(n xexpast.IsNode, targetVar, attrName types.String, dst map[string]bool) {
	switch node := n.(type) {
	case xexpast.NodeTypeAnd:
		collectEqStrings(node.Left, targetVar, attrName, dst)
		collectEqStrings(node.Right, targetVar, attrName, dst)
	case xexpast.NodeTypeOr:
		collectEqStrings(node.Left, targetVar, attrName, dst)
		collectEqStrings(node.Right, targetVar, attrName, dst)
	case xexpast.NodeTypeEquals:
		if isASTAttrAccess(node.Left, targetVar, attrName) {
			collectStringValues(node.Right, dst)
		} else if isASTAttrAccess(node.Right, targetVar, attrName) {
			collectStringValues(node.Left, dst)
		}
	case xexpast.NodeTypeIn:
		if isASTAttrAccess(node.Left, targetVar, attrName) {
			collectStringValues(node.Right, dst)
		}
	case xexpast.NodeTypeContains:
		if isASTAttrAccess(node.Right, targetVar, attrName) {
			collectStringValues(node.Left, dst)
		}
	}
}

func inspectPolicySet(ps *cedar.PolicySet) existingPolicyInfo {
	info := existingPolicyInfo{
		ids: map[string]bool{},
	}
	for _, pol := range ps.All() {
		for k, v := range pol.Annotations() {
			if string(k) == "id" {
				info.ids[string(v)] = true
			}
		}
		if pol.Effect() != cedar.Permit {
			continue
		}
		astPol := (*xexpast.Policy)(pol.AST())
		ep := existingPermit{
			profiles:     map[string]bool{},
			methods:      map[string]bool{},
			hosts:        map[string]bool{},
			paths:        map[string]bool{},
			models:       map[string]bool{},
			packageNames: map[string]bool{},
		}

		switch p := astPol.Principal.(type) {
		case xexpast.ScopeTypeIn:
			if p.Entity == types.NewEntityUID("SandboxGroup", "all-workers") {
				ep.globalPrincipal = true
			}
		case xexpast.ScopeTypeIs, xexpast.ScopeTypeAll:
			// May be global unless narrowed by principal.profile in conditions.
			ep.globalPrincipal = true
		}

		switch a := astPol.Action.(type) {
		case xexpast.ScopeTypeAll:
			ep.allMethods = true
		case xexpast.ScopeTypeEq:
			if a.Entity.Type == "Action" {
				ep.methods[strings.ToUpper(string(a.Entity.ID))] = true
			}
		case xexpast.ScopeTypeInSet:
			for _, ent := range a.Entities {
				if ent.Type == "Action" {
					ep.methods[strings.ToUpper(string(ent.ID))] = true
				}
			}
		}

		for _, cond := range astPol.Conditions {
			if !cond.Condition {
				continue // unless condition
			}
			collectEqStrings(cond.Body, "principal", "profile", ep.profiles)
			collectEqStrings(cond.Body, "context", "host", ep.hosts)
			collectEqStrings(cond.Body, "context", "path", ep.paths)
			collectEqStrings(cond.Body, "context", "model", ep.models)
			collectEqStrings(cond.Body, "context", "package_name", ep.packageNames)
		}

		if len(ep.profiles) > 0 {
			ep.globalPrincipal = false
		}
		info.permits = append(info.permits, ep)
	}
	return info
}

func renderRequiredGuardrails(existingIDs map[string]bool) string {
	blocks := []struct {
		id   string
		body string
	}{
		{
			id: "forbid-imds",
			body: `forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "169.254.169.254" ||
    context.host == "169.254.169.254." ||
    context.host == "fd00:ec2::254" ||
    context.host == "100.100.100.200" ||
    context.host == "0.0.0.0"
};`,
		},
		{
			id: "forbid-cloud-metadata",
			body: `forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "metadata.google.internal" ||
    context.host == "metadata.goog" ||
    context.host == "metadata.azure.internal"
};`,
		},
		{
			id: "forbid-loopback-temporal",
			body: `forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when {
    context.host == "localhost" ||
    context.host == "localhost." ||
    context.host == "127.0.0.1" ||
    context.host == "::1" ||
    context.host == "[::1]"
};`,
		},
		{
			id: "forbid-delete",
			body: `forbid(
    principal is Sandbox,
    action == Action::"DELETE",
    resource is Endpoint
);`,
		},
	}

	var sb strings.Builder
	sb.WriteString("// --- Hard guardrails (enforced) ---\n")
	for _, blk := range blocks {
		id := blk.id
		if existingIDs[id] {
			id = blk.id + "-required"
		}
		fmt.Fprintf(&sb, "@id(\"%s\")\n%s\n\n", id, blk.body)
	}
	return strings.TrimRight(sb.String(), "\n") + "\n"
}

// PromoteRules appends the selected candidate rules to a Cedar policy
// document. Existing rules and forbid guardrails in doc are preserved. Rules
// are deduplicated by @id("synth-<id>") as well as against any existing
// identical permit rule. If doc lacks mandatory forbid guardrails, default hard
// guardrails are re-injected so the promoted document passes
// ValidatePromotedDocument.
func PromoteRules(doc string, cands []CandidateRule, global bool) string {
	var sb strings.Builder
	sb.WriteString(doc)
	if doc != "" && !strings.HasSuffix(doc, "\n") {
		sb.WriteString("\n")
	}

	info := existingPolicyInfo{ids: map[string]bool{}}
	if strings.TrimSpace(doc) != "" {
		if ps, err := cedar.NewPolicySetFromBytes("existing.cedar", []byte(doc)); err == nil {
			info = inspectPolicySet(ps)
		} else {
			// Fallback ID scan if existing doc does not yet parse cleanly.
			for _, c := range cands {
				if c.ID != "" && strings.Contains(doc, `@id("synth-`+c.ID+`")`) {
					info.ids["synth-"+c.ID] = true
				}
			}
		}
	}

	ordered := slices.Clone(cands)
	slices.SortFunc(ordered, func(a, b CandidateRule) int {
		if a.ID != b.ID {
			return strings.Compare(a.ID, b.ID)
		}
		if a.Profile != b.Profile {
			return strings.Compare(a.Profile, b.Profile)
		}
		if a.Method != b.Method {
			return strings.Compare(a.Method, b.Method)
		}
		return strings.Compare(a.Host, b.Host)
	})

	for _, raw := range ordered {
		c := raw
		c.Method = strings.ToUpper(c.Method)
		c.Host = strings.ToLower(strings.TrimSuffix(c.Host, "."))

		if !validHTTPMethod(c.Method) || !validHost(c.Host) || isForbiddenHost(c.Host) {
			continue
		}
		if !global && !validProfile(c.Profile) {
			continue
		}
		if c.Model != "" && !isSafeModel(c.Model) {
			continue
		}
		if c.PackageName != "" && !isSafePackageName(c.PackageName) {
			continue
		}
		if c.ID == "" {
			c.ID = candidateID(c)
		}

		polID := "synth-" + c.ID
		if info.ids[polID] || strings.Contains(doc, `@id("`+polID+`")`) {
			continue // already promoted by @id
		}

		candPath := ""
		if shouldConstrainPath(c.Host, c.Path) {
			candPath = c.Path
		}

		// Check against existing permits and permits added earlier in this call.
		covered := false
		for _, ep := range info.permits {
			if ep.covers(c, global) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}

		block := renderPermit(c, global)
		if err := validateCedarPolicyDoc("promote-"+c.ID+".cedar", block); err != nil {
			continue
		}
		sb.WriteString(block)
		sb.WriteString("\n")

		info.ids[polID] = true
		ep := existingPermit{
			globalPrincipal: global,
			profiles:        map[string]bool{},
			methods:         map[string]bool{c.Method: true},
			hosts:           map[string]bool{c.Host: true},
			paths:           map[string]bool{},
			models:          map[string]bool{},
			packageNames:    map[string]bool{},
		}
		if !global {
			ep.profiles[c.Profile] = true
		}
		if candPath != "" {
			ep.paths[candPath] = true
		}
		if c.Model != "" && isSafeModel(c.Model) {
			ep.models[c.Model] = true
		}
		if c.PackageName != "" && isSafePackageName(c.PackageName) {
			ep.packageNames[c.PackageName] = true
		}
		info.permits = append(info.permits, ep)
	}

	out := sb.String()
	// Ensure mandatory hard forbid guardrails are present so promoted documents
	// always pass ValidatePromotedDocument (including when doc was empty).
	if ps, err := cedar.NewPolicySetFromBytes("promoted.cedar", []byte(out)); err == nil {
		if HasRequiredGuardrails(ps) != nil {
			if out != "" && !strings.HasSuffix(out, "\n") {
				out += "\n"
			}
			out += renderRequiredGuardrails(info.ids)
		}
	}
	return out
}
