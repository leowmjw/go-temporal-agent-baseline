package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leow/agentbaseline/internal/policy"
	_ "modernc.org/sqlite"
)

const denyPolicy = `
forbid(
    principal is Sandbox,
    action == Action::"DELETE",
    resource is Endpoint
) when { true };

forbid(
    principal is Sandbox,
    action,
    resource is Endpoint
) when { context.host == "169.254.169.254" };

permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when { context.host == "pypi.org" && principal.profile == "p1" };
`

const allowAll = `
permit(
    principal is Sandbox,
    action,
    resource is Endpoint
) when { context.tls == true };

forbid(
    principal is Sandbox,
    action == Action::"DELETE",
    resource is Endpoint
) when { true };
`

func newRuntime(t *testing.T, doc string) *PolicyRuntime {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	b, err := policy.NewBaseliner(db)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewPolicyRuntimeInline(doc, b, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	rt.BindGrant(Grant{SandboxID: "sbx-1", Profile: "p1", RunID: "r1",
		ExpiresAt: time.Now().Add(time.Hour)})
	return rt
}

func eval(rt *PolicyRuntime, method, host string) Decision {
	return rt.EvaluateAndRecord(context.Background(), EgressRequest{
		SandboxID: "sbx-1", Method: method, Host: host, Path: "/", TLS: true,
	})
}

func TestPolicyRuntime_DenyPolicy(t *testing.T) {
	rt := newRuntime(t, denyPolicy)

	if d := eval(rt, "GET", "pypi.org"); !d.Allowed || d.Mode != policy.ModePermitted {
		t.Fatalf("pypi.org GET should be permitted: %+v", d)
	}
	if d := eval(rt, "GET", "unknown.example"); d.Allowed || d.Mode != policy.ModeEnforceDeny {
		t.Fatalf("unknown host should be enforce_deny: %+v", d)
	}
	if d := eval(rt, "GET", "169.254.169.254"); d.Allowed || d.Mode != policy.ModeEnforceForbid {
		t.Fatalf("IMDS should be enforce_forbid: %+v", d)
	}
	if d := eval(rt, "DELETE", "pypi.org"); d.Allowed || d.Mode != policy.ModeEnforceForbid {
		t.Fatalf("DELETE should be enforce_forbid: %+v", d)
	}
}

func TestPolicyRuntime_BaselineWindow(t *testing.T) {
	rt := newRuntime(t, denyPolicy)
	rt.GrantBaselineWindow("p1", time.Minute)
	defer rt.RevokeBaselineWindow("p1")

	// Permitted call under an active window records baseline_allow.
	if d := eval(rt, "GET", "pypi.org"); !d.Allowed || d.Mode != policy.ModeBaselineAllow {
		t.Fatalf("expected baseline_allow, got %+v", d)
	}
	// Default-denied call rescued by window records baseline_expand.
	if d := eval(rt, "GET", "new-host.example"); !d.Allowed || d.Mode != policy.ModeBaselineExpand {
		t.Fatalf("expected baseline_expand, got %+v", d)
	}
	// Forbid still blocks inside the window.
	if d := eval(rt, "DELETE", "pypi.org"); d.Allowed || d.Mode != policy.ModeEnforceForbid {
		t.Fatalf("forbid must block in window: %+v", d)
	}
}

func TestPolicyRuntime_GrantExpiry(t *testing.T) {
	rt := newRuntime(t, allowAll)
	rt.BindGrant(Grant{SandboxID: "sbx-2", Profile: "p1", RunID: "r2",
		ExpiresAt: time.Now().Add(-time.Minute)})
	d := rt.EvaluateAndRecord(context.Background(), EgressRequest{
		SandboxID: "sbx-2", Method: "GET", Host: "pypi.org", TLS: true,
	})
	if d.Allowed {
		t.Fatal("expired grant must deny")
	}
}

// TestMITMCONNECT exercises the CONNECT -> TLS -> policy-deny path end to end.
func TestMITMCONNECT(t *testing.T) {
	ca, err := NewCertAuthority()
	if err != nil {
		t.Fatal(err)
	}
	rt := newRuntime(t, denyPolicy)
	px := NewMITMProxy(ca, rt, NewBudgetTracker(), nil, slog.Default())

	server, client := net.Pipe()
	go px.ServeConnWithID(context.Background(), server, "sbx-1")

	if _, err := fmt.Fprintf(client, "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(client)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v %v", resp, err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.RootCAPEM()) {
		t.Fatal("bad root CA pem")
	}
	tconn := tls.Client(client, &tls.Config{RootCAs: pool, ServerName: "pypi.org", NextProtos: []string{"http/1.1"}})
	if err := tconn.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tconn.Close()

	// DELETE is a hard forbid -> 403.
	if _, err := fmt.Fprintf(tconn, "DELETE /x HTTP/1.1\r\nHost: pypi.org\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	tbr := bufio.NewReader(tconn)
	tresp, err := http.ReadResponse(tbr, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tresp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", tresp.StatusCode)
	}
	if !strings.Contains(string(mustRead(t, tresp)), "forbidden") {
		t.Fatal("expected forbid reason in body")
	}
}

func mustRead(t *testing.T, r *http.Response) []byte {
	t.Helper()
	defer r.Body.Close()
	b := make([]byte, 4096)
	n, _ := r.Body.Read(b)
	return b[:n]
}

func TestMetering_SSEAndJSON(t *testing.T) {
	sse := "data: {\"choices\":[]}\n\ndata: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\n"
	u := ScanUsageBody(strings.NewReader(sse), "gpt-4o")
	if u.TokensIn != 10 || u.TokensOut != 20 {
		t.Fatalf("bad usage: %+v", u)
	}
	if u.CostMicroUSD == 0 {
		t.Fatal("expected nonzero cost")
	}

	jsonBody := `{"usage":{"input_tokens":5,"output_tokens":7}}`
	u = ScanUsageBody(strings.NewReader(jsonBody), "claude-sonnet")
	if u.TokensIn != 5 || u.TokensOut != 7 {
		t.Fatalf("bad anthropic usage: %+v", u)
	}
}

func TestBudgetTracker(t *testing.T) {
	bt := NewBudgetTracker()
	bt.SetBudget("sbx-1", Budget{TokenLimit: 100})
	if !bt.AllowRequest("sbx-1") {
		t.Fatal("should allow")
	}
	bt.AddUsage("sbx-1", UsageDelta{TokensIn: 60, TokensOut: 40})
	if bt.AllowRequest("sbx-1") {
		t.Fatal("should deny at budget limit")
	}
	if !bt.AllowRequest("unbudgeted") {
		t.Fatal("unbudgeted sandbox should pass")
	}
}
