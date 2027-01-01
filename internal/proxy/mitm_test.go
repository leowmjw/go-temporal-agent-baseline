package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/policy"
	"github.com/leow/agentbaseline/internal/state"
	"github.com/leow/agentbaseline/internal/telemetry"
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

permit(
    principal is Sandbox,
    action == Action::"POST",
    resource is Endpoint
) when { context.host == "api.openai.com" && principal.profile == "p1" };

permit(
    principal is Sandbox,
    action == Action::"POST",
    resource is Endpoint
) when { context.host == "api.anthropic.com" && principal.profile == "p1" };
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

const fullGuardrailPolicy = `
permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when { context.host == "pypi.org" && principal.profile == "p1" };
` + policy.DefaultHardGuardrails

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

func evalReq(rt *PolicyRuntime, method, host string) Decision {
	return rt.EvaluateAndRecord(context.Background(), EgressRequest{
		SandboxID: "sbx-1", Method: method, Host: host, Path: "/", TLS: true,
	})
}

func TestPolicyRuntime_DenyPolicy(t *testing.T) {
	rt := newRuntime(t, denyPolicy)

	if d := evalReq(rt, "GET", "pypi.org"); !d.Allowed || d.Mode != policy.ModePermitted {
		t.Fatalf("pypi.org GET should be permitted: %+v", d)
	}
	if d := evalReq(rt, "GET", "unknown.example"); d.Allowed || d.Mode != policy.ModeEnforceDeny {
		t.Fatalf("unknown host should be enforce_deny: %+v", d)
	}
	if d := evalReq(rt, "GET", "169.254.169.254"); d.Allowed || d.Mode != policy.ModeEnforceForbid {
		t.Fatalf("IMDS should be enforce_forbid: %+v", d)
	}
	// Defense in depth SSRF blocking before Cedar.
	for _, blocked := range []string{"127.0.0.1", "localhost", "169.254.169.254.", "metadata.google.internal"} {
		if d := evalReq(rt, "GET", blocked); d.Allowed || d.Mode != policy.ModeEnforceForbid {
			t.Fatalf("blocked host %q must be enforce_forbid: %+v", blocked, d)
		}
	}
	if d := evalReq(rt, "DELETE", "pypi.org"); d.Allowed || d.Mode != policy.ModeEnforceForbid {
		t.Fatalf("DELETE should be enforce_forbid: %+v", d)
	}
}

func TestPolicyRuntime_BaselineWindowAndWildcard(t *testing.T) {
	rt := newRuntime(t, denyPolicy)
	exp := rt.GrantBaselineWindow("p1", time.Minute)
	if !time.Now().Before(exp) {
		t.Fatalf("expected future expiry, got %v", exp)
	}
	defer rt.RevokeBaselineWindow("p1")

	// Permitted call under an active window records baseline_allow.
	if d := evalReq(rt, "GET", "pypi.org"); !d.Allowed || d.Mode != policy.ModeBaselineAllow {
		t.Fatalf("expected baseline_allow, got %+v", d)
	}
	// Default-denied call rescued by window records baseline_expand.
	if d := evalReq(rt, "GET", "new-host.example"); !d.Allowed || d.Mode != policy.ModeBaselineExpand {
		t.Fatalf("expected baseline_expand, got %+v", d)
	}
	// Forbid still blocks inside the window.
	if d := evalReq(rt, "DELETE", "pypi.org"); d.Allowed || d.Mode != policy.ModeEnforceForbid {
		t.Fatalf("forbid must block in window: %+v", d)
	}
	// Blocked SSRF hosts must STILL block inside the window!
	if d := evalReq(rt, "GET", "127.0.0.1"); d.Allowed || d.Mode != policy.ModeEnforceForbid {
		t.Fatalf("127.0.0.1 must block in window: %+v", d)
	}

	// Wildcard "*" must be rejected unless allowWildcard == true.
	rt2 := newRuntime(t, denyPolicy)
	if wildExp := rt2.GrantBaselineWindow("*", time.Minute); !wildExp.IsZero() {
		t.Fatalf("GrantBaselineWindow('*', ...) must be rejected, got %v", wildExp)
	}
	if d := evalReq(rt2, "GET", "new-host.example"); d.Allowed {
		t.Fatalf("rejected wildcard window must not allow egress: %+v", d)
	}
	if wildExp := rt2.GrantBaselineWindowWithLease("*", "wild-1", "admin", time.Minute, true); wildExp.IsZero() {
		t.Fatal("explicit allowWildcard=true should succeed")
	}
	if d := evalReq(rt2, "GET", "new-host.example"); !d.Allowed || d.Mode != policy.ModeBaselineExpand {
		t.Fatalf("explicit wildcard window should allow baseline_expand: %+v", d)
	}

	// TTL capped at 2h.
	capped := rt2.GrantBaselineWindowWithLease("p1", "long", "admin", 24*time.Hour, false)
	if until := time.Until(capped); until > maxBaselineWindowTTL+time.Minute {
		t.Fatalf("expected TTL capped at 2h, got %v", until)
	}
}

func TestPolicyRuntime_ConcurrentLeasesAndRevokeLease(t *testing.T) {
	rt := newRuntime(t, denyPolicy)
	rt.GrantBaselineWindowWithLease("p1", "lease-a", "alice", time.Minute, false)
	rt.GrantBaselineWindowWithLease("p1", "lease-b", "bob", time.Minute, false)

	// Revoking lease-a must NOT clobber lease-b.
	rt.RevokeBaselineWindowLease("p1", "lease-a")
	if d := evalReq(rt, "GET", "new-host.example"); !d.Allowed || d.Mode != policy.ModeBaselineExpand {
		t.Fatalf("lease-b should remain active after revoking lease-a: %+v", d)
	}

	// Revoking lease-b closes the window.
	rt.RevokeBaselineWindowLease("p1", "lease-b")
	if d := evalReq(rt, "GET", "new-host.example"); d.Allowed || d.Mode != policy.ModeEnforceDeny {
		t.Fatalf("expected enforce_deny after revoking all leases: %+v", d)
	}
}

func TestPolicyRuntime_CedarEvalErrorFailsClosedEvenInBaselineWindow(t *testing.T) {
	// Valid Cedar syntax & strict schema, but triggers a Cedar runtime evaluation error
	// (int64 overflow) during cedar.Authorize.
	errPolicy := `
permit(
    principal is Sandbox,
    action == Action::"GET",
    resource is Endpoint
) when { principal.profile == "p1" && (9223372036854775807 + 1) > 0 };
` + policy.DefaultHardGuardrails

	rt := newRuntime(t, errPolicy)
	// Open an active baseline window on p1 — MUST STILL FAIL CLOSED on diag.Errors!
	rt.GrantBaselineWindowWithLease("p1", "win-1", "admin", time.Minute, false)
	defer rt.RevokeBaselineWindow("p1")

	d := evalReq(rt, "GET", "pypi.org")
	if d.Allowed {
		t.Fatalf("Cedar evaluation error MUST fail closed even in baseline window: %+v", d)
	}
	if d.Mode != policy.ModeEnforceDeny {
		t.Fatalf("expected ModeEnforceDeny on policy evaluation error, got %+v", d)
	}
	if !strings.Contains(d.Reason, "policy evaluation error") {
		t.Fatalf("expected 'policy evaluation error' in reason, got %q", d.Reason)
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

func TestPolicyRuntime_ApplyAndReloadPathTraversalAndStrictGuardrails(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "egress.cedar")
	otherPath := filepath.Join(dir, "other.cedar")
	if err := os.WriteFile(goodPath, []byte(fullGuardrailPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherPath, []byte(fullGuardrailPolicy), 0o644); err != nil {
		t.Fatal(err)
	}

	rt, err := NewPolicyRuntime(goodPath, nil, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	cands := []policy.CandidateRule{
		{ID: "abc12345", Profile: "p1", Method: "GET", Host: "example.org"},
	}

	// Path traversal / arbitrary path must be rejected!
	if err := rt.ApplyAndReload(otherPath, cands, false); err == nil || !strings.Contains(err.Error(), "policy path not allowed") {
		t.Fatalf("expected 'policy path not allowed', got: %v", err)
	}
	if err := rt.ApplyAndReload(filepath.Join(dir, "..", "evil.cedar"), cands, false); err == nil || !strings.Contains(err.Error(), "policy path not allowed") {
		t.Fatalf("expected 'policy path not allowed' for traversal, got: %v", err)
	}

	// Unauthorized global promotion must be rejected.
	if err := rt.ApplyAndReloadWithGuard(goodPath, cands, true, false); err == nil {
		t.Fatal("expected unauthorized global promotion to fail")
	}

	// Authorized ApplyAndReloadWithGuard to allowed path must succeed and atomically update file.
	if err := rt.ApplyAndReloadWithGuard(goodPath, cands, false, false); err != nil {
		t.Fatalf("ApplyAndReloadWithGuard failed: %v", err)
	}
	updated, err := os.ReadFile(goodPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "example.org") {
		t.Fatalf("expected promoted rule in policy file, got:\n%s", string(updated))
	}

	// Reload must REJECT a policy missing hard forbid guardrails!
	weakPath := filepath.Join(dir, "weak.cedar")
	if err := os.WriteFile(weakPath, []byte(allowAll), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rt.Reload(weakPath); err == nil {
		t.Fatal("Reload must reject policy missing mandatory forbid guardrails")
	}

	// Reload must ACCEPT a policy containing mandatory forbid guardrails.
	if err := rt.Reload(goodPath); err != nil {
		t.Fatalf("Reload valid policy failed: %v", err)
	}
}

func TestPolicyRuntime_WideLogAndLedgerFailureFallback(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "audit.db")
	ledger, err := audit.Open(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	rt, err := NewPolicyRuntimeInline(denyPolicy, nil, ledger, logger)
	if err != nil {
		t.Fatal(err)
	}
	rt.BindGrant(Grant{SandboxID: "sbx-1", Profile: "p1", RunID: "r1", ExpiresAt: time.Now().Add(time.Hour)})

	otel.SetTextMapPropagator(propagation.TraceContext{})
	wantTraceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	wantSpanID := "00f067aa0ba902b7"
	ctx := telemetry.ExtractTraceParent(context.Background(), "00-"+wantTraceID+"-"+wantSpanID+"-01")

	d := rt.EvaluateAndRecord(ctx, EgressRequest{
		SandboxID: "sbx-1",
		Method:    "GET",
		Host:      "pypi.org",
		Path:      "/pypi/pkg?api_key=supersecret123&ok=1",
		RawQuery:  "api_key=supersecret123&ok=1",
		TLS:       true,
	})
	if !d.Allowed || d.AuditSeq != 1 || d.AuditHash == "" {
		t.Fatalf("expected audited decision with seq=1 and hash, got %+v", d)
	}

	// Verify structured wide log fields & URL redaction.
	logStr := logBuf.String()
	if strings.Contains(logStr, "supersecret123") {
		t.Fatalf("secret in URL path/query leaked into slog: %s", logStr)
	}
	var entry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entry); err != nil {
		t.Fatalf("invalid slog JSON: %v (%s)", err, logStr)
	}
	if entry["trace_id"] != wantTraceID || entry["span_id"] != wantSpanID {
		t.Fatalf("expected trace_id/span_id in wide event, got %+v", entry)
	}
	if entry["boundary"] != audit.BoundaryNetwork || entry["audit.seq"] != float64(1) {
		t.Fatalf("missing boundary/audit.seq in wide event: %+v", entry)
	}

	// Verify audit ledger stored trace_id/span_id and redacted path.
	var gotTrace, gotSpan, gotPath string
	if err := ledger.DB().QueryRow(`SELECT trace_id, span_id, path FROM audit_log WHERE seq = 1`).Scan(&gotTrace, &gotSpan, &gotPath); err != nil {
		t.Fatal(err)
	}
	if gotTrace != wantTraceID || gotSpan != wantSpanID {
		t.Fatalf("audit record trace=%q span=%q, want %q/%q", gotTrace, gotSpan, wantTraceID, wantSpanID)
	}
	if strings.Contains(gotPath, "supersecret123") {
		t.Fatalf("secret leaked in audit path: %q", gotPath)
	}

	// Close ledger to force Ledger.Append failure — slog wide event MUST STILL emit!
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	logBuf.Reset()
	d2 := rt.EvaluateAndRecord(ctx, EgressRequest{
		SandboxID: "sbx-1", Method: "GET", Host: "pypi.org", Path: "/simple", TLS: true,
	})
	if !d2.Allowed || d2.AuditSeq != 0 {
		t.Fatalf("expected allowed decision with AuditSeq=0 on ledger failure, got %+v", d2)
	}
	if logBuf.Len() == 0 {
		t.Fatal("wide structured slog event must STILL emit when Ledger.Append fails")
	}
	var entry2 map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entry2); err != nil {
		t.Fatalf("invalid slog JSON on ledger failure: %v", err)
	}
	if entry2["error"] == nil || entry2["boundary"] != audit.BoundaryNetwork {
		t.Fatalf("expected error and boundary attrs on ledger failure wide event: %+v", entry2)
	}
}

func TestPolicyRuntime_StateStorePersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st1, err := state.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	rt1, err := NewPolicyRuntimeInline(denyPolicy, nil, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	rt1.SetStateStore(st1)
	rt1.BindGrant(Grant{SandboxID: "sbx-persist", Profile: "p1", RunID: "run-p", ExpiresAt: time.Now().Add(time.Hour)})
	rt1.GrantBaselineWindowWithLease("p1", "lease-1", "alice", time.Hour, false)
	rt1.GrantBaselineWindowWithLease("p1", "lease-2", "bob", time.Hour, false)
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen store on fresh runtime: grant and baseline leases must be restored!
	st2, err := state.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	rt2, err := NewPolicyRuntimeInline(denyPolicy, nil, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	rt2.SetStateStore(st2)

	d := rt2.EvaluateAndRecord(context.Background(), EgressRequest{
		SandboxID: "sbx-persist", Method: "GET", Host: "restored.example", Path: "/", TLS: true,
	})
	if !d.Allowed || d.Mode != policy.ModeBaselineExpand {
		t.Fatalf("expected restored grant & baseline window to allow, got %+v", d)
	}

	// Revoke only lease-1 and reopen again — lease-2 must still survive!
	rt2.RevokeBaselineWindowLease("p1", "lease-1")
	st2.Close()

	st3, err := state.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	rt3, err := NewPolicyRuntimeInline(denyPolicy, nil, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	rt3.SetStateStore(st3)
	d2 := rt3.EvaluateAndRecord(context.Background(), EgressRequest{
		SandboxID: "sbx-persist", Method: "GET", Host: "restored.example", Path: "/", TLS: true,
	})
	if !d2.Allowed || d2.Mode != policy.ModeBaselineExpand {
		t.Fatalf("lease-2 should survive reopen after revoking lease-1: %+v", d2)
	}
}

func serveOneTCP(t *testing.T, px *MITMProxy, sandboxID string) (net.Conn, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvConn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = ln.Close()
		px.ServeConnWithID(context.Background(), srvConn, sandboxID)
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	return client, func() {
		_ = client.Close()
		<-done
	}
}

func TestMITMCONNECT(t *testing.T) {
	ca, err := NewCertAuthority()
	if err != nil {
		t.Fatal(err)
	}
	rt := newRuntime(t, denyPolicy)
	px := NewMITMProxy(ca, rt, NewBudgetTracker(), nil, slog.Default())

	client, cleanup := serveOneTCP(t, px, "sbx-1")
	defer cleanup()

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

func TestMITMCONNECT_RejectsEmptySandboxAndInvalidTargetsBefore200OrLeafMint(t *testing.T) {
	ca, err := NewCertAuthority()
	if err != nil {
		t.Fatal(err)
	}
	rt := newRuntime(t, denyPolicy)
	px := NewMITMProxy(ca, rt, NewBudgetTracker(), nil, slog.Default())

	cases := []struct {
		name      string
		sandboxID string
		rawReq    string
	}{
		{"empty sandbox ID", "", "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n"},
		{"temporal port 7233", "sbx-1", "CONNECT 127.0.0.1:7233 HTTP/1.1\r\nHost: 127.0.0.1:7233\r\n\r\n"},
		{"non-443 port 8443", "sbx-1", "CONNECT pypi.org:8443 HTTP/1.1\r\nHost: pypi.org:8443\r\n\r\n"},
		{"IMDS 443", "sbx-1", "CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n"},
		{"localhost 443", "sbx-1", "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"},
		{"decimal IMDS 443", "sbx-1", "CONNECT 2852039166:443 HTTP/1.1\r\nHost: 2852039166:443\r\n\r\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			go px.ServeConnWithID(context.Background(), server, tc.sandboxID)
			_, _ = io.WriteString(client, tc.rawReq)
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			br := bufio.NewReader(client)
			resp, err := http.ReadResponse(br, nil)
			_ = client.Close()
			if err == nil && resp.StatusCode == http.StatusOK {
				t.Fatalf("CONNECT must NOT return 200 Connection Established")
			}
			if got := ca.LeafCacheLen(); got != 0 {
				t.Fatalf("rejected CONNECT must NOT mint leaf certs, LeafCacheLen=%d", got)
			}
		})
	}
}

func mustRead(t *testing.T, r *http.Response) []byte {
	t.Helper()
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return b
}

func TestCredentialBroker_SwapFailClosedAndScope(t *testing.T) {
	broker := NewCredentialBroker()
	broker.BindScoped("sbx-1", "api.openai.com",
		[]string{"POST"}, []string{"/v1/chat/completions"},
		SecretBinding{
			Header:     "Authorization",
			DummyToken: "sbx_dummy_oai_123",
			HeaderVal:  "Bearer sk-real-openai-key",
		})

	if !broker.HasBinding("sbx-1", "API.OPENAI.COM.") {
		t.Fatal("HasBinding should normalize host")
	}
	if broker.HasBinding("sbx-1", "pypi.org") {
		t.Fatal("unexpected binding for pypi.org")
	}

	// Valid dummy token + allowed method & path -> swaps!
	req, _ := http.NewRequest("POST", "https://api.openai.com/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer sbx_dummy_oai_123")
	swapped, err := broker.VerifyAndSwap(req, "sbx-1", "api.openai.com")
	if err != nil || !swapped {
		t.Fatalf("expected valid swap, got swapped=%v err=%v", swapped, err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer sk-real-openai-key" {
		t.Fatalf("unexpected swapped header: %q", got)
	}

	// Wrong dummy token -> FAIL CLOSED (ErrDummyTokenMismatch).
	badReq, _ := http.NewRequest("POST", "https://api.openai.com/v1/chat/completions", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	if swapped, err := broker.VerifyAndSwap(badReq, "sbx-1", "api.openai.com"); swapped || !errors.Is(err, ErrDummyTokenMismatch) {
		t.Fatalf("expected ErrDummyTokenMismatch, got swapped=%v err=%v", swapped, err)
	}
	if badReq.Header.Get("Authorization") != "Bearer wrong-token" {
		t.Fatal("header must not be swapped on mismatch")
	}

	// Missing dummy token -> FAIL CLOSED (ErrDummyTokenMismatch).
	missReq, _ := http.NewRequest("POST", "https://api.openai.com/v1/chat/completions", nil)
	if swapped, err := broker.VerifyAndSwap(missReq, "sbx-1", "api.openai.com"); swapped || !errors.Is(err, ErrDummyTokenMismatch) {
		t.Fatalf("expected ErrDummyTokenMismatch on missing header, got swapped=%v err=%v", swapped, err)
	}

	// Disallowed method -> ErrCredentialScopeDenied.
	getReq, _ := http.NewRequest("GET", "https://api.openai.com/v1/chat/completions", nil)
	getReq.Header.Set("Authorization", "Bearer sbx_dummy_oai_123")
	if swapped, err := broker.VerifyAndSwap(getReq, "sbx-1", "api.openai.com"); swapped || !errors.Is(err, ErrCredentialScopeDenied) {
		t.Fatalf("expected ErrCredentialScopeDenied on GET, got swapped=%v err=%v", swapped, err)
	}

	// Disallowed path & traversal -> ErrCredentialScopeDenied.
	for _, badPath := range []string{"/v1/models", "/v1/chat/completions/../admin"} {
		pReq, _ := http.NewRequest("POST", "https://api.openai.com"+badPath, nil)
		pReq.Header.Set("Authorization", "Bearer sbx_dummy_oai_123")
		if swapped, err := broker.VerifyAndSwap(pReq, "sbx-1", "api.openai.com"); swapped || !errors.Is(err, ErrCredentialScopeDenied) {
			t.Fatalf("expected ErrCredentialScopeDenied for path %q, got swapped=%v err=%v", badPath, swapped, err)
		}
	}

	// Unbound host -> (false, nil).
	otherReq, _ := http.NewRequest("GET", "https://pypi.org/simple/", nil)
	if swapped, err := broker.VerifyAndSwap(otherReq, "sbx-1", "pypi.org"); swapped || err != nil {
		t.Fatalf("unbound host should return (false, nil), got (%v, %v)", swapped, err)
	}

	// UnbindHost and Unbind.
	broker.UnbindHost("sbx-1", "api.openai.com")
	if broker.HasBinding("sbx-1", "api.openai.com") {
		t.Fatal("expected binding removed after UnbindHost")
	}
	broker.Bind("sbx-1", "pypi.org", SecretBinding{Header: "X-Key", DummyToken: "d", HeaderVal: "r"})
	broker.Unbind("sbx-1")
	if broker.HasBinding("sbx-1", "pypi.org") {
		t.Fatal("expected all bindings removed after Unbind")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func dialMITMRequest(t *testing.T, ca *CertAuthority, px *MITMProxy, sandboxID, connectHost, rawHTTP string) *http.Response {
	t.Helper()
	client, cleanup := serveOneTCP(t, px, sandboxID)

	if _, err := fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", connectHost, connectHost); err != nil {
		cleanup()
		t.Fatal(err)
	}
	br := bufio.NewReader(client)
	cresp, err := http.ReadResponse(br, nil)
	if err != nil || cresp.StatusCode != 200 {
		cleanup()
		t.Fatalf("CONNECT %s failed: resp=%v err=%v", connectHost, cresp, err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.RootCAPEM())
	hostOnly, _, _ := net.SplitHostPort(connectHost)
	if hostOnly == "" {
		hostOnly = connectHost
	}
	tconn := tls.Client(client, &tls.Config{RootCAs: pool, ServerName: hostOnly, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err := tconn.Handshake(); err != nil {
		cleanup()
		t.Fatalf("TLS handshake failed: %v", err)
	}
	if _, err := io.WriteString(tconn, rawHTTP); err != nil {
		_ = tconn.Close()
		cleanup()
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		_ = tconn.Close()
		cleanup()
		t.Fatalf("read proxied response failed: %v", err)
	}
	// Wrap body so closing resp closes tconn and waits for server goroutine.
	resp.Body = &closeWith{ReadCloser: resp.Body, extra: closerFunc(func() error {
		_ = tconn.Close()
		cleanup()
		return nil
	})}
	return resp
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

type closeWith struct {
	io.ReadCloser
	extra io.Closer
}

func (c *closeWith) Close() error {
	err1 := c.ReadCloser.Close()
	err2 := c.extra.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

func TestMITM_CredentialBrokerFailClosedAuditAndHeaderSanitization(t *testing.T) {
	ca, err := NewCertAuthority()
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()

	rt, err := NewPolicyRuntimeInline(denyPolicy, nil, ledger, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	rt.BindGrant(Grant{SandboxID: "sbx-1", Profile: "p1", RunID: "r1", ExpiresAt: time.Now().Add(time.Hour)})

	px := NewMITMProxy(ca, rt, NewBudgetTracker(), nil, slog.Default())
	px.BindScopedSecret("sbx-1", "api.openai.com",
		[]string{"POST"}, []string{"/v1/chat/completions"},
		SecretBinding{
			Header:     "Authorization",
			DummyToken: "sbx_dummy_ok",
			HeaderVal:  "Bearer sk-real-secret",
		})

	var upstreamCalls int
	var gotAuth, gotAcceptEnc, gotXFF, gotFwd, gotProxyAuth string
	px.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		upstreamCalls++
		gotAuth = r.Header.Get("Authorization")
		gotAcceptEnc = r.Header.Get("Accept-Encoding")
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotFwd = r.Header.Get("Forwarded")
		gotProxyAuth = r.Header.Get("Proxy-Authorization")
		return &http.Response{
			StatusCode:    200,
			Status:        "200 OK",
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(strings.NewReader(`{"usage":{"prompt_tokens":10,"completion_tokens":5}}`)),
			ContentLength: -1,
		}, nil
	})

	// 1. Missing dummy token -> 403 Forbidden + identity audit event, upstream NOT called.
	resp := dialMITMRequest(t, ca, px, "sbx-1", "api.openai.com:443",
		"POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"model\":\"gpt-4o\"}")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on missing dummy token, got %d (%s)", resp.StatusCode, mustRead(t, resp))
	}
	if upstreamCalls != 0 {
		t.Fatalf("upstream must NOT be called on dummy token mismatch, calls=%d", upstreamCalls)
	}
	var idCount int
	var idDecision, idReason string
	if err := ledger.DB().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE boundary = ?`, audit.BoundaryIdentity).Scan(&idCount); err != nil {
		t.Fatal(err)
	}
	if idCount != 1 {
		t.Fatalf("expected 1 identity audit record, got %d", idCount)
	}
	if err := ledger.DB().QueryRow(`SELECT decision, reason FROM audit_log WHERE boundary = ? LIMIT 1`, audit.BoundaryIdentity).Scan(&idDecision, &idReason); err != nil {
		t.Fatal(err)
	}
	if idDecision != string(policy.ModeIdentityDeny) {
		t.Fatalf("expected identity_deny audit decision, got %q (%q)", idDecision, idReason)
	}

	// 2. Valid dummy token -> swapped to real key, hop-by-hop & X-Forwarded-* & Accept-Encoding stripped!
	resp2 := dialMITMRequest(t, ca, px, "sbx-1", "api.openai.com:443",
		"POST /v1/chat/completions HTTP/1.1\r\n"+
			"Host: api.openai.com\r\n"+
			"Authorization: Bearer sbx_dummy_ok\r\n"+
			"Accept-Encoding: gzip\r\n"+
			"X-Forwarded-For: 1.2.3.4\r\n"+
			"X-Forwarded-Custom: spoof\r\n"+
			"Forwarded: for=1.2.3.4\r\n"+
			"Proxy-Authorization: Basic evil\r\n"+
			"Content-Type: application/json\r\n"+
			"Content-Length: 17\r\nConnection: close\r\n\r\n"+
			`{"model":"gpt-4o"}`)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", resp2.StatusCode, mustRead(t, resp2))
	}
	_ = mustRead(t, resp2)
	if upstreamCalls != 1 {
		t.Fatalf("expected 1 upstream call, got %d", upstreamCalls)
	}
	if gotAuth != "Bearer sk-real-secret" {
		t.Fatalf("expected swapped Authorization header, got %q", gotAuth)
	}
	if gotAcceptEnc != "" || gotXFF != "" || gotFwd != "" || gotProxyAuth != "" {
		t.Fatalf("sensitive/hop-by-hop headers were not stripped: accept-encoding=%q xff=%q fwd=%q proxy-auth=%q",
			gotAcceptEnc, gotXFF, gotFwd, gotProxyAuth)
	}
}

func TestMetering_SSE_JSON_Anthropic_Responses_AndBoundedLineBuffer(t *testing.T) {
	// OpenAI Chat Completions SSE
	oaiSSE := "data: {\"choices\":[]}\n\ndata: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\ndata: [DONE]\n\n"
	u := ScanUsageBody(strings.NewReader(oaiSSE), "gpt-4o")
	if u.TokensIn != 10 || u.TokensOut != 20 || u.CostMicroUSD == 0 {
		t.Fatalf("bad OpenAI SSE usage: %+v", u)
	}

	// OpenAI Responses API SSE (response.usage)
	respAPI := "data: {\"type\":\"response.created\",\"response\":{\"usage\":{\"input_tokens\":0,\"output_tokens\":0}}}\n\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":42,\"output_tokens\":13}}}\n\n"
	u = ScanUsageBody(strings.NewReader(respAPI), "gpt-4.1")
	if u.TokensIn != 42 || u.TokensOut != 13 || u.CostMicroUSD == 0 {
		t.Fatalf("bad Responses API SSE usage: %+v", u)
	}

	// Anthropic SSE: message_start (input_tokens=25, output_tokens=1) followed by
	// message_delta (input_tokens=0, output_tokens=42) MUST preserve TokensIn=25!
	anthSSE := "event: message_start\n" +
		"data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\n" +
		"event: content_block_delta\n" +
		"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n" +
		"event: message_delta\n" +
		"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":0,\"output_tokens\":42}}\n\n" +
		"event: message_stop\n" +
		"data: {\"type\":\"message_stop\"}\n\n"
	u = ScanUsageBody(strings.NewReader(anthSSE), "claude-sonnet-4")
	if u.TokensIn != 25 || u.TokensOut != 42 {
		t.Fatalf("Anthropic SSE lost input_tokens on message_delta: %+v", u)
	}

	// Anthropic non-streaming JSON
	anthJSON := `{"id":"msg_1","type":"message","usage":{"input_tokens":5,"output_tokens":7}}`
	u = ScanUsageBody(strings.NewReader(anthJSON), "claude-sonnet")
	if u.TokensIn != 5 || u.TokensOut != 7 {
		t.Fatalf("bad Anthropic JSON usage: %+v", u)
	}

	// Bounded line buffer: malicious stream > maxLineBytes without '\n' cannot OOM,
	// and subsequent valid line after '\n' is still parsed!
	hugeNoNewline := bytes.Repeat([]byte("A"), maxLineBytes+256*1024)
	stream := append(hugeNoNewline, []byte("\ndata: {\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":11}}\n")...)
	var got UsageDelta
	mrc := NewMeteringReadCloser(io.NopCloser(bytes.NewReader(stream)), "o3", func(d UsageDelta) { got = d })
	_, _ = io.Copy(io.Discard, mrc)
	if mrc.buf.Len() > maxLineBytes {
		t.Fatalf("internal line buffer exceeded maxLineBytes: %d", mrc.buf.Len())
	}
	if err := mrc.Close(); err != nil {
		t.Fatal(err)
	}
	if got.TokensIn != 7 || got.TokensOut != 11 {
		t.Fatalf("expected usage parsed after oversized discarded line, got %+v", got)
	}

	// Verify all required model pricing entries exist and longest-prefix wins.
	for _, m := range []string{
		"gpt-4.1", "gpt-4o", "gpt-4o-mini", "o3", "o4-mini",
		"claude-sonnet-4", "claude-3-7-sonnet", "claude-3-5-sonnet",
		"claude-sonnet", "claude-opus", "claude-haiku", "unknown-model",
	} {
		if CostMicroUSD(m, 1000, 1000) <= 0 {
			t.Errorf("expected positive cost for model %q", m)
		}
	}
	miniCost := CostMicroUSD("gpt-4o-mini-2024-07-18", 1_000_000, 1_000_000)
	regularCost := CostMicroUSD("gpt-4o-2024-11-20", 1_000_000, 1_000_000)
	if miniCost >= regularCost {
		t.Fatalf("longest prefix failed: gpt-4o-mini cost (%d) should be < gpt-4o cost (%d)", miniCost, regularCost)
	}
}

func TestBudgetTracker_ReservationConcurrencyAndPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "budget_state.db")
	st1, err := state.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	bt := NewBudgetTracker()
	bt.SetStateStore(st1)
	bt.SetBudget("sbx-1", Budget{TokenLimit: 100})

	// Reserve prevents concurrent bursting.
	if !bt.ReserveRequest("sbx-1") {
		t.Fatal("first ReserveRequest should succeed")
	}
	if bt.AllowRequest("sbx-1") {
		t.Fatal("AllowRequest must account for active inFlight reservation")
	}
	if bt.ReserveRequest("sbx-1") {
		t.Fatal("second concurrent ReserveRequest must be denied while ceiling would be exceeded")
	}
	bt.CommitReservation("sbx-1", UsageDelta{TokensIn: 30, TokensOut: 20, CostMicroUSD: 500})
	if !bt.AllowRequest("sbx-1") {
		t.Fatal("expected AllowRequest true after committing 50/100 tokens")
	}

	// Close store and reopen on a brand-new BudgetTracker -> usage & ceiling persist!
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := state.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	bt2 := NewBudgetTracker()
	bt2.SetStateStore(st2)
	got, ok := bt2.GetUsage("sbx-1")
	if !ok || got.TokenLimit != 100 || got.TokensSpent != 50 || got.CostSpent != 500 {
		t.Fatalf("persisted usage mismatch: ok=%v got=%+v", ok, got)
	}
	bt2.AddUsage("sbx-1", UsageDelta{TokensIn: 30, TokensOut: 20, CostMicroUSD: 500})
	if bt2.AllowRequest("sbx-1") {
		t.Fatal("expected AllowRequest false once persisted spend reached limit")
	}

	// Concurrent stress test under -race with fresh sandbox.
	bt2.SetBudget("sbx-conc", Budget{TokenLimit: 1000})
	var wg sync.WaitGroup
	var reservedCount int64
	var mu sync.Mutex
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if bt2.ReserveRequest("sbx-conc") {
				mu.Lock()
				reservedCount++
				mu.Unlock()
				bt2.CommitReservation("sbx-conc", UsageDelta{TokensIn: 200, TokensOut: 200})
			}
		}()
	}
	wg.Wait()
	if reservedCount > 3 {
		t.Fatalf("expected concurrent reservations bounded near ceiling (<=3), got %d", reservedCount)
	}

	// DeleteBudget removes from memory and stateStore.
	bt2.DeleteBudget("sbx-1")
	if _, ok := bt2.GetUsage("sbx-1"); ok {
		t.Fatal("expected deleted budget to be absent")
	}
	if _, ok, _ := st2.GetBudget(context.Background(), "sbx-1"); ok {
		t.Fatal("expected deleted budget to be removed from stateStore")
	}
}

func TestMITM_LLMMeteringBudgetTracePropagationAndSizeLimit(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTracerProvider(prevTP) })

	ca, err := NewCertAuthority()
	if err != nil {
		t.Fatal(err)
	}
	rt := newRuntime(t, denyPolicy)
	bt := NewBudgetTracker()
	bt.SetBudget("sbx-1", Budget{TokenLimit: 100})

	px := NewMITMProxy(ca, rt, bt, nil, slog.Default())
	if err := px.SetBlockedAddrs([]string{"127.0.0.1:7233"}); err != nil {
		t.Fatal(err)
	}

	var gotTraceParent string
	px.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotTraceParent = r.Header.Get("Traceparent")
		body := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"input_tokens\":0,\"output_tokens\":42}}\n\n"
		return &http.Response{
			StatusCode:    200,
			Status:        "200 OK",
			Header:        http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: -1,
		}, nil
	})

	wantTraceID := "11112222333344445555666677778888"
	guestTP := "00-" + wantTraceID + "-aaaabbbbccccdddd-01"

	// Non-JSON Content-Type on known LLM host MUST still extract model & meter Anthropic SSE!
	bodyPayload := `{"model":"claude-sonnet-4"}`
	resp := dialMITMRequest(t, ca, px, "sbx-1", "api.anthropic.com:443",
		fmt.Sprintf("POST /v1/messages HTTP/1.1\r\n"+
			"Host: api.anthropic.com\r\n"+
			"Traceparent: %s\r\n"+
			"Content-Type: text/plain\r\n"+
			"Content-Length: %d\r\nConnection: close\r\n\r\n"+
			"%s", guestTP, len(bodyPayload), bodyPayload))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", resp.StatusCode, mustRead(t, resp))
	}
	_ = mustRead(t, resp)
	if gotTraceParent != guestTP {
		t.Fatalf("expected traceparent propagated to upstream, got %q", gotTraceParent)
	}

	usage, ok := bt.GetUsage("sbx-1")
	if !ok || usage.TokensSpent != 67 {
		t.Fatalf("expected 67 tokens spent (25 in + 42 out), got ok=%v usage=%+v", ok, usage)
	}

	// Verify GenAI span recorded propagated trace_id and token usage.
	spans := exporter.GetSpans()
	if len(spans) == 0 {
		t.Fatal("expected GenAI span to be exported")
	}
	foundGenAI := false
	for _, sp := range spans {
		if strings.HasPrefix(sp.Name, "chat ") && sp.SpanContext.TraceID().String() == wantTraceID {
			foundGenAI = true
			break
		}
	}
	if !foundGenAI {
		t.Fatalf("expected GenAI span under propagated trace_id %s, got %+v", wantTraceID, spans)
	}

	// Next request when remaining budget (33 tokens) is reserved -> allowed once; after spend denied!
	// First set budget already at ceiling -> returns 403 "token/cost budget exceeded".
	bt.SetBudget("sbx-1", Budget{TokenLimit: 100, TokensSpent: 100})
	respDenied := dialMITMRequest(t, ca, px, "sbx-1", "api.anthropic.com:443",
		fmt.Sprintf("POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(bodyPayload), bodyPayload))
	if respDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 budget exceeded, got %d", respDenied.StatusCode)
	}
	if !strings.Contains(string(mustRead(t, respDenied)), "budget exceeded") {
		t.Fatal("expected budget exceeded message")
	}

	// Response size limit enforced.
	px.SetMaxResponseBytes(32)
	px.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    200,
			Status:        "200 OK",
			Header:        http.Header{"Content-Type": []string{"text/plain"}},
			Body:          io.NopCloser(strings.NewReader(strings.Repeat("X", 1024))),
			ContentLength: -1,
		}, nil
	})
	respBig := dialMITMRequest(t, ca, px, "sbx-1", "pypi.org:443",
		"GET /simple/pkg/ HTTP/1.1\r\nHost: pypi.org\r\nConnection: close\r\n\r\n")
	if respBig.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 headers before stream cut, got %d", respBig.StatusCode)
	}
	bigBody := mustRead(t, respBig)
	if len(bigBody) > 64 {
		t.Fatalf("expected response capped at ~32 bytes, got %d bytes", len(bigBody))
	}
}

func TestBudgetTracker_LegacyChecks(t *testing.T) {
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

func TestCertAuthority_HardenedRootCAAndBoundedLeafCache(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.pem")
	keyPath := filepath.Join(dir, "ca-key.pem")

	ca, err := LoadOrCreateCertAuthority(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	root := ca.RootCert()
	if !root.IsCA || !root.MaxPathLenZero || root.MaxPathLen != 0 {
		t.Fatalf("root CA must enforce MaxPathLen=0 MaxPathLenZero=true: %+v", root)
	}
	if root.KeyUsage&x509.KeyUsageCertSign == 0 || root.KeyUsage&x509.KeyUsageDigitalSignature == 0 || root.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Fatalf("root CA missing required KeyUsage flags: %v", root.KeyUsage)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key file permissions = %o, want 0600", keyInfo.Mode().Perm())
	}
	certInfo, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if certInfo.Mode().Perm() != 0o644 {
		t.Fatalf("cert file permissions = %o, want 0644", certInfo.Mode().Perm())
	}

	// Root CA MUST NOT be able to mint/verify an intermediate CA!
	intermKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intermTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "rogue-intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	intermDER, err := x509.CreateCertificate(rand.Reader, intermTmpl, root, &intermKey.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	intermCert, err := x509.ParseCertificate(intermDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(43),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"example.com"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intermCert, &intermKey.PublicKey, intermKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermCert)
	if _, err := leafCert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "example.com"}); err == nil {
		t.Fatal("root CA with MaxPathLenZero=true MUST reject intermediate CA chains")
	}

	// Bounded leaf cache eviction (> 256 hosts must stay <= 256).
	base := time.Now()
	ca.nowFn = func() time.Time { return base }
	for i := 0; i < maxLeafCacheEntries+50; i++ {
		host := fmt.Sprintf("host-%03d.example.com", i)
		if _, err := ca.LeafForHost(host); err != nil {
			t.Fatal(err)
		}
		base = base.Add(time.Second)
	}
	if got := ca.LeafCacheLen(); got > maxLeafCacheEntries {
		t.Fatalf("leaf cache exceeded maxLeafCacheEntries: %d > %d", got, maxLeafCacheEntries)
	}

	// Leaf TTL expiration (> 20h) must evict expired leaves and re-mint fresh cert!
	leaf1, err := ca.LeafForHost("fresh.example.com")
	if err != nil {
		t.Fatal(err)
	}
	serial1 := leaf1.Certificate[0]
	// Advance clock past leafTTL (21 hours).
	base = base.Add(21 * time.Hour)
	if got := ca.LeafCacheLen(); got != 0 {
		t.Fatalf("expected all leaves expired after 21h, got %d", got)
	}
	leaf2, err := ca.LeafForHost("fresh.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(serial1, leaf2.Certificate[0]) {
		t.Fatal("expired leaf certificate must not be served from cache")
	}
}

func TestBlockedHostsAndUsageAuditRecording(t *testing.T) {
	dir := t.TempDir()
	ledger, err := audit.Open(filepath.Join(dir, "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()

	baseliner, err := policy.NewBaseliner(ledger.DB())
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewPolicyRuntimeInline(allowAll, baseliner, ledger, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	rt.BindGrant(Grant{
		SandboxID: "sbx-temporal-test",
		Profile:   "p1",
		RunID:     "run-temporal-1",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	rt.GrantBaselineWindow("p1", time.Minute)

	ca, err := NewCertAuthority()
	if err != nil {
		t.Fatal(err)
	}
	px := NewMITMProxy(ca, rt, NewBudgetTracker(), nil, slog.Default())
	px.SetBlockedHosts([]string{"Temporal.Internal.Corp."})

	// PolicyRuntime must block configured Temporal host even inside an active baseline window.
	dec := rt.EvaluateAndRecord(context.Background(), EgressRequest{
		SandboxID: "sbx-temporal-test",
		Method:    "GET",
		Host:      "temporal.internal.corp",
		Path:      "/",
		TLS:       true,
	})
	if dec.Allowed || dec.Mode != policy.ModeEnforceForbid {
		t.Fatalf("expected blocked Temporal host to be enforce_forbid inside baseline window, got %+v", dec)
	}

	// MITMProxy must reject CONNECT to blocked Temporal host BEFORE 200 Connection Established or leaf mint.
	server, client := net.Pipe()
	go px.ServeConnWithID(context.Background(), server, "sbx-temporal-test")
	_, _ = fmt.Fprintf(client, "CONNECT temporal.internal.corp:443 HTTP/1.1\r\nHost: temporal.internal.corp:443\r\n\r\n")
	buf := make([]byte, 64)
	n, readErr := client.Read(buf)
	_ = client.Close()
	if n > 0 && strings.Contains(string(buf[:n]), "200 Connection Established") {
		t.Fatalf("blocked Temporal host CONNECT must not receive 200 Connection Established, got %q", string(buf[:n]))
	}
	if readErr == nil && n > 0 {
		t.Fatalf("expected closed conn with no HTTP response, got %q", string(buf[:n]))
	}
	if ca.LeafCacheLen() != 0 {
		t.Fatalf("blocked Temporal host CONNECT must not mint leaf cert, cache len=%d", ca.LeafCacheLen())
	}

	// RecordUsageEvent must persist TokensIn, TokensOut, and CostMicroUSD into audit_log and keep chain valid.
	rt.RecordUsageEvent(context.Background(), EgressRequest{
		SandboxID: "sbx-temporal-test",
		RunID:     "run-temporal-1",
		Profile:   "p1",
		Method:    "POST",
		Host:      "api.openai.com",
		Path:      "/v1/chat/completions",
		Model:     "gpt-4o",
	}, 120, 45, 1_020_000)

	var tokensIn, tokensOut, costMicro int64
	var boundary, model string
	err = ledger.DB().QueryRow(`SELECT boundary, model, tokens_in, tokens_out, cost_micro_usd FROM audit_log WHERE boundary = ? ORDER BY seq DESC LIMIT 1`, audit.BoundarySupplyChain).
		Scan(&boundary, &model, &tokensIn, &tokensOut, &costMicro)
	if err != nil {
		t.Fatalf("expected supply_chain usage audit row: %v", err)
	}
	if boundary != audit.BoundarySupplyChain || model != "gpt-4o" || tokensIn != 120 || tokensOut != 45 || costMicro != 1_020_000 {
		t.Fatalf("unexpected usage audit row: boundary=%s model=%s in=%d out=%d cost=%d", boundary, model, tokensIn, tokensOut, costMicro)
	}
	if _, err := ledger.VerifyChain(context.Background()); err != nil {
		t.Fatalf("audit chain invalid after usage event: %v", err)
	}
}
