package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func realRepoRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return abs
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestServePageRoutes(t *testing.T) {
	tmp := t.TempDir()
	demoDir := filepath.Join(tmp, "demo")

	// Create Page 0 (index.html) and Pages 1..8 matching exact route filenames.
	writeTestFile(t, filepath.Join(demoDir, "index.html"),
		`<!doctype html><html><body data-signals="{running:false}"><script src="/assets/datastar.js"></script>Page 0</body></html>`)

	expectedPages := map[string]string{
		"/page/1": "01-sandbox-isolation.html",
		"/page/2": "02-egress-ssrf-mitm.html",
		"/page/3": "03-cedar-policy-lifecycle.html",
		"/page/4": "04-scoped-credential-broker.html",
		"/page/5": "05-supply-chain-metering.html",
		"/page/6": "06-temporal-governance-mtls.html",
		"/page/7": "07-audit-observability.html",
		"/page/8": "08-live-run-wrapup.html",
	}
	for route, file := range expectedPages {
		writeTestFile(t, filepath.Join(demoDir, "pages", file),
			fmt.Sprintf(`<!doctype html><html><body data-signals="{page:%q}"><script src="/assets/datastar.js"></script>%s</body></html>`, route, route))
	}

	s := newServer(tmp, demoDir)

	// Verify GET / and GET /page/1..8 return 200 OK and contain data-signals + datastar.js.
	routes := []string{"/", "/page/1", "/page/2", "/page/3", "/page/4", "/page/5", "/page/6", "/page/7", "/page/8"}
	for _, route := range routes {
		t.Run(route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, route, nil)
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: got status %d, want 200 (body: %s)", route, rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
				t.Fatalf("GET %s: got Content-Type %q, want text/html", route, ct)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "data-signals") {
				t.Errorf("GET %s: body missing data-signals", route)
			}
			if !strings.Contains(body, "datastar.js") {
				t.Errorf("GET %s: body missing datastar.js", route)
			}
		})
	}

	// Verify GET /page/0 redirects to /.
	t.Run("/page/0 redirect", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/page/0", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("GET /page/0: got status %d, want 302", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/" {
			t.Fatalf("GET /page/0: got Location %q, want /", loc)
		}
	})

	// Verify unknown routes return 404 Not Found.
	for _, bad := range []string{"/unknown", "/page/9", "/page/01", "/page/foo", "/assets", "/assets/", "/api/unknown"} {
		t.Run("404 "+bad, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, bad, nil)
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("GET %s: got status %d, want 404", bad, rec.Code)
			}
		})
	}
}

func TestRealDemoPagesIfPresent(t *testing.T) {
	repoRoot := realRepoRoot(t)
	demoDir := filepath.Join(repoRoot, "demo")

	routes := []string{"/", "/page/1", "/page/2", "/page/3", "/page/4", "/page/5", "/page/6", "/page/7", "/page/8"}
	indexPath := filepath.Join(demoDir, "index.html")
	wrapupPath := filepath.Join(demoDir, "pages", "08-live-run-wrapup.html")
	if _, err1 := os.Stat(indexPath); err1 != nil {
		t.Skip("demo/index.html not yet authored in workspace")
	} else if _, err2 := os.Stat(wrapupPath); err2 != nil {
		t.Skip("demo/pages/*.html not yet authored in workspace")
	}

	s := newServer(repoRoot, demoDir)
	for _, route := range routes {
		t.Run(route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, route, nil)
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: got status %d, want 200", route, rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "data-signals") {
				t.Errorf("GET %s: real page missing data-signals", route)
			}
			if !strings.Contains(body, "datastar.js") {
				t.Errorf("GET %s: real page missing datastar.js", route)
			}
		})
	}
}

func TestServeAssetsAndRejectPathTraversal(t *testing.T) {
	repoRoot := realRepoRoot(t)
	demoDir := filepath.Join(repoRoot, "demo")
	s := newServer(repoRoot, demoDir)

	// Real /assets/datastar.js
	t.Run("datastar.js", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/assets/datastar.js", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /assets/datastar.js: got status %d, want 200", rec.Code)
		}
		ct := rec.Header().Get("Content-Type")
		if !strings.Contains(ct, "javascript") {
			t.Fatalf("GET /assets/datastar.js: got Content-Type %q, want javascript", ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("GET /assets/datastar.js: got Cache-Control %q, want no-cache", cc)
		}
		if !strings.Contains(rec.Body.String(), "Datastar") {
			t.Errorf("GET /assets/datastar.js: expected Datastar script content")
		}
	})

	// Real /assets/theme.css
	t.Run("theme.css", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/assets/theme.css", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /assets/theme.css: got status %d, want 200", rec.Code)
		}
		ct := rec.Header().Get("Content-Type")
		if !strings.Contains(ct, "text/css") {
			t.Fatalf("GET /assets/theme.css: got Content-Type %q, want text/css", ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("GET /assets/theme.css: got Cache-Control %q, want no-cache", cc)
		}
		if !strings.Contains(rec.Body.String(), "--bg:") {
			t.Errorf("GET /assets/theme.css: expected CSS theme variables")
		}
	})

	// Path traversal attempts must be rejected (never 200, never 301, never leak repo files).
	traversalPaths := []string{
		"/assets/..%2Fgo.mod",
		"/assets/..%2f..%2fgo.mod",
		"/assets/%2e%2e/go.mod",
		"/assets/..%5Cgo.mod",
		"/assets/subdir/datastar.js",
		"/assets/..",
		"/assets/.",
		"/page/..%2Fgo.mod",
	}
	for _, p := range traversalPaths {
		t.Run("reject "+p, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
				t.Fatalf("GET %s: got status %d, expected 4xx rejection (body: %s)", p, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "github.com/leow/agentbaseline") {
				t.Fatalf("GET %s: leaked file contents outside demo/assets!", p)
			}
		})
	}

	// Symlink escape inside demo/assets/ must also be rejected.
	t.Run("symlink escape", func(t *testing.T) {
		tmp := t.TempDir()
		outside := filepath.Join(tmp, "secret.txt")
		writeTestFile(t, outside, "TOP_SECRET_VALUE")
		assetsDir := filepath.Join(tmp, "demo", "assets")
		if err := os.MkdirAll(assetsDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(assetsDir, "leak.txt")); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		symsrv := newServer(tmp, filepath.Join(tmp, "demo"))
		req := httptest.NewRequest(http.MethodGet, "/assets/leak.txt", nil)
		rec := httptest.NewRecorder()
		symsrv.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET /assets/leak.txt: got status %d, want 403", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "TOP_SECRET_VALUE") {
			t.Fatalf("symlink escape leaked secret file!")
		}
	})
}

func TestActionPolicyValidateMock(t *testing.T) {
	var gotName string
	var gotArgs []string
	s := newServer(t.TempDir(), filepath.Join(t.TempDir(), "demo"))
	s.runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		gotName = name
		gotArgs = append([]string(nil), args...)
		return []byte("policy valid (strict + guardrails): policy/egress.cedar\n"), nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/action/policy-validate", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/action/policy-validate: got status %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("got Content-Type %q, want text/event-stream", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("got Cache-Control %q, want no-cache", cc)
	}
	if conn := rec.Header().Get("Connection"); conn != "keep-alive" {
		t.Errorf("got Connection %q, want keep-alive", conn)
	}
	if xab := rec.Header().Get("X-Accel-Buffering"); xab != "no" {
		t.Errorf("got X-Accel-Buffering %q, want no", xab)
	}
	if gotName != "go" || strings.Join(gotArgs, " ") != "run ./cmd/sandboxd policy validate --all" {
		t.Fatalf("unexpected runner invocation: %s %v", gotName, gotArgs)
	}

	body := rec.Body.String()
	for _, want := range []string{
		"event: datastar-patch-elements\n",
		"data: elements <div id=\"live-output\">\n",
		"Running go run ./cmd/sandboxd policy validate --all...",
		"policy valid (strict + guardrails): policy/egress.cedar",
		"event: datastar-patch-signals\n",
		`"running":true`,
		`"lastStatus":"RUNNING"`,
		`"running":false`,
		`"lastAction":"policy-validate"`,
		`"lastStatus":"PASS"`,
		`"lastDurationMs":`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("SSE body missing expected substring %q\nfull body:\n%s", want, body)
		}
	}
}

func TestActionPolicyValidateRealSmoke(t *testing.T) {
	repoRoot := realRepoRoot(t)
	s := newServer(repoRoot, filepath.Join(repoRoot, "demo"))

	req := httptest.NewRequest(http.MethodPost, "/api/action/policy-validate", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("real policy-validate smoke: got status %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("real policy-validate smoke: got Content-Type %q, want text/event-stream", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"event: datastar-patch-elements",
		`data: elements <div id="live-output">`,
		"policy valid (strict + guardrails)",
		"event: datastar-patch-signals",
		`"lastStatus":"PASS"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("real policy-validate smoke missing %q in response:\n%s", want, body)
		}
	}
}

func TestUnknownActionAndMethodValidation(t *testing.T) {
	s := newServer(t.TempDir(), filepath.Join(t.TempDir(), "demo"))
	called := false
	s.runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		called = true
		return nil, nil
	}

	unknownActions := []string{
		"/api/action/unknown-action",
		"/api/action/rm%20-rf",
		"/api/action/",
		"/api/action/doctor/extra",
		"/api/action/..%2Fetc%2Fpasswd",
	}
	for _, path := range unknownActions {
		t.Run("unknown "+path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("POST %s: got status %d, want 404", path, rec.Code)
			}
		})
	}
	if called {
		t.Fatalf("runner must never be called for unknown actions")
	}

	// Disallowed methods return 405.
	for _, tc := range []struct{ method, path string }{
		{http.MethodDelete, "/api/action/doctor"},
		{http.MethodPut, "/api/action/policy-validate"},
		{http.MethodPost, "/"},
		{http.MethodPost, "/page/1"},
		{http.MethodPost, "/assets/datastar.js"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: got status %d, want 405", tc.method, tc.path, rec.Code)
		}
	}
}

func TestGETActionAndDoctorWithFallback(t *testing.T) {
	// 1. GET /api/action/policy-validate and GET /api/doctor with mise present.
	t.Run("GET action and doctor with mise", func(t *testing.T) {
		s := newServer(t.TempDir(), filepath.Join(t.TempDir(), "demo"))
		s.lookPath = func(file string) (string, error) {
			if file == "mise" {
				return "/usr/local/bin/mise", nil
			}
			return "", exec.ErrNotFound
		}
		var calls []string
		s.runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte("ok: " + name + "\n"), nil
		}

		req1 := httptest.NewRequest(http.MethodGet, "/api/action/policy-validate", nil)
		rec1 := httptest.NewRecorder()
		s.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), `"lastStatus":"PASS"`) {
			t.Fatalf("GET /api/action/policy-validate failed: %d %s", rec1.Code, rec1.Body.String())
		}

		req2 := httptest.NewRequest(http.MethodGet, "/api/doctor", nil)
		rec2 := httptest.NewRecorder()
		s.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "mise run doctor") {
			t.Fatalf("GET /api/doctor failed: %d %s", rec2.Code, rec2.Body.String())
		}

		req3 := httptest.NewRequest(http.MethodPost, "/api/action/doctor", nil)
		rec3 := httptest.NewRecorder()
		s.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), `"lastAction":"doctor"`) {
			t.Fatalf("POST /api/action/doctor failed: %d %s", rec3.Code, rec3.Body.String())
		}
		if len(calls) != 3 || calls[1] != "mise run doctor" || calls[2] != "mise run doctor" {
			t.Fatalf("unexpected runner calls: %v", calls)
		}
	})

	// 2. Doctor fallback when mise is absent and ./bin/sandboxd exists.
	t.Run("doctor fallback without mise", func(t *testing.T) {
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		sandboxdPath := filepath.Join(binDir, "sandboxd")
		if err := os.WriteFile(sandboxdPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatalf("write fake sandboxd: %v", err)
		}

		s := newServer(tmp, filepath.Join(tmp, "demo"))
		s.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }

		var mu sync.Mutex
		var calls []string
		s.runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			calls = append(calls, name+" "+strings.Join(args, " "))
			mu.Unlock()
			return []byte("OK\n"), nil
		}

		req := httptest.NewRequest(http.MethodPost, "/api/action/doctor", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("doctor fallback: got status %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `"lastStatus":"PASS"`) {
			t.Fatalf("doctor fallback did not PASS:\n%s", body)
		}
		if len(calls) != 2 ||
			calls[0] != "./bin/sandboxd policy validate --all" ||
			calls[1] != "./bin/sandboxd audit verify --db var/audit.db" {
			t.Fatalf("unexpected fallback calls: %v", calls)
		}
	})
}

func TestPolicySynthesizeEmptyLedgerAndNonEmpty(t *testing.T) {
	// 1. Empty ledger (only header comment) -> graceful WARN + presenter-friendly note + sample Cedar.
	t.Run("empty ledger", func(t *testing.T) {
		s := newServer(t.TempDir(), filepath.Join(t.TempDir(), "demo"))
		s.runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name != "go" || !strings.Contains(strings.Join(args, " "), "policy synthesize --db var/audit.db --profile level2-coding-workers") {
				t.Fatalf("unexpected command: %s %v", name, args)
			}
			return []byte("// Synthesized candidate permits for profile level2-coding-workers\n"), nil
		}

		req := httptest.NewRequest(http.MethodPost, "/api/action/policy-synthesize", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/action/policy-synthesize: got status %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			"event: datastar-patch-elements",
			`data: elements <div id="live-output">`,
			"badge-warn",
			`"lastStatus":"WARN"`,
			"No sandbox egress observations have been recorded",
			"go run ./cmd/sandboxd policy synthesize --db var/audit.db --profile level2-coding-workers",
			"@id(&#34;synth-example-openai-chat&#34;)",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("empty policy-synthesize response missing %q\nfull body:\n%s", want, body)
			}
		}
	})

	// 2. Non-empty ledger (contains synthesized permit rule) -> PASS without empty warning.
	t.Run("non-empty ledger", func(t *testing.T) {
		s := newServer(t.TempDir(), filepath.Join(t.TempDir(), "demo"))
		s.runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return []byte("// Synthesized candidate permits for profile level2-coding-workers\n@id(\"synth-1234\")\npermit(principal is Sandbox, action == Action::\"GET\", resource is Endpoint) when { principal.profile == \"level2-coding-workers\" && context.tls == true && context.host == \"api.openai.com\" };\n"), nil
		}

		req := httptest.NewRequest(http.MethodPost, "/api/action/policy-synthesize", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("got status %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `"lastStatus":"PASS"`) {
			t.Fatalf("expected PASS for non-empty policy-synthesize:\n%s", body)
		}
		if strings.Contains(body, "No sandbox egress observations have been recorded") {
			t.Errorf("unexpected empty-ledger warning when permit rule was returned")
		}
	})
}

func TestActionFailureHTMLEscapingAndBounding(t *testing.T) {
	// 1. Failing command + XSS payload in output must be FAIL and HTML-escaped.
	t.Run("fail and escape", func(t *testing.T) {
		s := newServer(t.TempDir(), filepath.Join(t.TempDir(), "demo"))
		s.runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return []byte("FAIL <script>alert('xss')</script><img src=x onerror=1>\n"), errors.New("exit status 1")
		}

		req := httptest.NewRequest(http.MethodPost, "/api/action/policy-validate", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		body := rec.Body.String()
		if !strings.Contains(body, `"lastStatus":"FAIL"`) {
			t.Fatalf("expected FAIL signal, got:\n%s", body)
		}
		if !strings.Contains(body, "badge-deny") {
			t.Fatalf("expected badge-deny, got:\n%s", body)
		}
		if strings.Contains(body, "<script>alert") {
			t.Fatalf("unescaped <script> leaked in SSE output:\n%s", body)
		}
		if !strings.Contains(body, "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;") {
			t.Fatalf("expected escaped script output, got:\n%s", body)
		}
	})

	// 2. Output bounding caps huge output to last 160 lines / 24 KiB.
	t.Run("bounded output", func(t *testing.T) {
		s := newServer(t.TempDir(), filepath.Join(t.TempDir(), "demo"))
		s.runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			var buf bytes.Buffer
			for i := 1; i <= 400; i++ {
				fmt.Fprintf(&buf, "line-%04d: test output payload for bounding check\n", i)
			}
			return buf.Bytes(), nil
		}

		req := httptest.NewRequest(http.MethodPost, "/api/action/run-policy-tests", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		body := rec.Body.String()
		if !strings.Contains(body, "output truncated") {
			t.Errorf("expected truncation marker for 400-line output")
		}
		if !strings.Contains(body, "line-0400:") {
			t.Errorf("expected last line to be preserved")
		}
		if strings.Contains(body, "line-0001:") {
			t.Errorf("expected earliest lines to be trimmed")
		}
	})
}

type dummyFlusher struct{ flushed int }

func (d *dummyFlusher) Flush() { d.flushed++ }

func TestDataStarSSEWireFormat(t *testing.T) {
	// Single-line element patch.
	var buf bytes.Buffer
	fl := &dummyFlusher{}
	if err := writePatchElements(&buf, fl, `<div id="live-output">ok</div>`); err != nil {
		t.Fatalf("writePatchElements: %v", err)
	}
	wantSingle := "event: datastar-patch-elements\ndata: elements <div id=\"live-output\">ok</div>\n\n"
	if buf.String() != wantSingle {
		t.Fatalf("single-line patch:\ngot:  %q\nwant: %q", buf.String(), wantSingle)
	}
	if fl.flushed != 1 {
		t.Fatalf("expected 1 flush, got %d", fl.flushed)
	}

	// Multi-line element patch with CRLF normalization.
	buf.Reset()
	if err := writePatchElements(&buf, fl, "<div id=\"a\">\r\n<p>line1</p>\r\n<p>line2</p>\r\n</div>\n"); err != nil {
		t.Fatalf("writePatchElements multiline: %v", err)
	}
	wantMulti := "event: datastar-patch-elements\n" +
		"data: elements <div id=\"a\">\n" +
		"data: elements <p>line1</p>\n" +
		"data: elements <p>line2</p>\n" +
		"data: elements </div>\n\n"
	if buf.String() != wantMulti {
		t.Fatalf("multi-line patch:\ngot:  %q\nwant: %q", buf.String(), wantMulti)
	}

	// Signal patch.
	buf.Reset()
	sig := doneSignals{Running: false, LastAction: "doctor", LastStatus: "PASS", LastDurationMs: 7}
	if err := writePatchSignals(&buf, fl, sig); err != nil {
		t.Fatalf("writePatchSignals: %v", err)
	}
	wantSig := "event: datastar-patch-signals\ndata: signals {\"running\":false,\"lastAction\":\"doctor\",\"lastStatus\":\"PASS\",\"lastDurationMs\":7}\n\n"
	if buf.String() != wantSig {
		t.Fatalf("signals patch:\ngot:  %q\nwant: %q", buf.String(), wantSig)
	}
}

func TestAllowlistCompletenessAndAugmentedEnv(t *testing.T) {
	requiredActions := []string{
		"doctor",
		"run-sbx2-test",
		"run-ssrf-tests",
		"policy-validate",
		"run-policy-tests",
		"run-proxy-tests",
		"run-state-tests",
		"run-workflow-mtls-tests",
		"audit-verify",
		"audit-tamper-demo",
		"run-audit-tel-tests",
		"policy-synthesize",
		"run-all-tests",
	}
	if len(allowedActions) != len(requiredActions) {
		t.Fatalf("got %d allowlisted actions, want %d", len(allowedActions), len(requiredActions))
	}
	for _, name := range requiredActions {
		spec, ok := allowedActions[name]
		if !ok {
			t.Errorf("missing allowlisted action %q", name)
			continue
		}
		if spec.timeout <= 0 || spec.timeout > 90*time.Second {
			t.Errorf("action %q has invalid timeout %s", name, spec.timeout)
		}
	}

	// Verify augmentedEnv prepends $HOME/go/bin to PATH.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("PATH", "/usr/bin")
	env := augmentedEnv()
	wantPrefix := filepath.Join(fakeHome, "go", "bin")
	foundPath := ""
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			foundPath = strings.TrimPrefix(kv, "PATH=")
			break
		}
	}
	if !strings.HasPrefix(foundPath, wantPrefix) {
		t.Fatalf("expected PATH %q to start with %q", foundPath, wantPrefix)
	}
	if !strings.Contains(foundPath, "/usr/bin") {
		t.Fatalf("expected PATH %q to preserve existing PATH entries", foundPath)
	}
}

func TestRunServerGracefulShutdown(t *testing.T) {
	repoRoot := realRepoRoot(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		errCh <- runServer(ctx, []string{"--addr", "127.0.0.1:0", "--root", repoRoot}, &stdout, &stderr)
	}()

	// Allow listener to bind then trigger clean context cancellation.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("runServer returned error on graceful shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("runServer did not shut down promptly")
	}
	_ = io.Discard
}
