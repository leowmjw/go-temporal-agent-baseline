package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	defaultAddr      = "127.0.0.1:8765"
	defaultRoot      = "."
	maxOutputLines   = 160
	maxOutputBytes   = 24 * 1024
	sseWriteDeadline = 10 * time.Second
	shutdownTimeout  = 5 * time.Second
)

type cmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

type actionSpec struct {
	name    string
	bin     string
	args    []string
	display string
	timeout time.Duration
	special string // "", "doctor", "policy-synthesize"
}

var pageFiles = map[string]string{
	"/page/1": "01-sandbox-isolation.html",
	"/page/2": "02-egress-ssrf-mitm.html",
	"/page/3": "03-cedar-policy-lifecycle.html",
	"/page/4": "04-scoped-credential-broker.html",
	"/page/5": "05-supply-chain-metering.html",
	"/page/6": "06-temporal-governance-mtls.html",
	"/page/7": "07-audit-observability.html",
	"/page/8": "08-live-run-wrapup.html",
}

var allowedActions = map[string]actionSpec{
	"doctor": {
		name:    "doctor",
		display: "mise run doctor",
		timeout: 30 * time.Second,
		special: "doctor",
	},
	"run-sbx2-test": {
		name:    "run-sbx2-test",
		bin:     "go",
		args:    []string{"test", "-race", "-v", "./internal/exec/...", "./cmd/guest-agent/..."},
		display: "go test -race -v ./internal/exec/... ./cmd/guest-agent/...",
		timeout: 45 * time.Second,
	},
	"run-ssrf-tests": {
		name:    "run-ssrf-tests",
		bin:     "go",
		args:    []string{"test", "-race", "-v", "-run", "SSRF|Blocked|Loopback|Connect|ValidateConnect", "./internal/proxy/...", "./cmd/sandboxd/..."},
		display: `go test -race -v -run "SSRF|Blocked|Loopback|Connect|ValidateConnect" ./internal/proxy/... ./cmd/sandboxd/...`,
		timeout: 45 * time.Second,
	},
	"policy-validate": {
		name:    "policy-validate",
		bin:     "go",
		args:    []string{"run", "./cmd/sandboxd", "policy", "validate", "--all"},
		display: "go run ./cmd/sandboxd policy validate --all",
		timeout: 30 * time.Second,
	},
	"run-policy-tests": {
		name:    "run-policy-tests",
		bin:     "go",
		args:    []string{"test", "-race", "-v", "./internal/policy/..."},
		display: "go test -race -v ./internal/policy/...",
		timeout: 45 * time.Second,
	},
	"run-proxy-tests": {
		name:    "run-proxy-tests",
		bin:     "go",
		args:    []string{"test", "-race", "-v", "./internal/proxy/..."},
		display: "go test -race -v ./internal/proxy/...",
		timeout: 45 * time.Second,
	},
	"run-state-tests": {
		name:    "run-state-tests",
		bin:     "go",
		args:    []string{"test", "-race", "-v", "./internal/state/...", "./internal/storage/..."},
		display: "go test -race -v ./internal/state/... ./internal/storage/...",
		timeout: 45 * time.Second,
	},
	"run-workflow-mtls-tests": {
		name:    "run-workflow-mtls-tests",
		bin:     "go",
		args:    []string{"test", "-race", "-v", "./internal/workflow/...", "./cmd/sandboxd/...", "./examples/02-polyglot-3-services/workflow/..."},
		display: "go test -race -v ./internal/workflow/... ./cmd/sandboxd/... ./examples/02-polyglot-3-services/workflow/...",
		timeout: 45 * time.Second,
	},
	"audit-verify": {
		name:    "audit-verify",
		bin:     "go",
		args:    []string{"run", "./cmd/sandboxd", "audit", "verify", "--db", "var/audit.db"},
		display: "go run ./cmd/sandboxd audit verify --db var/audit.db",
		timeout: 30 * time.Second,
	},
	"audit-tamper-demo": {
		name:    "audit-tamper-demo",
		bin:     "go",
		args:    []string{"test", "-race", "-v", "-run", "Tamper|Truncate|Forge|Concurrent|Witness", "./internal/audit/..."},
		display: `go test -race -v -run "Tamper|Truncate|Forge|Concurrent|Witness" ./internal/audit/...`,
		timeout: 45 * time.Second,
	},
	"run-audit-tel-tests": {
		name:    "run-audit-tel-tests",
		bin:     "go",
		args:    []string{"test", "-race", "-v", "./internal/audit/...", "./internal/telemetry/..."},
		display: "go test -race -v ./internal/audit/... ./internal/telemetry/...",
		timeout: 45 * time.Second,
	},
	"policy-synthesize": {
		name:    "policy-synthesize",
		bin:     "go",
		args:    []string{"run", "./cmd/sandboxd", "policy", "synthesize", "--db", "var/audit.db", "--profile", "level2-coding-workers"},
		display: "go run ./cmd/sandboxd policy synthesize --db var/audit.db --profile level2-coding-workers",
		timeout: 30 * time.Second,
		special: "policy-synthesize",
	},
	"run-all-tests": {
		name:    "run-all-tests",
		bin:     "go",
		args:    []string{"test", "-race", "-count=1", "./..."},
		display: "go test -race -count=1 ./...",
		timeout: 90 * time.Second,
	},
}

type runningSignals struct {
	Running    bool   `json:"running"`
	LastAction string `json:"lastAction"`
	LastStatus string `json:"lastStatus"`
}

type doneSignals struct {
	Running        bool   `json:"running"`
	LastAction     string `json:"lastAction"`
	LastStatus     string `json:"lastStatus"`
	LastDurationMs int64  `json:"lastDurationMs"`
}

type server struct {
	repoRoot string
	demoDir  string
	runner   cmdRunner                      // optional; defaults to real exec.CommandContext runner
	lookPath func(file string) (string, error) // optional; defaults to PATH-aware lookup
}

func newServer(repoRoot, demoDir string) *server {
	return &server{
		repoRoot: repoRoot,
		demoDir:  demoDir,
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runServer(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		slog.Error("demo server exited with error", "error", err)
		os.Exit(1)
	}
}

func runServer(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", defaultAddr, "TCP listen address (loopback-bound by default)")
	rootFlag := fs.String("root", defaultRoot, "repository root directory containing demo/ and go.mod")
	if err := fs.Parse(args); err != nil {
		return err
	}

	repoRoot, demoDir := resolveDirs(*rootFlag)
	if info, err := os.Stat(demoDir); err != nil || !info.IsDir() {
		slog.Warn("demo directory not found yet; HTML routes will return 404 until created", "demoDir", demoDir)
	}

	s := newServer(repoRoot, demoDir)

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", *addr, err)
	}

	reqBaseCtx, cancelReqBase := context.WithCancel(context.Background())
	defer cancelReqBase()

	srv := &http.Server{
		Addr:              *addr,
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return reqBaseCtx },
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	boundAddr := ln.Addr().String()
	slog.Info("DataStar presenter demo server listening",
		"addr", boundAddr,
		"url", "http://"+boundAddr,
		"root", repoRoot,
		"demo", demoDir)

	select {
	case <-ctx.Done():
		slog.Info("shutdown signal received; shutting down demo server", "timeout", shutdownTimeout)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Warn("graceful shutdown timed out; forcing close", "error", err)
			cancelReqBase()
			_ = srv.Close()
		}
		<-errCh
		return nil
	case serveErr := <-errCh:
		return serveErr
	}
}

// resolveDirs determines the repository root and demo/ asset directory relative to rootFlag.
func resolveDirs(rootFlag string) (repoRoot, demoDir string) {
	absRoot, err := filepath.Abs(rootFlag)
	if err != nil {
		absRoot = rootFlag
	}

	// 1. Standard layout: <root>/demo exists.
	candidate := filepath.Join(absRoot, "demo")
	if info, err := os.Stat(candidate); err == nil && info.IsDir() {
		return absRoot, candidate
	}

	// 2. User pointed --root directly at the demo/ directory itself.
	if filepath.Base(absRoot) == "demo" {
		if info, err := os.Stat(absRoot); err == nil && info.IsDir() {
			return filepath.Dir(absRoot), absRoot
		}
	}

	// 3. When --root is default ".", walk up a few parent directories to locate demo/.
	if rootFlag == "." {
		dir := absRoot
		for i := 0; i < 5; i++ {
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
			c := filepath.Join(dir, "demo")
			if info, err := os.Stat(c); err == nil && info.IsDir() {
				return dir, c
			}
		}
	}

	return absRoot, candidate
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path

	switch {
	case strings.HasPrefix(p, "/assets/"):
		s.handleAsset(w, r)

	case p == "/":
		s.handleHTMLFile(w, r, filepath.Join(s.demoDir, "index.html"))

	case p == "/page/0":
		if !allowReadMethods(w, r, "GET, HEAD") {
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)

	case strings.HasPrefix(p, "/page/"):
		if strings.Contains(p, "..") || strings.Contains(r.URL.EscapedPath(), "..") {
			http.Error(w, "forbidden: invalid page path\n", http.StatusForbidden)
			return
		}
		if !allowReadMethods(w, r, "GET, HEAD") {
			return
		}
		file, ok := pageFiles[p]
		if !ok {
			http.Error(w, "404 page not found\n", http.StatusNotFound)
			return
		}
		s.handleHTMLFile(w, r, filepath.Join(s.demoDir, "pages", file))

	case p == "/api/doctor":
		if !allowActionMethods(w, r) {
			return
		}
		s.handleActionSSE(w, r, "doctor")

	case strings.HasPrefix(p, "/api/action/"):
		if !allowActionMethods(w, r) {
			return
		}
		name := strings.TrimPrefix(p, "/api/action/")
		s.handleActionSSE(w, r, name)

	default:
		http.Error(w, "404 page not found\n", http.StatusNotFound)
	}
}

func allowReadMethods(w http.ResponseWriter, r *http.Request, allow string) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", allow)
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func allowActionMethods(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func (s *server) handleHTMLFile(w http.ResponseWriter, r *http.Request, filePath string) {
	if !allowReadMethods(w, r, "GET, HEAD") {
		return
	}
	if strings.Contains(filePath, "..") {
		http.Error(w, "forbidden: invalid path\n", http.StatusForbidden)
		return
	}

	f, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			http.Error(w, "404 page not found\n", http.StatusNotFound)
			return
		}
		http.Error(w, "failed to read page\n", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.Error(w, "404 page not found\n", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func (s *server) handleAsset(w http.ResponseWriter, r *http.Request) {
	if !allowReadMethods(w, r, "GET, HEAD") {
		return
	}

	escaped := r.URL.EscapedPath()
	if strings.Contains(escaped, "..") || strings.Contains(r.URL.Path, "..") {
		http.Error(w, "forbidden: path traversal rejected\n", http.StatusForbidden)
		return
	}

	rel := strings.TrimPrefix(r.URL.Path, "/assets/")
	if rel == "" {
		http.Error(w, "404 asset not found\n", http.StatusNotFound)
		return
	}
	if rel == "." || rel == ".." || strings.ContainsAny(rel, "/\\\x00") || filepath.Base(rel) != rel {
		http.Error(w, "forbidden: invalid asset path\n", http.StatusForbidden)
		return
	}

	absAssets, err := filepath.Abs(filepath.Join(s.demoDir, "assets"))
	if err != nil {
		http.Error(w, "internal server error\n", http.StatusInternalServerError)
		return
	}
	absTarget, err := filepath.Abs(filepath.Join(absAssets, rel))
	if err != nil || filepath.Dir(absTarget) != absAssets {
		http.Error(w, "forbidden: asset outside assets directory\n", http.StatusForbidden)
		return
	}

	// Confine symlinks as well so a symlink inside demo/assets/ cannot escape.
	if evalAssets, err1 := filepath.EvalSymlinks(absAssets); err1 == nil {
		if evalTarget, err2 := filepath.EvalSymlinks(absTarget); err2 == nil {
			if filepath.Dir(evalTarget) != evalAssets {
				http.Error(w, "forbidden: asset escapes assets directory\n", http.StatusForbidden)
				return
			}
		}
	}

	f, err := os.Open(absTarget)
	if err != nil {
		if os.IsNotExist(err) {
			http.Error(w, "404 asset not found\n", http.StatusNotFound)
			return
		}
		http.Error(w, "failed to read asset\n", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.Error(w, "404 asset not found\n", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", contentTypeForAsset(rel))
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func contentTypeForAsset(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".json", ".map":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	default:
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

// --- DataStar v1.0.5 SSE helpers -------------------------------------------

func setSSEHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
}

// writePatchElements writes a DataStar v1.0.5 `datastar-patch-elements` SSE event.
// Every line of htmlFragment is prefixed with `data: elements ` followed by a blank line and flush.
func writePatchElements(w io.Writer, flusher http.Flusher, htmlFragment string) error {
	var sb strings.Builder
	sb.WriteString("event: datastar-patch-elements\n")
	normalized := strings.ReplaceAll(htmlFragment, "\r\n", "\n")
	normalized = strings.TrimSuffix(normalized, "\n")
	for _, line := range strings.Split(normalized, "\n") {
		sb.WriteString("data: elements ")
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	sb.WriteByte('\n')
	if _, err := io.WriteString(w, sb.String()); err != nil {
		return err
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}

// writePatchSignals marshals jsonObj to JSON and writes a DataStar v1.0.5 `datastar-patch-signals` SSE event.
func writePatchSignals(w io.Writer, flusher http.Flusher, jsonObj any) error {
	payload, err := json.Marshal(jsonObj)
	if err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("event: datastar-patch-signals\n")
	sb.WriteString("data: signals ")
	sb.Write(payload)
	sb.WriteString("\n\n")
	if _, err := io.WriteString(w, sb.String()); err != nil {
		return err
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}

// --- Allowlisted SSE Action Execution --------------------------------------

func (s *server) handleActionSSE(w http.ResponseWriter, r *http.Request, name string) {
	spec, ok := allowedActions[name]
	if !ok {
		http.Error(w, "404 action not found\n", http.StatusNotFound)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported\n", http.StatusInternalServerError)
		return
	}

	setSSEHeaders(w)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	displayCmd := spec.display
	if spec.special == "doctor" {
		displayCmd = s.doctorDisplayCommand()
	}

	// Send immediate "Running <cmd>..." patch + RUNNING signal before starting execution.
	_ = rc.SetWriteDeadline(time.Now().Add(sseWriteDeadline))
	if err := writePatchElements(w, flusher, renderRunningOutput(displayCmd)); err != nil {
		return
	}
	if err := writePatchSignals(w, flusher, runningSignals{
		Running:    true,
		LastAction: name,
		LastStatus: "RUNNING",
	}); err != nil {
		return
	}
	_ = rc.SetWriteDeadline(time.Time{})

	cmdCtx, cancel := context.WithTimeout(r.Context(), spec.timeout)
	defer cancel()

	start := time.Now()
	rawOut, runErr := s.executeAction(cmdCtx, spec)
	durationMs := time.Since(start).Milliseconds()

	status := "PASS"
	var presenterNote string
	cleanOut := stripANSI(string(rawOut))

	if runErr != nil {
		status = "FAIL"
		if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) {
			cleanOut = appendNote(cleanOut, fmt.Sprintf("ERROR: command timed out after %s", spec.timeout))
		} else if strings.TrimSpace(cleanOut) == "" {
			cleanOut = runErr.Error()
		} else if errors.Is(cmdCtx.Err(), context.Canceled) {
			cleanOut = appendNote(cleanOut, "ERROR: command canceled by client")
		}
	} else if spec.special == "policy-synthesize" && isEmptySynthesizeOutput(cleanOut) {
		status = "WARN"
		presenterNote = emptySynthesizePresenterNote()
		cleanOut = emptySynthesizeEnrichedOutput(cleanOut)
	}

	displayOut := boundOutput(cleanOut, maxOutputLines, maxOutputBytes)

	_ = rc.SetWriteDeadline(time.Now().Add(sseWriteDeadline))
	if err := writePatchElements(w, flusher, renderResultOutput(displayCmd, status, durationMs, displayOut, presenterNote)); err != nil {
		return
	}
	_ = writePatchSignals(w, flusher, doneSignals{
		Running:        false,
		LastAction:     name,
		LastStatus:     status,
		LastDurationMs: durationMs,
	})
	_ = rc.SetWriteDeadline(time.Time{})
}

func (s *server) executeAction(ctx context.Context, spec actionSpec) ([]byte, error) {
	if spec.special == "doctor" {
		return s.executeDoctor(ctx)
	}
	return s.runCommand(ctx, spec.bin, spec.args...)
}

func (s *server) runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.runner != nil {
		return s.runner(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = s.repoRoot
	cmd.Env = augmentedEnv()
	cmd.WaitDelay = 3 * time.Second
	return cmd.CombinedOutput()
}

func (s *server) findLookPath(file string) (string, error) {
	if s.lookPath != nil {
		return s.lookPath(file)
	}
	return lookPathInEnv(file, augmentedEnv())
}

func (s *server) sandboxdCommand() (bin string, prefixArgs []string, display string) {
	candidate := filepath.Join(s.repoRoot, "bin", "sandboxd")
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
		return "./bin/sandboxd", nil, "./bin/sandboxd"
	}
	return "go", []string{"run", "./cmd/sandboxd"}, "go run ./cmd/sandboxd"
}

func (s *server) doctorDisplayCommand() string {
	if _, err := s.findLookPath("mise"); err == nil {
		return "mise run doctor"
	}
	_, _, dispPrefix := s.sandboxdCommand()
	return fmt.Sprintf("%s policy validate --all && %s audit verify --db var/audit.db", dispPrefix, dispPrefix)
}

func (s *server) executeDoctor(ctx context.Context) ([]byte, error) {
	if _, err := s.findLookPath("mise"); err == nil {
		return s.runCommand(ctx, "mise", "run", "doctor")
	}

	// Fallback when mise is not on PATH: run policy validate --all + audit verify via sandboxd.
	bin, prefixArgs, dispPrefix := s.sandboxdCommand()
	var combined strings.Builder
	fmt.Fprintf(&combined, "=== AgentBaseline Sandbox Doctor (fallback via %s) ===\n", dispPrefix)

	valArgs := append(append([]string{}, prefixArgs...), "policy", "validate", "--all")
	out1, err1 := s.runCommand(ctx, bin, valArgs...)
	if err1 != nil && bin == "./bin/sandboxd" && s.runner == nil && isExecFormatError(err1) {
		bin = "go"
		prefixArgs = []string{"run", "./cmd/sandboxd"}
		dispPrefix = "go run ./cmd/sandboxd"
		valArgs = append(append([]string{}, prefixArgs...), "policy", "validate", "--all")
		out1, err1 = s.runCommand(ctx, bin, valArgs...)
		combined.Reset()
		fmt.Fprintf(&combined, "=== AgentBaseline Sandbox Doctor (fallback via %s) ===\n", dispPrefix)
	}

	fmt.Fprintf(&combined, "\n--- policy validate --all (%s policy validate --all) ---\n", dispPrefix)
	combined.Write(out1)
	if len(out1) > 0 && out1[len(out1)-1] != '\n' {
		combined.WriteByte('\n')
	}

	dbPath := filepath.Join(s.repoRoot, "var", "audit.db")
	fmt.Fprintf(&combined, "\n--- audit verify --db var/audit.db (%s audit verify --db var/audit.db) ---\n", dispPrefix)
	var err2 error
	if s.runner == nil {
		if _, statErr := os.Stat(dbPath); os.IsNotExist(statErr) {
			fmt.Fprintf(&combined, "[WARN] Audit ledger not created yet: %s (created on first daemon start)\n", dbPath)
			if err1 != nil {
				return []byte(combined.String()), fmt.Errorf("policy validate failed: %w", err1)
			}
			return []byte(combined.String()), nil
		}
	}

	auditArgs := append(append([]string{}, prefixArgs...), "audit", "verify", "--db", "var/audit.db")
	out2, runErr2 := s.runCommand(ctx, bin, auditArgs...)
	err2 = runErr2
	combined.Write(out2)
	if len(out2) > 0 && out2[len(out2)-1] != '\n' {
		combined.WriteByte('\n')
	}

	if err1 != nil {
		return []byte(combined.String()), fmt.Errorf("policy validate failed: %w", err1)
	}
	if err2 != nil {
		return []byte(combined.String()), fmt.Errorf("audit verify failed: %w", err2)
	}
	return []byte(combined.String()), nil
}

func isExecFormatError(err error) bool {
	return errors.Is(err, syscall.ENOEXEC)
}

// --- Environment & PATH helpers --------------------------------------------

// augmentedEnv returns os.Environ() with $HOME/go/bin prepended to PATH so
// user-installed Go/Temporal binaries are always found by subprocesses.
func augmentedEnv() []string {
	base := os.Environ()
	home := os.Getenv("HOME")
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}

	var curPath string
	pathIdx := -1
	hasNoColor := false
	for i, kv := range base {
		switch {
		case strings.HasPrefix(kv, "PATH="):
			curPath = strings.TrimPrefix(kv, "PATH=")
			pathIdx = i
		case strings.HasPrefix(kv, "NO_COLOR="):
			hasNoColor = true
		}
	}

	var parts []string
	addUnique := func(p string) {
		if p == "" {
			return
		}
		for _, existing := range parts {
			if existing == p {
				return
			}
		}
		parts = append(parts, p)
	}

	// Always prepend $HOME/go/bin first.
	if home != "" {
		addUnique(filepath.Join(home, "go", "bin"))
	}

	for _, p := range filepath.SplitList(curPath) {
		addUnique(p)
	}

	// Append standard fallback tool paths if missing from current PATH.
	if home != "" {
		miseShims := filepath.Join(home, ".local", "share", "mise", "shims")
		if info, err := os.Stat(miseShims); err == nil && info.IsDir() {
			addUnique(miseShims)
		}
	}
	if goRootBin := filepath.Join(runtime.GOROOT(), "bin"); goRootBin != "bin" {
		if info, err := os.Stat(goRootBin); err == nil && info.IsDir() {
			addUnique(goRootBin)
		}
	}
	if runtime.GOOS == "darwin" {
		const brewBin = "/opt/homebrew/bin"
		if info, err := os.Stat(brewBin); err == nil && info.IsDir() {
			addUnique(brewBin)
		}
	}

	newPath := strings.Join(parts, string(os.PathListSeparator))
	env := make([]string, len(base))
	copy(env, base)
	if pathIdx >= 0 {
		env[pathIdx] = "PATH=" + newPath
	} else {
		env = append(env, "PATH="+newPath)
	}
	if !hasNoColor {
		env = append(env, "NO_COLOR=1")
	}
	return env
}

func lookPathInEnv(file string, env []string) (string, error) {
	if strings.ContainsRune(file, os.PathSeparator) {
		info, err := os.Stat(file)
		if err != nil || info.IsDir() || info.Mode()&0111 == 0 {
			return "", exec.ErrNotFound
		}
		return file, nil
	}
	var pathVal string
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			pathVal = strings.TrimPrefix(kv, "PATH=")
			break
		}
	}
	for _, dir := range filepath.SplitList(pathVal) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, file)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			return candidate, nil
		}
	}
	return "", exec.ErrNotFound
}

// --- Output Sanitization, Bounding, and HTML Rendering ---------------------

func stripANSI(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && !((s[j] >= 0x40 && s[j] <= 0x7e)) {
				j++
			}
			if j < len(s) {
				i = j
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return strings.ReplaceAll(sb.String(), "\r\n", "\n")
}

func boundOutput(s string, maxLines, maxBytes int) string {
	if s == "" {
		return "(no output)"
	}
	truncated := false
	if len(s) > maxBytes {
		s = s[len(s)-maxBytes:]
		// Advance to next newline to avoid partial leading UTF-8/broken line.
		if idx := strings.IndexByte(s, '\n'); idx >= 0 && idx+1 < len(s) {
			s = s[idx+1:]
		}
		truncated = true
	}
	lines := strings.Split(s, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
		truncated = true
	}
	out := strings.Join(lines, "\n")
	if truncated {
		out = fmt.Sprintf("... [output truncated to last %d lines / %d KiB]\n%s", maxLines, maxBytes/1024, out)
	}
	return out
}

func appendNote(out, note string) string {
	if strings.TrimSpace(out) == "" {
		return note + "\n"
	}
	if strings.HasSuffix(out, "\n") {
		return out + note + "\n"
	}
	return out + "\n" + note + "\n"
}

func isEmptySynthesizeOutput(out string) bool {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return true
	}
	hasHeader := false
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "//") {
			if strings.HasPrefix(l, "// Synthesized candidate permits") {
				hasHeader = true
			}
			continue
		}
		return false
	}
	return hasHeader
}

func emptySynthesizePresenterNote() string {
	return "No sandbox egress observations have been recorded in var/audit.db yet for profile level2-coding-workers. " +
		"Run a live sandbox workload first, then execute: go run ./cmd/sandboxd policy synthesize --db var/audit.db --profile level2-coding-workers (or mise run policy-synthesize)."
}

const sampleSynthesizedCedarCandidate = `@id("synth-example-openai-chat")
permit(
    principal is Sandbox,
    action == Action::"POST",
    resource is Endpoint
) when {
    principal.profile == "level2-coding-workers" &&
    context.tls == true &&
    context.host == "api.openai.com" &&
    context.path == "/v1/chat/completions" &&
    context has model &&
    context.model == "gpt-4.1"
};
`

func emptySynthesizeEnrichedOutput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	var sb strings.Builder
	if trimmed != "" {
		sb.WriteString(trimmed)
		sb.WriteString("\n\n")
	}
	sb.WriteString("[NOTE] No sandbox egress observations have been recorded yet in var/audit.db for profile level2-coding-workers.\n")
	sb.WriteString("Run a live sandbox session first (e.g. mise run example-standalone or mise run example-polyglot), then run:\n")
	sb.WriteString("  go run ./cmd/sandboxd policy synthesize --db var/audit.db --profile level2-coding-workers\n")
	sb.WriteString("  # or: mise run policy-synthesize\n\n")
	sb.WriteString("Sample synthesized Cedar candidate once egress observations exist:\n")
	sb.WriteString("// Synthesized candidate permits for profile level2-coding-workers\n")
	sb.WriteString(sampleSynthesizedCedarCandidate)
	return sb.String()
}

func renderRunningOutput(displayCmd string) string {
	escCmd := html.EscapeString(displayCmd)
	return "<div id=\"live-output\">\n" +
		"<div class=\"card highlight\">\n" +
		"<div class=\"terminal-header\">\n" +
		"<span><span class=\"badge badge-info\">RUNNING</span> <code>$ " + escCmd + "</code></span>\n" +
		"<span style=\"color:var(--text-muted);font-family:var(--font-mono);font-size:0.78rem;\">executing...</span>\n" +
		"</div>\n" +
		"<pre>Running " + escCmd + "...</pre>\n" +
		"</div>\n" +
		"</div>"
}

func renderResultOutput(displayCmd, status string, durationMs int64, output, presenterNote string) string {
	badgeClass := "badge-allow"
	switch status {
	case "WARN":
		badgeClass = "badge-warn"
	case "FAIL":
		badgeClass = "badge-deny"
	}

	escCmd := html.EscapeString(displayCmd)
	escStatus := html.EscapeString(status)
	escOut := html.EscapeString(output)

	var sb strings.Builder
	sb.WriteString("<div id=\"live-output\">\n")
	sb.WriteString("<div class=\"card\">\n")
	sb.WriteString("<div class=\"terminal-header\">\n")
	sb.WriteString("<span><span class=\"badge " + badgeClass + "\">" + escStatus + "</span> <code>$ " + escCmd + "</code></span>\n")
	fmt.Fprintf(&sb, "<span style=\"color:var(--text-muted);font-family:var(--font-mono);font-size:0.78rem;\">%d ms</span>\n", durationMs)
	sb.WriteString("</div>\n")
	if presenterNote != "" {
		sb.WriteString("<div class=\"verdict warn\">" + html.EscapeString(presenterNote) + "</div>\n")
	}
	sb.WriteString("<pre>" + escOut + "</pre>\n")
	sb.WriteString("</div>\n")
	sb.WriteString("</div>")
	return sb.String()
}
