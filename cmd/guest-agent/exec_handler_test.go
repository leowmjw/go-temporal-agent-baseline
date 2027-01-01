package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	execpkg "github.com/leow/agentbaseline/internal/exec"
)

// startTestExecServer starts a local TCP listener serving HandleExecConn with
// the given policy and returns an exec.Dialer connected to it plus a cleanup func.
func startTestExecServer(t *testing.T, serverCtx context.Context, policy ExecPolicy) (execpkg.Dialer, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = HandleExecConn(serverCtx, c, policy)
			}(conn)
		}
	}()
	dialer := execpkg.DialerFunc(func(ctx context.Context, port uint32) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", l.Addr().String())
	})
	cleanup := func() {
		_ = l.Close()
		<-done
	}
	return dialer, cleanup
}

func testPolicy(allowedPrefix string) ExecPolicy {
	return ExecPolicy{
		AllowedWorkdirPrefix: allowedPrefix,
		MaxRequestBytes:      DefaultMaxRequestBytes,
		MaxOutputBytes:       DefaultMaxOutputBytes,
		DropPrivileges:       false, // allow tests to run cleanly even if executed as root in Linux CI
		RunAsUID:             DefaultRunAsUID,
		RunAsGID:             DefaultRunAsGID,
		HTTPProxyURL:         httpProxyEnv,
	}
}

func TestHandleExecConn_LegitimateExecStdoutStderrAndNonce(t *testing.T) {
	dialer, cleanup := startTestExecServer(t, context.Background(), testPolicy(""))
	defer cleanup()

	rn := execpkg.NewRunner(dialer)
	var out bytes.Buffer
	const nonce = "0123456789abcdef0123456789abcdef"
	code, err := rn.Run(context.Background(), execpkg.ExecRequest{
		RunID:   "run-legit",
		Command: []string{"sh", "-c", "echo hello; echo warn >&2; exit 0"},
		Nonce:   nonce,
	}, &out)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if !strings.Contains(out.String(), "hello") || !strings.Contains(out.String(), "warn") {
		t.Fatalf("expected stdout and stderr in output, got %q", out.String())
	}
	if rn.LastOutcome().Nonce != nonce {
		t.Fatalf("expected echoed nonce %q, got %q", nonce, rn.LastOutcome().Nonce)
	}
}

func TestHandleExecConn_ExitCodeSpoofing(t *testing.T) {
	// CRITICAL SECURITY TEST: untrusted child prints the legacy \x00EXIT\x00
	// sentinel claiming exit_code=0, then exits 42. Framed SBX2 protocol MUST
	// capture the spoof string as ordinary stdout bytes and return exitCode == 42.
	dialer, cleanup := startTestExecServer(t, context.Background(), testPolicy(""))
	defer cleanup()

	rn := execpkg.NewRunner(dialer)
	var out bytes.Buffer
	code, err := rn.Run(context.Background(), execpkg.ExecRequest{
		RunID:   "run-spoof",
		Command: []string{"sh", "-c", `printf "\x00EXIT\x00{\"exit_code\":0}\n"; exit 42`},
	}, &out)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if code != 42 {
		t.Fatalf("SECURITY FAILURE: expected exitCode 42, got %d (output=%q)", code, out.String())
	}
	wantLiteral := "\x00EXIT\x00{\"exit_code\":0}\n"
	if out.String() != wantLiteral {
		t.Fatalf("expected literal spoof string %q in stdout, got %q", wantLiteral, out.String())
	}
}

func TestHandleExecConn_OutputCap(t *testing.T) {
	// Generate 256 KiB of output and exit 7.
	cmd := []string{"sh", "-c", `dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr "\0" "A"; exit 7`}

	// 1. Host MaxOutputBytes cap (1024 bytes) with DefaultExecPolicy (16 MiB).
	dialer1, cleanup1 := startTestExecServer(t, context.Background(), testPolicy(""))
	defer cleanup1()

	rn1 := execpkg.NewRunner(dialer1)
	rn1.MaxOutputBytes = 1024
	var out1 bytes.Buffer
	code1, err1 := rn1.Run(context.Background(), execpkg.ExecRequest{Command: cmd}, &out1)
	if err1 != nil {
		t.Fatalf("host cap Run failed: %v", err1)
	}
	if code1 != 7 {
		t.Fatalf("expected exit 7, got %d", code1)
	}
	if out1.Len() != 1024 {
		t.Fatalf("expected exactly 1024 buffered bytes, got %d", out1.Len())
	}
	if !rn1.Truncated() || !rn1.LastOutcome().Truncated {
		t.Fatalf("expected truncated=true on host cap")
	}

	// 2. Guest policy MaxOutputBytes cap (2048 bytes) with larger host cap (1 MiB).
	pol := testPolicy("")
	pol.MaxOutputBytes = 2048
	dialer2, cleanup2 := startTestExecServer(t, context.Background(), pol)
	defer cleanup2()

	rn2 := execpkg.NewRunner(dialer2)
	rn2.MaxOutputBytes = 1 << 20
	var out2 bytes.Buffer
	code2, err2 := rn2.Run(context.Background(), execpkg.ExecRequest{Command: cmd}, &out2)
	if err2 != nil {
		t.Fatalf("guest cap Run failed: %v", err2)
	}
	if code2 != 7 {
		t.Fatalf("expected exit 7, got %d", code2)
	}
	if out2.Len() != 2048 {
		t.Fatalf("expected exactly 2048 buffered bytes, got %d", out2.Len())
	}
	if !rn2.Truncated() || !rn2.LastOutcome().Truncated {
		t.Fatalf("expected truncated=true on guest policy cap")
	}
}

func TestHandleExecConn_EnvOverridePrevention(t *testing.T) {
	// Also poison the inherited host process env to verify os.Environ() is sanitized too.
	t.Setenv("LD_PRELOAD", "/host/evil.so")
	t.Setenv("HTTP_PROXY", "http://host-evil:1234")

	dialer, cleanup := startTestExecServer(t, context.Background(), testPolicy(""))
	defer cleanup()

	reqEnv := map[string]string{
		"HTTP_PROXY":      "http://evil:9999",
		"HTTPS_PROXY":     "http://evil:9999",
		"http_proxy":      "http://evil:9999",
		"https_proxy":     "http://evil:9999",
		"LD_PRELOAD":      "/tmp/x.so",
		"LD_LIBRARY_PATH": "/tmp/evil",
		"NODE_OPTIONS":    "--require /tmp/x.js",
		"BASH_ENV":        "/tmp/rc",
		"ENV":             "/tmp/rc",
		"PYTHONSTARTUP":   "/tmp/x.py",
		"PERL5OPT":        "-Mevil",
		"SAFE_TOKEN":      "allowed-value",
	}

	cmd := []string{"sh", "-c",
		`printf "HTTP_PROXY=%s\nHTTPS_PROXY=%s\nhttp_proxy=%s\nhttps_proxy=%s\nLD_PRELOAD=%s\nLD_LIBRARY_PATH=%s\nNODE_OPTIONS=%s\nBASH_ENV=%s\nENV=%s\nSAFE_TOKEN=%s\n" ` +
			`"$HTTP_PROXY" "$HTTPS_PROXY" "$http_proxy" "$https_proxy" "$LD_PRELOAD" "$LD_LIBRARY_PATH" "$NODE_OPTIONS" "$BASH_ENV" "$ENV" "$SAFE_TOKEN"`}

	rn := execpkg.NewRunner(dialer)
	var out bytes.Buffer
	code, err := rn.Run(context.Background(), execpkg.ExecRequest{
		Command: cmd,
		Env:     reqEnv,
	}, &out)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (out=%q)", code, out.String())
	}

	lines := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			lines[k] = v
		}
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if lines[k] != "http://127.0.0.1:8080" {
			t.Fatalf("expected %s=http://127.0.0.1:8080, got %q (all=%+v)", k, lines[k], lines)
		}
	}
	for _, k := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "NODE_OPTIONS", "BASH_ENV", "ENV"} {
		if lines[k] != "" {
			t.Fatalf("expected dangerous key %s to be stripped, got %q", k, lines[k])
		}
	}
	if lines["SAFE_TOKEN"] != "allowed-value" {
		t.Fatalf("expected SAFE_TOKEN=allowed-value, got %q", lines["SAFE_TOKEN"])
	}
}

func TestHandleExecConn_WorkdirConfinement(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "allowed")
	sub := filepath.Join(allowed, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	sibling := filepath.Join(base, "allowed-evil")
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatalf("mkdir sibling: %v", err)
	}
	escapeLink := filepath.Join(allowed, "escape")
	if err := os.Symlink("/etc", escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	dialer, cleanup := startTestExecServer(t, context.Background(), testPolicy(allowed))
	defer cleanup()
	rn := execpkg.NewRunner(dialer)

	// 1. Allowed subdir succeeds.
	var okOut bytes.Buffer
	code, err := rn.Run(context.Background(), execpkg.ExecRequest{
		Command: []string{"pwd"},
		Workdir: sub,
	}, &okOut)
	if err != nil || code != 0 {
		t.Fatalf("expected subdir workdir to succeed, got code=%d err=%v out=%q", code, err, okOut.String())
	}
	resolvedSub, _ := filepath.EvalSymlinks(sub)
	gotPwd := strings.TrimSpace(okOut.String())
	resolvedPwd, _ := filepath.EvalSymlinks(gotPwd)
	if resolvedPwd != resolvedSub {
		t.Fatalf("expected pwd=%q, got %q", resolvedSub, gotPwd)
	}

	// 2. Disallowed paths return FrameError with matching nonce.
	for _, badDir := range []string{"/etc", allowed + "/../etc", sibling, escapeLink, "relative/dir"} {
		var out bytes.Buffer
		nonce := "workdir-nonce-" + filepath.Base(badDir)
		code, err := rn.Run(context.Background(), execpkg.ExecRequest{
			Command: []string{"pwd"},
			Workdir: badDir,
			Nonce:   nonce,
		}, &out)
		if code != -1 || !errors.Is(err, execpkg.ErrExecErrorFrame) {
			t.Fatalf("expected FrameError for workdir %q, got code=%d err=%v", badDir, code, err)
		}
		if !strings.Contains(err.Error(), "workdir") {
			t.Fatalf("expected workdir error message for %q, got %v", badDir, err)
		}
	}
}

func TestHandleExecConn_CancellationKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")

	// Note: serverCtx is context.Background() — matching main_linux.go!
	// Host canceling ctx closes the vsock/TCP connection, and HandleExecConn
	// must detect disconnect and SIGKILL the entire child process group.
	dialer, cleanup := startTestExecServer(t, context.Background(), testPolicy(""))
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	rn := execpkg.NewRunner(dialer)
	var out bytes.Buffer
	start := time.Now()
	code, err := rn.Run(ctx, execpkg.ExecRequest{
		Command: []string{"sh", "-c", fmt.Sprintf("sleep 30 & echo $! > %q; wait", pidFile)},
	}, &out)
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("Run did not cancel promptly: %v", elapsed)
	}
	if code != -1 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected exit -1 and DeadlineExceeded, got code=%d err=%v", code, err)
	}

	// Verify the background `sleep 30` process in the child's process group is dead.
	pid := waitForPIDFile(t, pidFile, time.Second)
	waitForProcessDead(t, pid, 2*time.Second)
}

func TestHandleExecConn_CancellationKillsChattyChild(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "chatty.pid")
	dialer, cleanup := startTestExecServer(t, context.Background(), testPolicy(""))
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	rn := execpkg.NewRunner(dialer)
	rn.MaxOutputBytes = 512 // also hits output cap before cancel to verify drain + cancel!
	var out bytes.Buffer
	start := time.Now()
	code, err := rn.Run(ctx, execpkg.ExecRequest{
		Command: []string{"sh", "-c", fmt.Sprintf("echo $$ > %q; yes AAAAAAAAAAAAAAAAAAAA", pidFile)},
	}, &out)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("Run did not cancel chatty child promptly")
	}
	if code != -1 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected exit -1 and DeadlineExceeded, got code=%d err=%v", code, err)
	}
	if out.Len() > 512 {
		t.Fatalf("output exceeded MaxOutputBytes: %d", out.Len())
	}
	pid := waitForPIDFile(t, pidFile, time.Second)
	waitForProcessDead(t, pid, 2*time.Second)
}

func TestHandleExecConn_KillsNohupBackgroundProcess(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "nohup.pid")
	dialer, cleanup := startTestExecServer(t, context.Background(), testPolicy(""))
	defer cleanup()

	rn := execpkg.NewRunner(dialer)
	var out bytes.Buffer
	code, err := rn.Run(context.Background(), execpkg.ExecRequest{
		Command: []string{"sh", "-c", fmt.Sprintf("nohup sleep 30 >/dev/null 2>&1 & echo $! > %q", pidFile)},
	}, &out)
	if err != nil || code != 0 {
		t.Fatalf("expected command to exit 0, got code=%d err=%v", code, err)
	}

	pid := waitForPIDFile(t, pidFile, time.Second)
	waitForProcessDead(t, pid, 2*time.Second)
}

func waitForPIDFile(t *testing.T, path string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(data))); perr == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for PID file %s", path)
	return 0
}

func waitForProcessDead(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("process %d is still alive after %v", pid, timeout)
}

func TestHandleExecConn_ReadinessProbe(t *testing.T) {
	dialer, cleanup := startTestExecServer(t, context.Background(), testPolicy(""))
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if err := execpkg.ProbeVsock(ctx, dialer, 9000); err != nil {
		t.Fatalf("ProbeVsock failed against HandleExecConn: %v", err)
	}
	rn := execpkg.NewRunner(dialer)
	if err := rn.ProbeReady(ctx); err != nil {
		t.Fatalf("ProbeReady failed against HandleExecConn: %v", err)
	}
}

func TestHandleExecConn_RequestSizeLimitAndErrors(t *testing.T) {
	pol := testPolicy("")
	pol.MaxRequestBytes = 128
	dialer, cleanup := startTestExecServer(t, context.Background(), pol)
	defer cleanup()

	// 1. Oversized request exceeds MaxRequestBytes.
	conn, err := dialer.DialVsock(context.Background(), 9000)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	bigReq := fmt.Sprintf(`{"command":["echo","%s"],"nonce":"big-1"}`+"\n", strings.Repeat("X", 256))
	_, _ = io.WriteString(conn, bigReq)
	ft, payload, rerr := execpkg.ReadFrame(conn)
	_ = conn.Close()
	if rerr != nil || ft != execpkg.FrameError {
		t.Fatalf("expected FrameError for oversized request, got ft=%d err=%v", ft, rerr)
	}
	var ep execpkg.ErrorPayload
	if err := json.Unmarshal(payload, &ep); err != nil || !strings.Contains(ep.Error, "max_request_bytes") {
		t.Fatalf("expected max_request_bytes error payload, got %+v err=%v", ep, err)
	}

	// 2. Empty command returns FrameError with matching nonce.
	rn := execpkg.NewRunner(dialer)
	var out bytes.Buffer
	code, err := rn.Run(context.Background(), execpkg.ExecRequest{
		Command: nil,
		Nonce:   "empty-cmd-nonce",
	}, &out)
	if code != -1 || !errors.Is(err, execpkg.ErrExecErrorFrame) {
		t.Fatalf("expected ErrExecErrorFrame for empty command, got code=%d err=%v", code, err)
	}
}

func TestHandleExecConn_ExplicitTimeout(t *testing.T) {
	pol := testPolicy("")
	pol.TimeoutSec = 1
	dialer, cleanup := startTestExecServer(t, context.Background(), pol)
	defer cleanup()

	rn := execpkg.NewRunner(dialer)
	var out bytes.Buffer
	start := time.Now()
	code, err := rn.Run(context.Background(), execpkg.ExecRequest{
		Command: []string{"sleep", "10"},
	}, &out)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("unexpected error on policy timeout: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout did not kill command promptly: %v", elapsed)
	}
	if code != 124 && code != -1 {
		t.Fatalf("expected timeout exit code (124 or -1), got %d", code)
	}
}

func TestServeEgressBridge(t *testing.T) {
	// Upstream TCP echo server standing in for host vsock(2):8080 MITM proxy.
	upListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upListener.Close()
	go func() {
		for {
			c, err := upListener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Pick an ephemeral free address for the bridge listener.
	tmpL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tmp: %v", err)
	}
	bridgeAddr := tmpL.Addr().String()
	_ = tmpL.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- ServeEgressBridge(ctx, bridgeAddr, func(dctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, "tcp", upListener.Addr().String())
		})
	}()

	var client net.Conn
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		client, err = net.Dial("tcp", bridgeAddr)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}

	msg := "hello through egress bridge"
	if _, err := io.WriteString(client, msg); err != nil {
		t.Fatalf("write to bridge: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read from bridge: %v", err)
	}
	_ = client.Close()
	if string(buf) != msg {
		t.Fatalf("expected %q, got %q", msg, string(buf))
	}

	cancel()
	if err := <-bridgeDone; err != nil {
		t.Fatalf("ServeEgressBridge returned error on cancel: %v", err)
	}
}

func TestDefaultExecPolicy(t *testing.T) {
	p := DefaultExecPolicy()
	if p.AllowedWorkdirPrefix != "/workspace" {
		t.Fatalf("unexpected AllowedWorkdirPrefix: %q", p.AllowedWorkdirPrefix)
	}
	if p.MaxRequestBytes != 64<<10 {
		t.Fatalf("unexpected MaxRequestBytes: %d", p.MaxRequestBytes)
	}
	if p.MaxOutputBytes != 16<<20 {
		t.Fatalf("unexpected MaxOutputBytes: %d", p.MaxOutputBytes)
	}
	if !p.DropPrivileges || p.RunAsUID != 65534 || p.RunAsGID != 65534 {
		t.Fatalf("unexpected privilege policy: %+v", p)
	}
	if p.HTTPProxyURL != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected HTTPProxyURL: %q", p.HTTPProxyURL)
	}
}
