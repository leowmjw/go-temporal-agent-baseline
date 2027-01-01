package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	execpkg "github.com/leow/agentbaseline/internal/exec"
)

const (
	hostCID      = 2                   // vsock context ID of the macOS host
	egressPort   = 8080                // host MITM egress proxy vsock port
	execPort     = 9000                // guest-agent exec vsock port
	egressAddr   = "127.0.0.1:8080"    // loopback endpoint guests dial
	httpProxyEnv = "http://" + egressAddr

	DefaultAllowedWorkdirPrefix       = "/workspace"
	DefaultMaxRequestBytes      int64 = 64 << 10  // 64 KiB
	DefaultMaxOutputBytes       int64 = 16 << 20 // 16 MiB
	DefaultRunAsUID             int   = 65534     // nobody
	DefaultRunAsGID             int   = 65534     // nogroup
)

// Guest-agent execution sentinel errors.
var (
	ErrRequestTooLarge = errors.New("guest-agent: request exceeds max_request_bytes")
	ErrInvalidRequest  = errors.New("guest-agent: invalid exec request")
)

// ExecPolicy defines security and resource bounds for guest command execution.
type ExecPolicy struct {
	AllowedWorkdirPrefix string
	MaxRequestBytes      int64
	MaxOutputBytes       int64
	DropPrivileges       bool
	RunAsUID             int
	RunAsGID             int
	TimeoutSec           int    // optional policy timeout ceiling in seconds
	HTTPProxyURL         string // defaults to DefaultHTTPProxyURL (http://127.0.0.1:8080)
}

// DefaultExecPolicy returns the hardened production policy for guest-agent.
func DefaultExecPolicy() ExecPolicy {
	return ExecPolicy{
		AllowedWorkdirPrefix: DefaultAllowedWorkdirPrefix,
		MaxRequestBytes:      DefaultMaxRequestBytes,
		MaxOutputBytes:       DefaultMaxOutputBytes,
		DropPrivileges:       true,
		RunAsUID:             DefaultRunAsUID,
		RunAsGID:             DefaultRunAsGID,
		HTTPProxyURL:         httpProxyEnv,
	}
}

// DialUpstreamFunc opens an upstream egress connection (e.g., vsock(2):8080 in
// the Linux microVM, or a test TCP listener on macOS).
type DialUpstreamFunc func(ctx context.Context) (net.Conn, error)

// ServeEgressBridge listens on listenAddr (default "127.0.0.1:8080") and
// bridges each accepted guest loopback connection to the host upstream proxy.
func ServeEgressBridge(ctx context.Context, listenAddr string, dialUpstream DialUpstreamFunc) error {
	if listenAddr == "" {
		listenAddr = egressAddr
	}
	l, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func(client net.Conn) {
			defer client.Close()
			up, err := dialUpstream(ctx)
			if err != nil {
				return
			}
			defer up.Close()
			BridgeConns(client, up)
		}(c)
	}
}

// BridgeConns bidirectionally proxies bytes between a and b until both sides
// finish or either side fails, ensuring no goroutines leak.
func BridgeConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyDir(a, b)
	go copyDir(b, a)
	wg.Wait()
}

// ServeExecListener accepts exec connections from l and dispatches each to
// HandleExecConn using policy. Closes l when ctx is canceled.
func ServeExecListener(ctx context.Context, l net.Listener, policy ExecPolicy) error {
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func(c net.Conn) {
			_ = HandleExecConn(ctx, c, policy)
		}(conn)
	}
}

// HandleExecConn serves a single host->guest execution or readiness probe
// connection over the spoof-proof SBX2 framed binary protocol.
func HandleExecConn(ctx context.Context, conn net.Conn, policy ExecPolicy) error {
	if conn == nil {
		return errors.New("guest-agent: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = conn.Close()
		})
	}
	defer closeConn()

	maxReqBytes := policy.MaxRequestBytes
	if maxReqBytes <= 0 {
		maxReqBytes = DefaultMaxRequestBytes
	}
	maxOutBytes := policy.MaxOutputBytes
	if maxOutBytes <= 0 {
		maxOutBytes = DefaultMaxOutputBytes
	}

	// 1. Read the single newline-delimited JSON request line within MaxRequestBytes.
	lr := io.LimitReader(conn, maxReqBytes+1)
	line, err := bufio.NewReader(lr).ReadBytes('\n')
	if err != nil {
		if !(errors.Is(err, io.EOF) && len(line) > 0) {
			if errors.Is(err, io.EOF) && len(line) == 0 {
				return fmt.Errorf("%w: empty request", ErrInvalidRequest)
			}
			_ = writeErrorFrame(conn, "", fmt.Sprintf("read request: %v", err))
			return fmt.Errorf("guest-agent: read request: %w", err)
		}
	}
	if int64(len(line)) > maxReqBytes {
		tooLargeErr := fmt.Errorf("%w: %d > %d", ErrRequestTooLarge, len(line), maxReqBytes)
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = writeErrorFrame(conn, "", tooLargeErr.Error())
		return tooLargeErr
	}

	var req execpkg.ExecRequest
	if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
		badJSONErr := fmt.Errorf("%w: json: %v", ErrInvalidRequest, err)
		_ = writeErrorFrame(conn, "", badJSONErr.Error())
		return badJSONErr
	}

	// 2. Handle readiness probe ping without spawning a subprocess.
	if len(req.Command) > 0 && req.Command[0] == execpkg.PingCommand {
		readyBytes, err := json.Marshal(execpkg.ReadyPayload{
			Ready: true,
			PID:   os.Getpid(),
			Nonce: req.Nonce,
		})
		if err != nil {
			return err
		}
		if err := execpkg.WriteFrame(conn, execpkg.FrameReady, readyBytes); err != nil {
			return fmt.Errorf("guest-agent: write ready frame: %w", err)
		}
		return nil
	}

	// 3. Validate command non-empty.
	if len(req.Command) == 0 || req.Command[0] == "" {
		emptyCmdErr := fmt.Errorf("%w: empty command", ErrInvalidRequest)
		_ = writeErrorFrame(conn, req.Nonce, emptyCmdErr.Error())
		return emptyCmdErr
	}

	// 4. Validate workdir confinement against AllowedWorkdirPrefix.
	if err := execpkg.ValidateWorkdir(req.Workdir, policy.AllowedWorkdirPrefix); err != nil {
		_ = writeErrorFrame(conn, req.Nonce, err.Error())
		return err
	}

	// 5. Validate and sanitize environment: strip dangerous dynamic-loader keys
	// and any caller-supplied proxy variables, then unconditionally set proxy vars.
	sanitizedCallerEnv, err := execpkg.ValidateAndSanitizeEnv(req.Env, nil)
	if err != nil {
		_ = writeErrorFrame(conn, req.Nonce, err.Error())
		return err
	}
	proxyURL := policy.HTTPProxyURL
	if proxyURL == "" {
		proxyURL = httpProxyEnv
	}
	env := buildSanitizedEnv(os.Environ(), sanitizedCallerEnv, proxyURL)

	// 6. Derive cancellable context with optional timeout and disconnect monitoring.
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	effTimeout := effectiveTimeoutSec(policy.TimeoutSec, req.TimeoutSec)
	var cmdCtx context.Context
	var cmdCancel context.CancelFunc
	if effTimeout > 0 {
		cmdCtx, cmdCancel = context.WithTimeout(connCtx, time.Duration(effTimeout)*time.Second)
	} else {
		cmdCtx, cmdCancel = context.WithCancel(connCtx)
	}
	defer cmdCancel()

	// Detect host disconnect immediately: the host keeps conn open until
	// FrameExit/FrameReady, so any EOF or read error after the initial request
	// line means the host closed the socket (e.g. on ctx cancellation).
	go func() {
		var tmp [1]byte
		for {
			n, rerr := conn.Read(tmp[:])
			if n > 0 {
				continue
			}
			if rerr != nil {
				cancel()
				return
			}
		}
	}()

	// 7. Configure isolated process group and optional Linux privilege drop.
	cmd := exec.CommandContext(cmdCtx, req.Command[0], req.Command[1:]...)
	cmd.Env = env
	if req.Workdir != "" {
		cmd.Dir = req.Workdir
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	applyPrivilegeDrop(cmd, policy)

	// Override Cancel so the entire process group (-pid) receives SIGKILL.
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = writeErrorFrame(conn, req.Nonce, fmt.Sprintf("stdout pipe: %v", err))
		return err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = writeErrorFrame(conn, req.Nonce, fmt.Sprintf("stderr pipe: %v", err))
		return err
	}

	if err := startCommand(cmd, policy); err != nil {
		exitCode := 126
		if errors.Is(err, exec.ErrNotFound) {
			exitCode = 127
		}
		msg := fmt.Sprintf("guest-agent: start: %v\n", err)
		_ = execpkg.WriteFrame(conn, execpkg.FrameStderr, []byte(msg))
		_ = writeExitFrame(conn, req.Nonce, exitCode, false)
		return nil
	}

	pid := cmd.Process.Pid
	if cmdCtx.Err() != nil {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}

	procDone := make(chan struct{})
	killDone := make(chan struct{})
	go func() {
		defer close(killDone)
		select {
		case <-cmdCtx.Done():
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		case <-procDone:
		}
	}()

	// Respect both policy.MaxOutputBytes and optional tighter req.MaxOutputBytes.
	if req.MaxOutputBytes > 0 && req.MaxOutputBytes < maxOutBytes {
		maxOutBytes = req.MaxOutputBytes
	}

	var wg sync.WaitGroup
	var writeMu sync.Mutex
	var emitted atomic.Int64
	var truncated atomic.Bool
	var writeFailed atomic.Bool

	wg.Add(2)
	go func() {
		defer wg.Done()
		streamPipe(stdoutPipe, execpkg.FrameStdout, conn, &writeMu, maxOutBytes, &emitted, &truncated, &writeFailed, cancel)
	}()
	go func() {
		defer wg.Done()
		streamPipe(stderrPipe, execpkg.FrameStderr, conn, &writeMu, maxOutBytes, &emitted, &truncated, &writeFailed, cancel)
	}()
	wg.Wait()

	waitErr := cmd.Wait()
	close(procDone)
	<-killDone
	// Ensure no lingering background/nohup descendants remain in the child's process group.
	_ = syscall.Kill(-pid, syscall.SIGKILL)

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if writeFailed.Load() {
		return nil
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else if errors.Is(waitErr, context.DeadlineExceeded) {
			exitCode = 124
		} else {
			exitCode = 127
		}
	}
	if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) && exitCode == -1 {
		exitCode = 124
	}

	if err := writeExitFrame(conn, req.Nonce, exitCode, truncated.Load()); err != nil {
		return fmt.Errorf("guest-agent: write exit frame: %w", err)
	}
	return nil
}

func streamPipe(
	r io.Reader,
	frameType byte,
	conn net.Conn,
	writeMu *sync.Mutex,
	maxOutBytes int64,
	emitted *atomic.Int64,
	truncated *atomic.Bool,
	writeFailed *atomic.Bool,
	cancel context.CancelFunc,
) {
	buf := make([]byte, 32*1024) // 32 KiB chunks (strictly <= MaxFramePayload)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if writeFailed.Load() {
				if rerr != nil {
					return
				}
				continue
			}
			writeMu.Lock()
			if !writeFailed.Load() {
				rem := maxOutBytes - emitted.Load()
				if rem <= 0 {
					truncated.Store(true)
				} else {
					chunk := buf[:n]
					if int64(len(chunk)) > rem {
						chunk = chunk[:rem]
						truncated.Store(true)
					}
					if len(chunk) > 0 {
						if err := execpkg.WriteFrame(conn, frameType, chunk); err != nil {
							writeFailed.Store(true)
							cancel()
							writeMu.Unlock()
							return
						}
						emitted.Add(int64(len(chunk)))
					}
				}
			}
			writeMu.Unlock()
		}
		if rerr != nil {
			return
		}
	}
}

func writeExitFrame(conn net.Conn, nonce string, exitCode int, truncated bool) error {
	payload, err := json.Marshal(execpkg.ExitPayload{
		Nonce:     nonce,
		ExitCode:  exitCode,
		Truncated: truncated,
	})
	if err != nil {
		return err
	}
	return execpkg.WriteFrame(conn, execpkg.FrameExit, payload)
}

func writeErrorFrame(conn net.Conn, nonce, msg string) error {
	payload, err := json.Marshal(execpkg.ErrorPayload{
		Nonce: nonce,
		Error: msg,
	})
	if err != nil {
		return err
	}
	return execpkg.WriteFrame(conn, execpkg.FrameError, payload)
}

func effectiveTimeoutSec(policySec, reqSec int) int {
	if policySec > 0 && reqSec > 0 {
		if reqSec < policySec {
			return reqSec
		}
		return policySec
	}
	if policySec > 0 {
		return policySec
	}
	if reqSec > 0 {
		return reqSec
	}
	return 0
}

func buildSanitizedEnv(base []string, caller map[string]string, proxyURL string) []string {
	env := make([]string, 0, len(base)+len(caller)+4)
	idx := make(map[string]int, len(base)+len(caller)+4)

	set := func(k, v string) {
		entry := k + "=" + v
		if pos, exists := idx[k]; exists {
			env[pos] = entry
			return
		}
		idx[k] = len(env)
		env = append(env, entry)
	}

	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		if execpkg.IsDangerousEnvKey(k) || execpkg.IsProtectedProxyKey(k) {
			continue
		}
		if _, overridden := caller[k]; overridden {
			continue
		}
		set(k, v)
	}

	for k, v := range caller {
		if execpkg.IsDangerousEnvKey(k) || execpkg.IsProtectedProxyKey(k) {
			continue
		}
		set(k, v)
	}

	if proxyURL != "" {
		set("HTTP_PROXY", proxyURL)
		set("HTTPS_PROXY", proxyURL)
		set("http_proxy", proxyURL)
		set("https_proxy", proxyURL)
	}
	return env
}
