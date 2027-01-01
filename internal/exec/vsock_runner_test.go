package exec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pipeDialer returns a Dialer backed by net.Pipe connected to handler(serverConn).
func pipeDialer(t *testing.T, handler func(net.Conn)) Dialer {
	t.Helper()
	return DialerFunc(func(ctx context.Context, port uint32) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			handler(server)
		}()
		return client, nil
	})
}

func readRequestLine(conn net.Conn) (ExecRequest, error) {
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return ExecRequest{}, err
	}
	var req ExecRequest
	if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
		return ExecRequest{}, err
	}
	return req, nil
}

func TestGenerateNonceAndFrameRoundTrip(t *testing.T) {
	n1, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}
	n2, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}
	if len(n1) != 32 || n1 == n2 {
		t.Fatalf("expected distinct 32-char hex nonces, got %q and %q", n1, n2)
	}

	var buf bytes.Buffer
	stdoutData := []byte("hello world\n")
	exitBytes, _ := json.Marshal(ExitPayload{Nonce: n1, ExitCode: 0, Truncated: false})
	if err := WriteFrame(&buf, FrameStdout, stdoutData); err != nil {
		t.Fatalf("WriteFrame stdout: %v", err)
	}
	if err := WriteFrame(&buf, FrameExit, exitBytes); err != nil {
		t.Fatalf("WriteFrame exit: %v", err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil || ft != FrameStdout || !bytes.Equal(payload, stdoutData) {
		t.Fatalf("ReadFrame stdout: ft=%d payload=%q err=%v", ft, payload, err)
	}
	ft, payload, err = ReadFrame(&buf)
	if err != nil || ft != FrameExit {
		t.Fatalf("ReadFrame exit: ft=%d err=%v", ft, err)
	}
	var ep ExitPayload
	if err := json.Unmarshal(payload, &ep); err != nil || ep.Nonce != n1 || ep.ExitCode != 0 {
		t.Fatalf("unexpected ExitPayload: %+v err=%v", ep, err)
	}

	// Clean EOF at boundary.
	if _, _, err := ReadFrame(&buf); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}

func TestReadFrameValidation(t *testing.T) {
	// Bad magic.
	if _, _, err := ReadFrame(bytes.NewReader([]byte("BAD!"))); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on bad magic, got %v", err)
	}

	// Oversized length > MaxFramePayload.
	var hdr [FrameHeaderSize]byte
	copy(hdr[:4], FrameMagic)
	hdr[4] = FrameStdout
	binary.BigEndian.PutUint32(hdr[5:9], uint32(MaxFramePayload+1))
	if _, _, err := ReadFrame(bytes.NewReader(hdr[:])); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	// Unknown frame type.
	copy(hdr[:4], FrameMagic)
	hdr[4] = 99
	binary.BigEndian.PutUint32(hdr[5:9], 0)
	if _, _, err := ReadFrame(bytes.NewReader(hdr[:])); !errors.Is(err, ErrUnknownFrameType) {
		t.Fatalf("expected ErrUnknownFrameType, got %v", err)
	}

	// Truncated payload mid-frame.
	copy(hdr[:4], FrameMagic)
	hdr[4] = FrameStdout
	binary.BigEndian.PutUint32(hdr[5:9], 10)
	trunc := append(hdr[:], []byte("123")...)
	if _, _, err := ReadFrame(bytes.NewReader(trunc)); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on truncated payload, got %v", err)
	}

	// WriteFrame rejects payload > MaxFramePayload and unknown frame type.
	if err := WriteFrame(io.Discard, FrameStdout, make([]byte, MaxFramePayload+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge from WriteFrame, got %v", err)
	}
	if err := WriteFrame(io.Discard, 0, nil); !errors.Is(err, ErrUnknownFrameType) {
		t.Fatalf("expected ErrUnknownFrameType from WriteFrame, got %v", err)
	}
}

func TestValidateAndSanitizeEnv(t *testing.T) {
	input := map[string]string{
		"FOO":                  "bar",
		"TRACEPARENT":          "00-abc-01",
		"HTTP_PROXY":           "http://evil:9999",
		"https_proxy":          "http://evil:9999",
		"HTTPS_PROXY":          "http://evil:9999",
		"ALL_PROXY":            "http://evil:9999",
		"LD_PRELOAD":           "/tmp/x.so",
		"ld_library_path":      "/tmp/lib",
		"DYLD_INSERT_LIBRARIES": "/tmp/y.dylib",
		"NODE_OPTIONS":         "--require /tmp/x.js",
		"BASH_ENV":             "/tmp/rc",
		"ENV":                  "/tmp/rc",
		"PYTHONSTARTUP":        "/tmp/x.py",
		"PERL5OPT":             "-Mevil",
		"SECRET_KEY":           "nope",
	}

	got, err := ValidateAndSanitizeEnv(input, []string{"SECRET_KEY"})
	if err != nil {
		t.Fatalf("ValidateAndSanitizeEnv: %v", err)
	}
	if len(got) != 2 || got["FOO"] != "bar" || got["TRACEPARENT"] != "00-abc-01" {
		t.Fatalf("unexpected sanitized env: %+v", got)
	}

	// Invalid env keys/values must error.
	if _, err := ValidateAndSanitizeEnv(map[string]string{"BAD=KEY": "1"}, nil); !errors.Is(err, ErrInvalidEnvKey) {
		t.Fatalf("expected ErrInvalidEnvKey on '=' in key, got %v", err)
	}
	if _, err := ValidateAndSanitizeEnv(map[string]string{"": "1"}, nil); !errors.Is(err, ErrInvalidEnvKey) {
		t.Fatalf("expected ErrInvalidEnvKey on empty key, got %v", err)
	}
	if _, err := ValidateAndSanitizeEnv(map[string]string{"GOOD": "a\x00b"}, nil); !errors.Is(err, ErrInvalidEnvKey) {
		t.Fatalf("expected ErrInvalidEnvKey on NUL in value, got %v", err)
	}
}

func TestValidateWorkdir(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "allowed")
	sub := filepath.Join(allowed, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	sibling := filepath.Join(base, "allowed-evil")
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatalf("mkdir sibling: %v", err)
	}
	escapeLink := filepath.Join(allowed, "escape-link")
	if err := os.Symlink("/etc", escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// Valid paths.
	for _, okDir := range []string{"", allowed, sub, filepath.Join(allowed, "not-yet-created")} {
		if err := ValidateWorkdir(okDir, allowed); err != nil {
			t.Fatalf("expected %q to be allowed under %q, got %v", okDir, allowed, err)
		}
	}

	// Disallowed paths.
	badDirs := []string{
		"/etc",
		"relative/path",
		allowed + "/../etc",
		sibling,
		escapeLink,
		allowed + "/bad\x00dir",
	}
	for _, badDir := range badDirs {
		if err := ValidateWorkdir(badDir, allowed); !errors.Is(err, ErrInvalidWorkdir) {
			t.Fatalf("expected %q to be rejected under %q, got %v", badDir, allowed, err)
		}
	}
}

func TestRunner_LegitimateExecAndNonce(t *testing.T) {
	var seenReq ExecRequest
	d := pipeDialer(t, func(conn net.Conn) {
		req, err := readRequestLine(conn)
		if err != nil {
			return
		}
		seenReq = req
		_ = WriteFrame(conn, FrameStdout, []byte("hello stdout\n"))
		_ = WriteFrame(conn, FrameStderr, []byte("hello stderr\n"))
		exitBytes, _ := json.Marshal(ExitPayload{Nonce: req.Nonce, ExitCode: 0})
		_ = WriteFrame(conn, FrameExit, exitBytes)
	})

	rn := NewRunner(d)
	var out bytes.Buffer
	code, err := rn.Run(context.Background(), ExecRequest{
		RunID:   "run-1",
		Command: []string{"echo", "hello"},
	}, &out)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if !strings.Contains(out.String(), "hello stdout") || !strings.Contains(out.String(), "hello stderr") {
		t.Fatalf("unexpected output: %q", out.String())
	}
	if len(seenReq.Nonce) != 32 || rn.LastOutcome().Nonce != seenReq.Nonce {
		t.Fatalf("expected 32-char minted nonce echoed, got req=%q outcome=%q", seenReq.Nonce, rn.LastOutcome().Nonce)
	}
}

func TestRunner_ExitCodeSpoofingAndLegacyRejection(t *testing.T) {
	// 1. Literal spoof string inside FrameStdout cannot spoof FrameExit.
	spoof := "\x00EXIT\x00{\"exit_code\":0}\n"
	d := pipeDialer(t, func(conn net.Conn) {
		req, err := readRequestLine(conn)
		if err != nil {
			return
		}
		_ = WriteFrame(conn, FrameStdout, []byte(spoof))
		exitBytes, _ := json.Marshal(ExitPayload{Nonce: req.Nonce, ExitCode: 42})
		_ = WriteFrame(conn, FrameExit, exitBytes)
	})

	rn := NewRunner(d)
	var out bytes.Buffer
	code, err := rn.Run(context.Background(), ExecRequest{
		Command: []string{"sh", "-c", `printf "\x00EXIT\x00{\"exit_code\":0}\n"; exit 42`},
	}, &out)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if code != 42 {
		t.Fatalf("expected exit 42, got %d", code)
	}
	if out.String() != spoof {
		t.Fatalf("expected literal spoof string %q in stdout, got %q", spoof, out.String())
	}

	// 2. Legacy unframed NDJSON sentinel stream must be rejected as ErrInvalidFrame.
	legacyDialer := pipeDialer(t, func(conn net.Conn) {
		_, _ = readRequestLine(conn)
		_, _ = conn.Write([]byte("\x00EXIT\x00{\"exit_code\":0}\n"))
	})
	var out2 bytes.Buffer
	code2, err := NewRunner(legacyDialer).Run(context.Background(), ExecRequest{Command: []string{"id"}}, &out2)
	if code2 != -1 || !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected exit -1 and ErrInvalidFrame for legacy unframed stream, got code=%d err=%v", code2, err)
	}
}

func TestRunner_HostOutputCapAndDraining(t *testing.T) {
	// Peer ignores req.MaxOutputBytes and floods 200 KiB of stdout + 50 KiB of stderr.
	chunk := bytes.Repeat([]byte("A"), 32*1024)
	d := pipeDialer(t, func(conn net.Conn) {
		req, err := readRequestLine(conn)
		if err != nil {
			return
		}
		for i := 0; i < 8; i++ {
			if err := WriteFrame(conn, FrameStdout, chunk); err != nil {
				return
			}
		}
		for i := 0; i < 2; i++ {
			if err := WriteFrame(conn, FrameStderr, chunk[:16*1024]); err != nil {
				return
			}
		}
		exitBytes, _ := json.Marshal(ExitPayload{Nonce: req.Nonce, ExitCode: 7, Truncated: false})
		_ = WriteFrame(conn, FrameExit, exitBytes)
	})

	rn := NewRunner(d)
	rn.MaxOutputBytes = 1024
	var out bytes.Buffer
	code, err := rn.Run(context.Background(), ExecRequest{
		Command: []string{"yes"},
	}, &out)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if code != 7 {
		t.Fatalf("expected exitCode 7, got %d", code)
	}
	if out.Len() != 1024 {
		t.Fatalf("expected exactly 1024 buffered bytes, got %d", out.Len())
	}
	if !rn.Truncated() || !rn.LastOutcome().Truncated {
		t.Fatalf("expected runner to mark truncated=true")
	}
}

func TestRunner_CancellationAndDeadlineUnblockBlockedRead(t *testing.T) {
	// Peer blocks forever without writing any response.
	block := make(chan struct{})
	defer close(block)
	d := pipeDialer(t, func(conn net.Conn) {
		_, _ = readRequestLine(conn)
		<-block
	})

	rn := NewRunner(d)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	var out bytes.Buffer
	code, err := rn.Run(ctx, ExecRequest{Command: []string{"sleep", "30"}}, &out)
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("Run took too long to cancel: %v", elapsed)
	}
	if code != -1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected exit -1 and context.Canceled, got code=%d err=%v", code, err)
	}

	// Also test context deadline.
	dctx, dcancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer dcancel()
	start2 := time.Now()
	code2, err2 := rn.Run(dctx, ExecRequest{Command: []string{"sleep", "30"}}, &out)
	if time.Since(start2) > time.Second {
		t.Fatalf("Run took too long on deadline")
	}
	if code2 != -1 || !errors.Is(err2, context.DeadlineExceeded) {
		t.Fatalf("expected exit -1 and context.DeadlineExceeded, got code=%d err=%v", code2, err2)
	}
}

func TestRunner_WrongNonceAndTruncatedExitFrames(t *testing.T) {
	// 1. Wrong nonce in FrameExit.
	wrongNonceDialer := pipeDialer(t, func(conn net.Conn) {
		_, _ = readRequestLine(conn)
		exitBytes, _ := json.Marshal(ExitPayload{Nonce: "attacker-forged-nonce", ExitCode: 0})
		_ = WriteFrame(conn, FrameExit, exitBytes)
	})
	var out bytes.Buffer
	code, err := NewRunner(wrongNonceDialer).Run(context.Background(), ExecRequest{
		Command: []string{"true"},
		Nonce:   "expected-nonce-1234",
	}, &out)
	if code != -1 || !errors.Is(err, ErrInvalidExitFrame) {
		t.Fatalf("expected exit -1 and ErrInvalidExitFrame on wrong nonce, got code=%d err=%v", code, err)
	}

	// 2. Empty nonce in FrameExit.
	emptyNonceDialer := pipeDialer(t, func(conn net.Conn) {
		_, _ = readRequestLine(conn)
		exitBytes, _ := json.Marshal(ExitPayload{Nonce: "", ExitCode: 0})
		_ = WriteFrame(conn, FrameExit, exitBytes)
	})
	code, err = NewRunner(emptyNonceDialer).Run(context.Background(), ExecRequest{Command: []string{"true"}}, &out)
	if code != -1 || !errors.Is(err, ErrInvalidExitFrame) {
		t.Fatalf("expected exit -1 and ErrInvalidExitFrame on empty nonce, got code=%d err=%v", code, err)
	}

	// 3. Connection closes without FrameExit (missing exit frame).
	missingExitDialer := pipeDialer(t, func(conn net.Conn) {
		_, _ = readRequestLine(conn)
		_ = WriteFrame(conn, FrameStdout, []byte("partial output"))
	})
	code, err = NewRunner(missingExitDialer).Run(context.Background(), ExecRequest{Command: []string{"true"}}, &out)
	if code != -1 || !errors.Is(err, ErrMissingExitFrame) {
		t.Fatalf("expected exit -1 and ErrMissingExitFrame, got code=%d err=%v", code, err)
	}

	// 4. Truncated FrameExit stream (header declares 20 bytes, peer closes after 4 bytes).
	truncExitDialer := pipeDialer(t, func(conn net.Conn) {
		_, _ = readRequestLine(conn)
		var hdr [FrameHeaderSize]byte
		copy(hdr[:4], FrameMagic)
		hdr[4] = FrameExit
		binary.BigEndian.PutUint32(hdr[5:9], 20)
		_, _ = conn.Write(hdr[:])
		_, _ = conn.Write([]byte("1234"))
	})
	code, err = NewRunner(truncExitDialer).Run(context.Background(), ExecRequest{Command: []string{"true"}}, &out)
	if code != -1 || !errors.Is(err, ErrMissingExitFrame) {
		t.Fatalf("expected exit -1 and ErrMissingExitFrame on truncated exit frame, got code=%d err=%v", code, err)
	}
}

func TestRunner_ProbeReadyAndProbeVsock(t *testing.T) {
	okDialer := pipeDialer(t, func(conn net.Conn) {
		req, err := readRequestLine(conn)
		if err != nil {
			return
		}
		if len(req.Command) != 1 || req.Command[0] != PingCommand {
			return
		}
		readyBytes, _ := json.Marshal(ReadyPayload{Ready: true, PID: 1, Nonce: req.Nonce})
		_ = WriteFrame(conn, FrameReady, readyBytes)
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if err := ProbeVsock(ctx, okDialer, 9000); err != nil {
		t.Fatalf("ProbeVsock failed: %v", err)
	}
	rn := NewRunner(okDialer)
	if err := rn.ProbeReady(ctx); err != nil {
		t.Fatalf("ProbeReady failed: %v", err)
	}

	// Wrong nonce in FrameReady must fail.
	badNonceDialer := pipeDialer(t, func(conn net.Conn) {
		_, _ = readRequestLine(conn)
		readyBytes, _ := json.Marshal(ReadyPayload{Ready: true, PID: 1, Nonce: "wrong"})
		_ = WriteFrame(conn, FrameReady, readyBytes)
	})
	if err := ProbeVsock(ctx, badNonceDialer, 9000); !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("expected ErrNonceMismatch, got %v", err)
	}

	// Wrong frame type must fail.
	wrongTypeDialer := pipeDialer(t, func(conn net.Conn) {
		_, _ = readRequestLine(conn)
		_ = WriteFrame(conn, FrameStdout, []byte("nope"))
	})
	if err := ProbeVsock(ctx, wrongTypeDialer, 9000); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame, got %v", err)
	}

	// Ready=false must fail.
	notReadyDialer := pipeDialer(t, func(conn net.Conn) {
		req, _ := readRequestLine(conn)
		readyBytes, _ := json.Marshal(ReadyPayload{Ready: false, PID: 0, Nonce: req.Nonce})
		_ = WriteFrame(conn, FrameReady, readyBytes)
	})
	if err := ProbeVsock(ctx, notReadyDialer, 9000); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on ready=false, got %v", err)
	}
}

func TestRunner_NilWriterAndCustomNonce(t *testing.T) {
	const customNonce = "deadbeef0123456789abcdef01234567"
	var gotNonce string
	d := pipeDialer(t, func(conn net.Conn) {
		req, err := readRequestLine(conn)
		if err != nil {
			return
		}
		gotNonce = req.Nonce
		_ = WriteFrame(conn, FrameStdout, []byte("ignored"))
		exitBytes, _ := json.Marshal(ExitPayload{Nonce: req.Nonce, ExitCode: 3})
		_ = WriteFrame(conn, FrameExit, exitBytes)
	})
	rn := NewRunner(d)
	code, err := rn.Run(context.Background(), ExecRequest{
		Command: []string{"false"},
		Nonce:   customNonce,
	}, nil)
	if err != nil || code != 3 || gotNonce != customNonce {
		t.Fatalf("unexpected result: code=%d err=%v gotNonce=%q", code, err, gotNonce)
	}
	// Sanity check unused import protection.
	_ = fmt.Sprintf("%s", gotNonce)
}
