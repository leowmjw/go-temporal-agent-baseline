// Package exec streams host->guest command requests over vsock port 9000
// using the spoof-proof SBX2 binary framed protocol.
package exec

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultExecPort is the guest-agent vsock command execution port.
	DefaultExecPort uint32 = 9000
	// DefaultMaxOutputBytes caps combined stdout+stderr buffered on the host at 4 MiB.
	DefaultMaxOutputBytes int64 = 4 << 20
)

// Internal aliases for protocol exit frame errors.
var (
	errInvalidExitFrame = ErrInvalidExitFrame
	errMissingExitFrame = ErrMissingExitFrame
)

// Dialer opens a connection to a guest vsock port. Implemented by the warm
// pool over vz.VirtioSocketDevice, and by TCP/pipe dialers in tests.
type Dialer interface {
	DialVsock(ctx context.Context, port uint32) (net.Conn, error)
}

// DialerFunc adapts a function to Dialer.
type DialerFunc func(ctx context.Context, port uint32) (net.Conn, error)

// DialVsock implements Dialer.
func (f DialerFunc) DialVsock(ctx context.Context, port uint32) (net.Conn, error) {
	return f(ctx, port)
}

// RunOutcome records the verified result of a guest command execution.
type RunOutcome struct {
	ExitCode     int
	Truncated    bool
	Nonce        string
	BytesWritten int64
}

// Runner executes commands inside a bound guest via its vsock dialer.
type Runner struct {
	Dial           Dialer
	Port           uint32 // defaults to 9000
	MaxOutputBytes int64  // defaults to DefaultMaxOutputBytes (4 MiB)

	truncated   atomic.Bool
	outcomeMu   sync.Mutex
	lastOutcome RunOutcome
}

// NewRunner builds a runner for the standard exec port (9000) with a default
// 4 MiB output cap.
func NewRunner(d Dialer) *Runner {
	return &Runner{
		Dial:           d,
		Port:           DefaultExecPort,
		MaxOutputBytes: DefaultMaxOutputBytes,
	}
}

// Truncated reports whether the most recent Run on this runner hit MaxOutputBytes.
func (rn *Runner) Truncated() bool {
	if rn == nil {
		return false
	}
	return rn.truncated.Load()
}

// LastOutcome returns the RunOutcome from the most recent Run on this runner.
func (rn *Runner) LastOutcome() RunOutcome {
	if rn == nil {
		return RunOutcome{}
	}
	rn.outcomeMu.Lock()
	defer rn.outcomeMu.Unlock()
	return rn.lastOutcome
}

// Run sends r to the guest and streams the bounded combined output to w,
// returning the verified guest process exit code.
func (rn *Runner) Run(ctx context.Context, r ExecRequest, w io.Writer) (int, error) {
	out, err := rn.RunWithOutcome(ctx, r, w)
	return out.ExitCode, err
}

// RunWithOutcome sends r to the guest over the SBX2 framed protocol, enforces
// MaxOutputBytes without host OOM, handles cancellation immediately, verifies
// the per-exec random Nonce on FrameExit, and returns the RunOutcome.
func (rn *Runner) RunWithOutcome(ctx context.Context, r ExecRequest, w io.Writer) (RunOutcome, error) {
	finish := func(out RunOutcome, err error) (RunOutcome, error) {
		if rn != nil {
			rn.truncated.Store(out.Truncated)
			rn.outcomeMu.Lock()
			rn.lastOutcome = out
			rn.outcomeMu.Unlock()
		}
		return out, err
	}

	if rn == nil || rn.Dial == nil {
		return finish(RunOutcome{ExitCode: -1}, errors.New("exec: nil runner or dialer"))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return finish(RunOutcome{ExitCode: -1}, fmt.Errorf("exec: canceled: %w", err))
	}

	port := rn.Port
	if port == 0 {
		port = DefaultExecPort
	}

	req := r
	if req.Nonce == "" {
		nonce, err := GenerateNonce()
		if err != nil {
			return finish(RunOutcome{ExitCode: -1}, err)
		}
		req.Nonce = nonce
	}

	// Compute effective host output cap (defaults to 4 MiB).
	maxOut := rn.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputBytes
	}
	if req.MaxOutputBytes > 0 && req.MaxOutputBytes < maxOut {
		maxOut = req.MaxOutputBytes
	}
	// Propagate effective cap to the guest when the caller did not specify a
	// tighter one, so the guest can stop streaming excess bytes early too.
	if req.MaxOutputBytes <= 0 {
		req.MaxOutputBytes = maxOut
	}

	conn, err := rn.Dial.DialVsock(ctx, port)
	if err != nil {
		return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce}, fmt.Errorf("exec: dial guest: %w", err))
	}
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = conn.Close()
		})
	}
	defer closeConn()

	if dl, ok := ctx.Deadline(); ok {
		// Bias the socket deadline slightly ahead of ctx's deadline so deadline
		// timeouts map deterministically to context.DeadlineExceeded.
		netDL := dl
		if time.Until(dl) > 2*time.Millisecond {
			netDL = dl.Add(-time.Millisecond)
		}
		_ = conn.SetDeadline(netDL)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			closeConn()
		case <-done:
		}
	}()

	payload, err := json.Marshal(req)
	if err != nil {
		return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce}, err)
	}
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		if ctx.Err() != nil {
			return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce}, fmt.Errorf("exec: canceled: %w", ctx.Err()))
		}
		return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce}, fmt.Errorf("exec: send request: %w", err))
	}

	br := bufio.NewReader(conn)
	var written int64
	truncated := false
	var exitPayload ExitPayload
	var errPayload ErrorPayload

	for {
		ft, frameBytes, err := ReadFrame(br)
		if err != nil {
			if cerr := ctxCancelErr(ctx, err); cerr != nil {
				return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
					fmt.Errorf("exec: canceled: %w", cerr))
			}
			if errors.Is(err, io.EOF) {
				return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
					fmt.Errorf("%w: connection closed without FrameExit (nonce %q)", errMissingExitFrame, req.Nonce))
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
					fmt.Errorf("%w: truncated stream before FrameExit: %v", errMissingExitFrame, err))
			}
			return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
				fmt.Errorf("%w: %v", ErrInvalidFrame, err))
		}

		switch ft {
		case FrameStdout, FrameStderr:
			if len(frameBytes) == 0 {
				continue
			}
			remaining := maxOut - written
			if remaining <= 0 {
				truncated = true
				continue // drain remaining frames cleanly until FrameExit
			}
			chunk := frameBytes
			if int64(len(chunk)) > remaining {
				chunk = chunk[:remaining]
				truncated = true
			}
			if w != nil {
				n, werr := w.Write(chunk)
				written += int64(n)
				if werr != nil {
					return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
						fmt.Errorf("exec: write output: %w", werr))
				}
			} else {
				written += int64(len(chunk))
			}

		case FrameExit:
			if err := json.Unmarshal(frameBytes, &exitPayload); err != nil {
				return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
					fmt.Errorf("%w: decode: %v", errInvalidExitFrame, err))
			}
			if exitPayload.Nonce == "" || exitPayload.Nonce != req.Nonce {
				return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
					fmt.Errorf("%w: nonce mismatch (got %q, want %q)", errInvalidExitFrame, exitPayload.Nonce, req.Nonce))
			}
			if exitPayload.Truncated {
				truncated = true
			}
			return finish(RunOutcome{
				ExitCode:     exitPayload.ExitCode,
				Truncated:    truncated,
				Nonce:        req.Nonce,
				BytesWritten: written,
			}, nil)

		case FrameError:
			if err := json.Unmarshal(frameBytes, &errPayload); err != nil {
				return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
					fmt.Errorf("%w: decode error frame: %v", errInvalidExitFrame, err))
			}
			if errPayload.Nonce != req.Nonce {
				return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
					fmt.Errorf("%w: error frame nonce mismatch (got %q, want %q)", errInvalidExitFrame, errPayload.Nonce, req.Nonce))
			}
			return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
				fmt.Errorf("%w: %s", ErrExecErrorFrame, errPayload.Error))

		case FrameReady:
			return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
				fmt.Errorf("%w: unexpected FrameReady during command execution", ErrInvalidFrame))

		default:
			return finish(RunOutcome{ExitCode: -1, Nonce: req.Nonce, Truncated: truncated, BytesWritten: written},
				fmt.Errorf("%w: %d", ErrUnknownFrameType, ft))
		}
	}
}

// ProbeReady dials the configured vsock port and verifies guest-agent PID 1
// answers a readiness ping with a valid FrameReady carrying the matching nonce.
func (rn *Runner) ProbeReady(ctx context.Context) error {
	if rn == nil || rn.Dial == nil {
		return errors.New("exec: nil runner or dialer")
	}
	port := rn.Port
	if port == 0 {
		port = DefaultExecPort
	}
	return ProbeVsock(ctx, rn.Dial, port)
}

// ProbeVsock dials the given vsock port and sends a JSON readiness probe
// {"command":["__sbx_ping__"],"nonce":"..."} expecting FrameReady with a
// matching nonce.
func ProbeVsock(ctx context.Context, d Dialer, port uint32) error {
	if d == nil {
		return errors.New("exec: nil dialer")
	}
	if port == 0 {
		port = DefaultExecPort
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("exec: probe canceled: %w", err)
	}
	nonce, err := GenerateNonce()
	if err != nil {
		return err
	}
	conn, err := d.DialVsock(ctx, port)
	if err != nil {
		return fmt.Errorf("exec: probe dial guest: %w", err)
	}
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = conn.Close()
		})
	}
	defer closeConn()

	if dl, ok := ctx.Deadline(); ok {
		netDL := dl
		if time.Until(dl) > 2*time.Millisecond {
			netDL = dl.Add(-time.Millisecond)
		}
		_ = conn.SetDeadline(netDL)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			closeConn()
		case <-done:
		}
	}()

	req := ExecRequest{
		Command: []string{PingCommand},
		Nonce:   nonce,
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("exec: probe canceled: %w", ctx.Err())
		}
		return fmt.Errorf("exec: probe send: %w", err)
	}

	ft, respBytes, err := ReadFrame(conn)
	if err != nil {
		if cerr := ctxCancelErr(ctx, err); cerr != nil {
			return fmt.Errorf("exec: probe canceled: %w", cerr)
		}
		return fmt.Errorf("exec: probe read frame: %w", err)
	}
	if ft != FrameReady {
		return fmt.Errorf("%w: expected FrameReady (%d), got %d", ErrInvalidFrame, FrameReady, ft)
	}
	var ready ReadyPayload
	if err := json.Unmarshal(respBytes, &ready); err != nil {
		return fmt.Errorf("%w: decode ready payload: %v", ErrInvalidFrame, err)
	}
	if !ready.Ready {
		return fmt.Errorf("%w: guest reported ready=false", ErrInvalidFrame)
	}
	if ready.Nonce != nonce {
		return fmt.Errorf("%w: ready nonce got %q want %q", ErrNonceMismatch, ready.Nonce, nonce)
	}
	return nil
}

func ctxCancelErr(ctx context.Context, readErr error) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var ne net.Error
	if errors.As(readErr, &ne) && ne.Timeout() {
		if dl, ok := ctx.Deadline(); ok {
			// Socket deadline is biased ~1ms ahead of ctx.Deadline(); wait out any
			// tiny remaining sub-millisecond gap so ctx.Err() transitions cleanly.
			if rem := time.Until(dl); rem > 0 && rem <= 10*time.Millisecond {
				t := time.NewTimer(rem + time.Millisecond)
				defer t.Stop()
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-t.C:
					if err := ctx.Err(); err != nil {
						return err
					}
				}
			}
			if !time.Now().Before(dl) {
				return context.DeadlineExceeded
			}
		}
	}
	return nil
}
