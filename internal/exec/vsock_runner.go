// Package exec streams host->guest command requests over vsock port 9000.
package exec

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
)

// ExecRequest is the newline-delimited JSON command sent to the guest
// agent on vsock port 9000 (TECHSPEC §2.1).
type ExecRequest struct {
	RunID   string            `json:"run_id"`
	Command []string          `json:"command"`
	Env     map[string]string `json:"env"`
	Workdir string            `json:"workdir"`
}

// Dialer opens a connection to a guest vsock port. Implemented by the warm
// pool over vz.VirtioSocketDevice, and by TCP dialers in tests.
type Dialer interface {
	DialVsock(ctx context.Context, port uint32) (net.Conn, error)
}

// DialerFunc adapts a function to Dialer.
type DialerFunc func(ctx context.Context, port uint32) (net.Conn, error)

// DialVsock implements Dialer.
func (f DialerFunc) DialVsock(ctx context.Context, port uint32) (net.Conn, error) {
	return f(ctx, port)
}

// Runner executes commands inside a bound guest via its vsock dialer.
type Runner struct {
	Dial Dialer
	Port uint32 // defaults to 9000
}

// NewRunner builds a runner for the standard exec port.
func NewRunner(d Dialer) *Runner {
	return &Runner{Dial: d, Port: 9000}
}

// Run sends r to the guest and streams the combined output to w, returning
// the guest process exit code.
func (rn *Runner) Run(ctx context.Context, r ExecRequest, w io.Writer) (int, error) {
	port := rn.Port
	if port == 0 {
		port = 9000
	}
	conn, err := rn.Dial.DialVsock(ctx, port)
	if err != nil {
		return -1, fmt.Errorf("exec: dial guest: %w", err)
	}
	defer conn.Close()

	payload, err := json.Marshal(r)
	if err != nil {
		return -1, err
	}
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		return -1, fmt.Errorf("exec: send request: %w", err)
	}

	// Protocol: raw output stream until EOF, with a trailing JSON status
	// line framed as {"exit_code":N}.
	var exitCode = -1
	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			var st struct {
				ExitCode int `json:"exit_code"`
			}
			if json.Unmarshal(line, &st) == nil && st.ExitCode >= 0 {
				exitCode = st.ExitCode
				continue
			}
			if w != nil {
				w.Write(line)
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return exitCode, fmt.Errorf("exec: stream: %w", err)
		}
	}
	return exitCode, nil
}
