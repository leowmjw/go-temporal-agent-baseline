//go:build linux

// guest-agent runs as PID 1 (/init) inside the networkless Linux microVM.
// It bridges guest loopback TCP 127.0.0.1:8080 -> host vsock:8080 (the MITM
// egress proxy) and serves host ExecRequest commands on vsock:9000.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"

	"github.com/mdlayher/vsock"

	execpkg "github.com/leow/agentbaseline/internal/exec"
)

const (
	hostCID      = 2 // vsock context ID of the macOS host
	egressPort   = 8080
	execPort     = 9000
	httpProxyEnv = "http://127.0.0.1:8080"
)

func main() {
	go serveEgressBridge()
	if err := serveExec(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "guest-agent: exec server:", err)
		os.Exit(1)
	}
}

// serveEgressBridge forwards 127.0.0.1:8080 <-> vsock(2):8080.
func serveEgressBridge() {
	l, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		fmt.Fprintln(os.Stderr, "guest-agent: egress listen:", err)
		return
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			up, err := vsock.Dial(hostCID, egressPort, nil)
			if err != nil {
				return
			}
			defer up.Close()
			pipe(c, up)
		}()
	}
}

func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(a, b) }()
	go func() { defer wg.Done(); io.Copy(b, a) }()
	wg.Wait()
}

// serveExec accepts ExecRequest NDJSON on vsock:9000 and runs commands.
func serveExec(ctx context.Context) error {
	l, err := vsock.Listen(execPort, nil)
	if err != nil {
		return err
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go handleExec(ctx, conn)
	}
}

func handleExec(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return
	}
	var req execpkg.ExecRequest
	if err := json.Unmarshal(line, &req); err != nil || len(req.Command) == 0 {
		fmt.Fprintf(conn, `{"exit_code":2}`+"\n")
		return
	}

	env := append(os.Environ(),
		"HTTP_PROXY="+httpProxyEnv,
		"HTTPS_PROXY="+httpProxyEnv,
		"http_proxy="+httpProxyEnv,
		"https_proxy="+httpProxyEnv)
	for k, v := range req.Env {
		env = append(env, k+"="+v)
	}

	cmd := exec.CommandContext(ctx, req.Command[0], req.Command[1:]...)
	cmd.Env = env
	if req.Workdir != "" {
		cmd.Dir = req.Workdir
	}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(conn, "guest-agent: start: %v\n{\"exit_code\":126}\n", err)
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(conn, stdout) }()
	go func() { defer wg.Done(); io.Copy(conn, stderr) }()
	wg.Wait()

	code := 0
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = 127
		}
	}
	fmt.Fprintf(conn, "\n{\"exit_code\":%d}\n", code)
}
