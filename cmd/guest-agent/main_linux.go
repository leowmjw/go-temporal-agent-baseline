//go:build linux

// guest-agent runs as PID 1 (/init) inside the networkless Linux microVM.
// It bridges guest loopback TCP 127.0.0.1:8080 -> host vsock(2):8080 (the MITM
// egress proxy) and serves host ExecRequest commands on vsock:9000.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"
)

// main is PID 1; orphaned descendants reparent to us, so we must reap them.
func main() {
	ctx := context.Background()
	go reapOrphans()
	go func() {
		if err := ServeEgressBridge(ctx, egressAddr, dialHostVsockEgress); err != nil {
			fmt.Fprintln(os.Stderr, "guest-agent: egress bridge:", err)
		}
	}()
	if err := serveExec(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "guest-agent: exec server:", err)
		os.Exit(1)
	}
}

func dialHostVsockEgress(ctx context.Context) (net.Conn, error) {
	return vsock.Dial(hostCID, egressPort, nil)
}

// reapOrphans reaps reparented grandchildren so they don't linger as zombies.
func reapOrphans() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGCHLD)
	for range ch {
		var ws syscall.WaitStatus
		for {
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
		}
	}
}

// serveExec accepts ExecRequest JSON + SBX2 framed streams on vsock:9000.
func serveExec(ctx context.Context) error {
	l, err := vsock.Listen(execPort, nil)
	if err != nil {
		return err
	}
	defer l.Close()
	return ServeExecListener(ctx, l, DefaultExecPolicy())
}

// applyPrivilegeDrop configures Linux credential dropping on cmd when
// policy.DropPrivileges is enabled and guest-agent is running as root.
// Note: Go's syscall.Credential has no NoNewPrivs field on Linux; PR_SET_NO_NEW_PRIVS
// is applied per-thread right before fork/exec in startCommand.
func applyPrivilegeDrop(cmd *exec.Cmd, policy ExecPolicy) {
	if !policy.DropPrivileges || os.Geteuid() != 0 {
		return
	}
	uid := policy.RunAsUID
	if uid <= 0 {
		uid = DefaultRunAsUID
	}
	gid := policy.RunAsGID
	if gid <= 0 {
		gid = DefaultRunAsGID
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid:         uint32(uid),
		Gid:         uint32(gid),
		NoSetGroups: true,
	}
}

// startCommand starts cmd. On Linux, when policy.DropPrivileges is active and
// running as root, it locks the OS thread and sets PR_SET_NO_NEW_PRIVS=1 via
// prctl before forking so the child inherits NoNewPrivs across execve.
func startCommand(cmd *exec.Cmd, policy ExecPolicy) error {
	if policy.DropPrivileges && os.Geteuid() == 0 {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			return fmt.Errorf("guest-agent: prctl(PR_SET_NO_NEW_PRIVS): %w", err)
		}
	}
	return cmd.Start()
}
