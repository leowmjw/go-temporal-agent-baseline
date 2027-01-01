//go:build !linux

// guest-agent only runs inside the Linux microVM; this stub keeps
// `go build ./...` and `go test ./cmd/guest-agent/...` green on the host.
package main

import (
	"fmt"
	"os/exec"
)

func main() {
	fmt.Println("guest-agent is a Linux-only guest binary (build with GOOS=linux)")
}

func applyPrivilegeDrop(cmd *exec.Cmd, policy ExecPolicy) {
	// Privilege dropping with PR_SET_NO_NEW_PRIVS/Credential is Linux-only.
}

func startCommand(cmd *exec.Cmd, policy ExecPolicy) error {
	return cmd.Start()
}
