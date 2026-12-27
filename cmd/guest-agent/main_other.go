//go:build !linux

// guest-agent only runs inside the Linux microVM; this stub keeps
// `go build ./...` green on the macOS host.
package main

import "fmt"

func main() {
	fmt.Println("guest-agent is a Linux-only guest binary (build with GOOS=linux)")
}
