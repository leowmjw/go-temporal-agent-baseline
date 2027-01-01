package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/leow/agentbaseline/internal/proxy"
)

// runCACLIfn handles `sandboxd ca init [--dir PATH] [--rotate]`: create (or load)
// the persistent 30-day constrained ECDSA P-256 MITM Root CA under the work dir
// so scripts/build_rootfs.sh can bake sandbox-root-ca.pem without starting the
// daemon. Exits before any vz initialization, like the audit/policy subcommands.
func runCACLIfn(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: sandboxd ca init [--dir PATH] [--rotate]")
		return 2
	}

	var subArgs []string
	var hasInit bool
	if args[0] == "init" {
		hasInit = true
		subArgs = args[1:]
	} else {
		subArgs = args
	}

	fs := flag.NewFlagSet("ca", flag.ContinueOnError)
	dir := fs.String("dir", getenv("SANDBOX_WORK_DIR", "var/sandboxes"), "CA output directory")
	rotate := fs.Bool("rotate", false, "delete existing Root CA and mint a fresh 30-day Root CA")
	if err := fs.Parse(subArgs); err != nil {
		return 2
	}
	rest := fs.Args()
	if !hasInit {
		if len(rest) == 0 || rest[0] != "init" {
			fmt.Fprintln(os.Stderr, "usage: sandboxd ca init [--dir PATH] [--rotate]")
			return 2
		}
		rest = rest[1:]
		// Parse any flags placed after "init" (e.g. `sandboxd ca init --dir /tmp/x`).
		if len(rest) > 0 {
			if err := fs.Parse(rest); err != nil {
				return 2
			}
		}
	}

	if err := os.MkdirAll(*dir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "ca:", err)
		return 1
	}
	certPath := filepath.Join(*dir, "sandbox-root-ca.pem")
	keyPath := filepath.Join(*dir, "sandbox-root-ca-key.pem")
	if *rotate {
		_ = os.Remove(certPath)
		_ = os.Remove(keyPath)
	}
	ca, err := proxy.LoadOrCreateCertAuthority(certPath, keyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ca:", err)
		return 1
	}
	if root := ca.RootCert(); root != nil {
		fmt.Printf("root CA ready: %s (expires %s)\n", certPath, root.NotAfter.UTC().Format(time.RFC3339))
	} else {
		fmt.Printf("root CA ready: %s\n", certPath)
	}
	if *rotate {
		fmt.Println("CA rotated; re-bake guest rootfs (`mise run rootfs`) so guests trust the new Root CA")
	}
	return 0
}
