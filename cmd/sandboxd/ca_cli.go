package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/leow/agentbaseline/internal/proxy"
)

// runCACLIfn handles `sandboxd ca init --dir PATH`: create (or load) the
// persistent MITM Root CA under the work dir so scripts/build_rootfs.sh can
// bake sandbox-root-ca.pem without starting the daemon. Exits before any vz
// initialization, like the audit/policy subcommands.
func runCACLIfn(args []string) int {
	fs := flag.NewFlagSet("ca", flag.ExitOnError)
	dir := fs.String("dir", getenv("SANDBOX_WORK_DIR", "var/sandboxes"), "CA output directory")
	_ = fs.Parse(args)
	if len(fs.Args()) == 0 || fs.Args()[0] != "init" {
		fmt.Fprintln(os.Stderr, "usage: sandboxd ca init [--dir PATH]")
		return 2
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "ca:", err)
		return 1
	}
	ca, err := proxy.LoadOrCreateCertAuthority(
		filepath.Join(*dir, "sandbox-root-ca.pem"),
		filepath.Join(*dir, "sandbox-root-ca-key.pem"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ca:", err)
		return 1
	}
	_ = ca
	fmt.Printf("root CA ready: %s\n", filepath.Join(*dir, "sandbox-root-ca.pem"))
	return 0
}
