package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"

	"github.com/leow/agentbaseline/internal/audit"
)

// runAuditCLI implements `sandboxd audit verify --db PATH [--key PATH] [--require-witness]`.
func runAuditCLI(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		slog.Error("usage: sandboxd audit verify --db PATH [--key PATH] [--require-witness]")
		return 2
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	dbPath := fs.String("db", "", "path to audit.db")
	keyPath := fs.String("key", getenv("SANDBOX_AUDIT_KEY_PATH", ""), "optional HMAC key file path")
	requireWitness := fs.Bool("require-witness", parseBoolEnv("SANDBOX_AUDIT_REQUIRE_WITNESS", false), "fail if signed witness tip file is missing")
	expectedSeq := fs.Int64("expected-seq", -1, "optional expected tip sequence number")
	expectedHash := fs.String("expected-hash", "", "optional expected tip record hash")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *dbPath == "" {
		*dbPath = getenv("SANDBOX_DB_PATH", "var/audit.db")
	}

	l, err := audit.OpenWithOptions(*dbPath, audit.Options{
		KeyPath:        *keyPath,
		RequireWitness: *requireWitness,
	})
	if err != nil {
		slog.Error("open audit db", "db", *dbPath, "error", err)
		return 1
	}
	defer l.Close()

	ctx := context.Background()
	var n int64
	if *expectedSeq >= 0 || *expectedHash != "" {
		n, err = l.VerifyChainWithTip(ctx, *expectedSeq, *expectedHash)
	} else {
		n, err = l.VerifyChain(ctx)
	}
	if err != nil {
		slog.Error("AUDIT CHAIN INVALID", "db", *dbPath, "error", err)
		fmt.Println("chain verification FAILED:", err)
		return 1
	}
	fmt.Printf("audit chain verified: %d records OK\n", n)
	return 0
}
