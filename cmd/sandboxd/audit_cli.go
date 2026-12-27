package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"

	"github.com/leow/agentbaseline/internal/audit"
)

// runAuditCLI implements `sandboxd audit verify --db PATH`.
func runAuditCLI(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		slog.Error("usage: sandboxd audit verify --db PATH")
		return 2
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	dbPath := fs.String("db", "", "path to audit.db")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *dbPath == "" {
		*dbPath = getenv("SANDBOX_DB_PATH", "var/audit.db")
	}
	l, err := audit.Open(*dbPath)
	if err != nil {
		slog.Error("open audit db", "db", *dbPath, "error", err)
		return 1
	}
	defer l.Close()
	n, err := l.VerifyChain(context.Background())
	if err != nil {
		slog.Error("AUDIT CHAIN INVALID", "error", err)
		fmt.Println("chain verification FAILED:", err)
		return 1
	}
	fmt.Printf("audit chain verified: %d records OK\n", n)
	return 0
}
