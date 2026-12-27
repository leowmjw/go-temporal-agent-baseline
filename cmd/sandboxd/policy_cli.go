package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/policy"
)

// runPolicyCLI implements `sandboxd policy <validate|synthesize>`.
func runPolicyCLI(args []string) int {
	if len(args) == 0 {
		slog.Error("usage: sandboxd policy <validate|synthesize>")
		return 2
	}
	switch args[0] {
	case "validate":
		fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
		pol := fs.String("policy", "", "path to .cedar policy file")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *pol == "" {
			*pol = getenv("SANDBOX_POLICY_PATH", "policy/egress.cedar")
		}
		if err := policy.ValidatePolicyFile(*pol); err != nil {
			slog.Error("policy invalid", "policy", *pol, "error", err)
			return 1
		}
		fmt.Println("policy valid:", *pol)
		return 0

	case "synthesize":
		fs := flag.NewFlagSet("policy synthesize", flag.ContinueOnError)
		dbPath := fs.String("db", "", "path to audit.db")
		profile := fs.String("profile", "level2-coding-workers", "target profile (or *)")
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
		b, err := policy.NewBaseliner(l.DB())
		if err != nil {
			slog.Error("baseliner", "error", err)
			return 1
		}
		doc, err := b.SynthesizeCedar(context.Background(), *profile)
		if err != nil {
			slog.Error("synthesize", "error", err)
			return 1
		}
		fmt.Print(doc)
		return 0
	}
	slog.Error("unknown policy subcommand", "subcommand", args[0])
	return 2
}
