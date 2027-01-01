package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/policy"
)

var defaultPolicyFiles = []string{
	"policy/egress.cedar",
	"policy/baseline_allow_all.cedar",
}

// runPolicyCLI implements `sandboxd policy <validate|synthesize>`.
func runPolicyCLI(args []string) int {
	return runPolicyCLIWithOutput(args, os.Stdout)
}

func runPolicyCLIWithOutput(args []string, out io.Writer) int {
	if out == nil {
		out = io.Discard
	}
	if len(args) == 0 {
		slog.Error("usage: sandboxd policy <validate|synthesize>")
		return 2
	}
	switch args[0] {
	case "validate":
		fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
		pol := fs.String("policy", "", "path to .cedar policy file")
		all := fs.Bool("all", false, "strictly validate both policy/egress.cedar and policy/baseline_allow_all.cedar")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		policyFlagSet := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "policy" {
				policyFlagSet = true
			}
		})

		var targets []string
		if policyFlagSet && *pol != "" {
			targets = []string{*pol}
		} else if *all {
			targets = append([]string(nil), defaultPolicyFiles...)
		} else if *pol != "" {
			targets = []string{*pol}
		} else {
			targets = []string{getenv("SANDBOX_POLICY_PATH", "policy/egress.cedar")}
		}

		for _, path := range targets {
			if err := policy.ValidatePolicyFileStrict(path); err != nil {
				slog.Error("policy invalid (strict schema + mandatory forbid guardrails)", "policy", path, "error", err)
				fmt.Fprintf(out, "policy invalid: %s: %v\n", path, err)
				return 1
			}
			fmt.Fprintf(out, "policy valid (strict + guardrails): %s\n", path)
		}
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
