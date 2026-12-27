// sandboxd is the macOS host control plane: warm vz/v4 microVM pool, MITM
// egress proxy over vsock, Cedar policy runtime with SIGHUP reload, SQLite
// audit ledger, and the Temporal worker hosting Level 2 workflows.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
)

func init() {
	// Required by Code-Hex/vz for Virtualization.framework dispatch.
	runtime.LockOSThread()
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "audit":
			os.Exit(runAuditCLI(args[1:]))
		case "policy":
			os.Exit(runPolicyCLI(args[1:]))
		case "ca":
			os.Exit(runCACLIfn(args[1:]))
		case "-h", "--help", "help":
			slog.Info("usage: sandboxd [audit verify --db PATH | policy validate|synthesize ...]")
			return
		}
	}
	runDaemon()
}

func runDaemon() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	d := mustNewDaemon(ctx)
	defer d.Close()

	// SIGHUP hot-reloads the active policy file.
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for range sighup {
			if err := d.ReloadPolicy(); err != nil {
				slog.Error("policy reload failed", "error", err)
			}
		}
	}()

	temporalAddr := getenv("TEMPORAL_ADDRESS", "127.0.0.1:7233")
	taskQueue := getenv("TEMPORAL_TASK_QUEUE", "agent-factory-level2")

	c, err := client.Dial(client.Options{HostPort: temporalAddr, Logger: slog.Default()})
	if err != nil {
		slog.Error("temporal dial failed", "address", temporalAddr, "error", err)
		os.Exit(1)
	}
	defer c.Close()

	w := worker.New(c, taskQueue, worker.Options{})
	d.RegisterWorkflows(w)

	slog.Info("sandboxd starting",
		"temporal", temporalAddr, "task_queue", taskQueue,
		"policy", d.PolicyPath(), "warm_pool", d.PoolSize())

	errCh := make(chan error, 1)
	go func() { errCh <- w.Run(worker.InterruptCh()) }()
	go func() { errCh <- d.Run(ctx) }()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		slog.Error("sandboxd component exited", "error", err)
	}
}
