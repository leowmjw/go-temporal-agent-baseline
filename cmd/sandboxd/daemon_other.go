//go:build !darwin

package main

import (
	"context"
	"fmt"

	"go.temporal.io/sdk/worker"
)

// daemon is a non-darwin stub so `GOOS=linux go build ./cmd/sandboxd` and
// `GOOS=linux go vet ./cmd/sandboxd` succeed cleanly while CLI subcommands
// (`audit`, `policy`, `ca`) work on all platforms.
type daemon struct {
	policyPath string
	poolSize   int
}

func newDaemon(ctx context.Context) (*daemon, error) {
	return nil, fmt.Errorf("sandboxd: VM control plane requires macOS Apple Silicon (darwin/arm64); CLI subcommands ('audit', 'policy', 'ca') are available on all platforms")
}

func (d *daemon) PolicyPath() string                { return d.policyPath }
func (d *daemon) PoolSize() int                     { return d.poolSize }
func (d *daemon) ReloadPolicy() error               { return fmt.Errorf("sandboxd: policy reload requires darwin") }
func (d *daemon) RegisterWorkflows(w worker.Worker) {}
func (d *daemon) Run(ctx context.Context) error     { return fmt.Errorf("sandboxd: daemon run requires darwin") }
func (d *daemon) Shutdown(ctx context.Context) error {
	return nil
}
func (d *daemon) Close() {}
