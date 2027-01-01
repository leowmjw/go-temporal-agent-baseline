//go:build !darwin

// Package pool manages a warm pool of pre-booted networkless Linux microVMs
// backed by Apple Virtualization.framework (Code-Hex/vz/v4) on macOS and
// provides cross-platform core binding, idempotency, audit/telemetry recording,
// and crash-restart reconciliation across all operating systems.
package pool

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/proxy"
	"github.com/leow/agentbaseline/internal/state"
	"github.com/leow/agentbaseline/internal/storage"
)

// WarmVM is a non-darwin stub matching the macOS WarmVM API surface.
type WarmVM struct {
	boundID atomic.Pointer[string]
	RunID   atomic.Pointer[string]
	Profile atomic.Pointer[string]
	Disk    string
	id      string
}

// BoundID returns the bound sandbox identity (or "").
func (w *WarmVM) BoundID() string {
	if w == nil {
		return ""
	}
	if p := w.boundID.Load(); p != nil {
		return *p
	}
	return ""
}

// Ready reports whether guest-agent passed its readiness probe.
func (w *WarmVM) Ready() bool {
	if w == nil {
		return false
	}
	return false
}

// ID returns the internal VM identifier.
func (w *WarmVM) ID() string {
	if w == nil {
		return ""
	}
	return w.id
}

// DialVsock implements exec.Dialer. Virtualization.framework requires darwin.
func (w *WarmVM) DialVsock(ctx context.Context, port uint32) (net.Conn, error) {
	return nil, ErrUnsupportedPlatform
}

// WarmPool provides the non-darwin control-plane surface so callers such as
// cmd/sandboxd compile and vet cleanly on Linux while VM boot/claim operations
// return ErrUnsupportedPlatform.
type WarmPool struct {
	cfg        Config
	alloc      *storage.Allocator
	ledger     *audit.Ledger
	log        *slog.Logger
	core       *PoolCore
	stateStore *state.Store

	mu        sync.Mutex
	idle      []*WarmVM
	bound     map[string]*WarmVM
	byToken   map[string]*WarmVM
	closed    bool
	egressCtx context.Context
}

// New creates a non-darwin WarmPool with full support for PoolCore,
// SetStateStore, Resolver, Close, and ReconcileOnStartup.
func New(cfg Config, alloc *storage.Allocator, ledger *audit.Ledger, log *slog.Logger) *WarmPool {
	cfg = normalizeConfig(cfg)
	if log == nil {
		log = slog.Default()
	}
	return &WarmPool{
		cfg:       cfg,
		alloc:     alloc,
		ledger:    ledger,
		log:       log,
		core:      NewPoolCore(ledger, log),
		bound:     map[string]*WarmVM{},
		byToken:   map[string]*WarmVM{},
		egressCtx: context.Background(),
	}
}

// SetStateStore attaches an optional durable state store.
func (p *WarmPool) SetStateStore(st *state.Store) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.stateStore = st
	p.mu.Unlock()
	if p.core != nil {
		p.core.SetStateStore(st)
	}
}

// PoolCore exposes the underlying cross-platform PoolCore.
func (p *WarmPool) PoolCore() *PoolCore {
	if p == nil {
		return nil
	}
	return p.core
}

// IdleCount returns the number of currently idle VMs in the pool.
func (p *WarmPool) IdleCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.idle)
}

// ActiveCount returns the number of currently bound VMs in the pool.
func (p *WarmPool) ActiveCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.bound)
}

// ReconcileOnStartup inspects persisted sandboxes in stateStore for crashed
// prior runs and removes leftover CoW .img files when no active VMs exist.
func (p *WarmPool) ReconcileOnStartup(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	activeCount := len(p.bound) + len(p.idle)
	p.mu.Unlock()
	return reconcilePoolStartup(ctx, p.core, p.alloc, p.log, activeCount)
}

// Fill returns ErrUnsupportedPlatform on non-darwin hosts.
func (p *WarmPool) Fill(ctx context.Context) (int, error) {
	return 0, ErrUnsupportedPlatform
}

// Claim returns ErrUnsupportedPlatform on non-darwin hosts.
func (p *WarmPool) Claim(ctx context.Context, runID, sandboxID, profile string) (*WarmVM, error) {
	return nil, ErrUnsupportedPlatform
}

// ClaimIdempotent returns ErrUnsupportedPlatform on non-darwin hosts.
func (p *WarmPool) ClaimIdempotent(
	ctx context.Context,
	runID, sandboxID, profile, activityToken string,
	expiresAt time.Time,
) (*WarmVM, bool, error) {
	return nil, false, ErrUnsupportedPlatform
}

// Destroy cleans up any tracked binding and returns ErrUnsupportedPlatform for
// Virtualization.framework teardown on non-darwin hosts.
func (p *WarmPool) Destroy(ctx context.Context, w *WarmVM) error {
	if p == nil || w == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sandboxID := w.BoundID()
	runID := strVal(w.RunID.Load())
	profile := strVal(w.Profile.Load())
	w.boundID.Store(nil)
	w.RunID.Store(nil)
	w.Profile.Store(nil)
	if sandboxID != "" && p.core != nil {
		_ = p.core.UnbindSandboxWithProfile(ctx, sandboxID, runID, profile)
	}
	return ErrUnsupportedPlatform
}

// Close marks the pool closed and cleans up any tracked bindings.
func (p *WarmPool) Close(ctx context.Context) {
	if p == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p.mu.Lock()
	p.closed = true
	idle := p.idle
	p.idle = nil
	bound := p.bound
	p.bound = map[string]*WarmVM{}
	p.byToken = map[string]*WarmVM{}
	if p.core != nil {
		p.core.SetIdleCount(0)
	}
	p.mu.Unlock()

	for _, w := range idle {
		w.boundID.Store(nil)
	}
	for id, w := range bound {
		runID := strVal(w.RunID.Load())
		w.boundID.Store(nil)
		if p.core != nil && id != "" {
			_ = p.core.UnbindSandbox(ctx, id, runID)
		}
	}
}

// Resolver returns an IdentityResolver that maps a boundConn to its sandbox ID.
func (p *WarmPool) Resolver() proxy.IdentityResolver {
	return func(conn net.Conn) (string, bool) {
		if c, ok := conn.(*boundConn); ok {
			if id := c.sandboxID(); id != "" {
				return id, true
			}
		}
		return "", false
	}
}

// boundConn wraps an accepted conn with its owning VM.
type boundConn struct {
	net.Conn
	w *WarmVM
}

func (c *boundConn) sandboxID() string {
	if c == nil || c.w == nil {
		return ""
	}
	return c.w.BoundID()
}

// ServeEgress is a safe no-op on non-darwin platforms.
func (p *WarmPool) ServeEgress(ctx context.Context, px *proxy.MITMProxy) {
	if p == nil || px == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p.mu.Lock()
	p.egressCtx = ctx
	p.mu.Unlock()
}
