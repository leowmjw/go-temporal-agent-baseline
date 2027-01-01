//go:build darwin

// Package pool manages a warm pool of pre-booted networkless Linux microVMs
// backed by Apple Virtualization.framework (Code-Hex/vz/v4) on macOS and
// provides cross-platform core binding, idempotency, audit/telemetry recording,
// and crash-restart reconciliation across all operating systems.
package pool

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Code-Hex/vz/v4"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/exec"
	"github.com/leow/agentbaseline/internal/proxy"
	"github.com/leow/agentbaseline/internal/state"
	"github.com/leow/agentbaseline/internal/storage"
	"github.com/leow/agentbaseline/internal/telemetry"
)

const (
	defaultEgressPort uint32 = 8080
)

// WarmVM is a pre-booted microVM that can be bound to at most one run.
type WarmVM struct {
	VM            *vz.VirtualMachine
	Socket        *vz.VirtioSocketDevice
	Egress        *vz.VirtioSocketListener // host listener on vsock:8080
	boundID       atomic.Pointer[string]
	RunID         atomic.Pointer[string]
	Profile       atomic.Pointer[string]
	ActivityToken atomic.Pointer[string]
	ExpiresAt     atomic.Pointer[time.Time]
	ready         atomic.Bool
	egressStarted atomic.Bool
	Disk          string
	id            string
}

// BoundID returns the hypervisor-bound sandbox identity (or "").
func (w *WarmVM) BoundID() string {
	if w == nil {
		return ""
	}
	if p := w.boundID.Load(); p != nil {
		return *p
	}
	return ""
}

// Ready reports whether guest-agent passed its vsock:9000 readiness probe.
func (w *WarmVM) Ready() bool {
	if w == nil {
		return false
	}
	return w.ready.Load()
}

// ID returns the internal VM identifier.
func (w *WarmVM) ID() string {
	if w == nil {
		return ""
	}
	return w.id
}

// DialVsock implements exec.Dialer for host->guest exec on port 9000.
func (w *WarmVM) DialVsock(ctx context.Context, port uint32) (net.Conn, error) {
	if w == nil || w.Socket == nil {
		return nil, errors.New("pool: warm VM vsock socket not initialized")
	}
	return w.Socket.ConnectContext(ctx, port)
}

// WarmPool keeps Config.Size ready idle VMs pre-booted for <10ms claims.
type WarmPool struct {
	cfg        Config
	alloc      *storage.Allocator
	ledger     *audit.Ledger
	log        *slog.Logger
	core       *PoolCore
	stateStore *state.Store

	mu        sync.Mutex
	idle      []*WarmVM
	bound     map[string]*WarmVM // sandboxID -> vm
	byToken   map[string]*WarmVM // activityToken -> vm
	closed    bool
	egressCtx context.Context
	counter   atomic.Int64

	// px is set by ServeEgress; bootVM starts an accept loop for every new
	// VM once set, so replenished VMs can serve egress too.
	px atomic.Pointer[proxy.MITMProxy]
}

// New creates the pool. Boot VMs lazily via Fill.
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

// SetStateStore attaches an optional durable state store for sandbox lifecycle
// persistence and crash-recovery reconciliation.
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

// bootVM clones the golden rootfs, starts one networkless microVM, and gates
// readiness by probing guest-agent over vsock:9000 before returning.
func (p *WarmPool) bootVM(ctx context.Context) (_ *WarmVM, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p.alloc == nil {
		return nil, errors.New("pool: nil storage allocator")
	}
	n := p.counter.Add(1)
	id := fmt.Sprintf("sbx-%d", n)
	disk, err := p.alloc.Clone(id)
	if err != nil {
		return nil, fmt.Errorf("pool: clone disk for %s: %w", id, err)
	}

	var (
		startedVM      *vz.VirtualMachine
		egressListener *vz.VirtioSocketListener
	)
	defer func() {
		if err != nil {
			if egressListener != nil {
				_ = egressListener.Close()
			}
			if startedVM != nil {
				_ = startedVM.Stop()
			}
			if disk != "" && p.alloc != nil {
				_ = p.alloc.Destroy(disk) // don't leak the CoW clone on failure
			}
		}
	}()

	cmdline := buildKernelCmdline(p.cfg)
	boot, err := vz.NewLinuxBootLoader(p.cfg.VMLinuxPath,
		vz.WithInitrd(p.cfg.InitrdPath),
		vz.WithCommandLine(cmdline))
	if err != nil {
		return nil, err
	}
	vmCfg, err := vz.NewVirtualMachineConfiguration(boot, p.cfg.CPUCount, p.cfg.MemoryBytes)
	if err != nil {
		return nil, err
	}
	attach, err := vz.NewDiskImageStorageDeviceAttachment(disk, false)
	if err != nil {
		return nil, err
	}
	block, err := vz.NewVirtioBlockDeviceConfiguration(attach)
	if err != nil {
		return nil, err
	}
	vmCfg.SetStorageDevicesVirtualMachineConfiguration([]vz.StorageDeviceConfiguration{block})

	sockCfg, err := vz.NewVirtioSocketDeviceConfiguration()
	if err != nil {
		return nil, err
	}
	vmCfg.SetSocketDevicesVirtualMachineConfiguration([]vz.SocketDeviceConfiguration{sockCfg})
	// Deliberately NO SetNetworkDevicesVirtualMachineConfiguration: guests
	// have zero L2/L3 network devices per AGENTS.md.

	entropy, err := vz.NewVirtioEntropyDeviceConfiguration()
	if err != nil {
		return nil, err
	}
	vmCfg.SetEntropyDevicesVirtualMachineConfiguration([]*vz.VirtioEntropyDeviceConfiguration{entropy})

	valid, verr := vmCfg.Validate()
	if !valid {
		if verr != nil {
			return nil, fmt.Errorf("pool: invalid VM config: %w", verr)
		}
		return nil, errors.New("pool: invalid VM config")
	}
	vm, err := vz.NewVirtualMachine(vmCfg)
	if err != nil {
		return nil, err
	}
	if err := vm.Start(); err != nil {
		return nil, fmt.Errorf("pool: start %s: %w", id, err)
	}
	startedVM = vm

	devs := vm.SocketDevices()
	if len(devs) == 0 {
		return nil, fmt.Errorf("pool: %s missing vsock device", id)
	}
	sock := devs[0]
	l, err := sock.Listen(defaultEgressPort)
	if err != nil {
		return nil, fmt.Errorf("pool: %s listen vsock:%d: %w", id, defaultEgressPort, err)
	}
	egressListener = l

	w := &WarmVM{VM: vm, Socket: sock, Egress: l, Disk: disk, id: id}
	if err := p.waitVMReady(ctx, w); err != nil {
		return nil, err
	}

	// Check px under mu so a VM booted while ServeEgress is registering
	// can't slip past both the store and the snapshot.
	p.mu.Lock()
	if !p.closed {
		if px := p.px.Load(); px != nil {
			egressCtx := p.egressCtx
			if egressCtx == nil {
				egressCtx = context.Background()
			}
			p.ensureAcceptLoopLocked(egressCtx, w, px)
		}
	}
	p.mu.Unlock()
	return w, nil
}

// waitVMReady polls exec.ProbeVsock on vsock port 9000 with short backoff until
// guest-agent PID 1 responds to __sbx_ping__ with FrameReady or ReadinessTimeout
// expires.
func (p *WarmPool) waitVMReady(ctx context.Context, w *WarmVM) error {
	timeout := p.cfg.ReadinessTimeout
	if timeout <= 0 {
		timeout = DefaultReadinessTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	backoff := 50 * time.Millisecond
	const (
		maxBackoff        = 250 * time.Millisecond
		perAttemptTimeout = 1 * time.Second
	)
	var lastErr error
	for {
		if err := probeCtx.Err(); err != nil {
			if lastErr != nil {
				return fmt.Errorf("pool: %s readiness probe failed after %s: %w (last error: %v)", w.id, timeout, err, lastErr)
			}
			return fmt.Errorf("pool: %s readiness probe failed after %s: %w", w.id, timeout, err)
		}
		attemptTimeout := perAttemptTimeout
		if deadline, ok := probeCtx.Deadline(); ok {
			if rem := time.Until(deadline); rem < attemptTimeout {
				attemptTimeout = rem
			}
		}
		if attemptTimeout <= 0 {
			if lastErr != nil {
				return fmt.Errorf("pool: %s readiness probe failed after %s: %w (last error: %v)", w.id, timeout, context.DeadlineExceeded, lastErr)
			}
			return fmt.Errorf("pool: %s readiness probe deadline exceeded", w.id)
		}

		attemptCtx, attemptCancel := context.WithTimeout(probeCtx, attemptTimeout)
		err := exec.ProbeVsock(attemptCtx, w, exec.DefaultExecPort)
		attemptCancel()
		if err == nil {
			w.ready.Store(true)
			return nil
		}
		lastErr = err

		timer := time.NewTimer(backoff)
		select {
		case <-probeCtx.Done():
			timer.Stop()
			return fmt.Errorf("pool: %s readiness probe failed after %s: %w (last error: %v)", w.id, timeout, probeCtx.Err(), lastErr)
		case <-timer.C:
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// Fill validates required boot artifacts on disk, replenishes the idle pool up
// to Config.Size with readiness-gated VMs, and returns (len(p.idle), err).
// Returns an error immediately if artifacts are missing or 0 VMs booted.
func (p *WarmPool) Fill(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p.alloc == nil {
		return 0, errors.New("pool: nil storage allocator")
	}

	p.mu.Lock()
	closed := p.closed
	curIdle := len(p.idle)
	p.mu.Unlock()
	if closed {
		return curIdle, errors.New("pool: warm pool is closed")
	}

	// Fail fast BEFORE attempting any VM boot if required artifacts are missing.
	if err := validateFileArtifact("vmlinux", p.cfg.VMLinuxPath); err != nil {
		return curIdle, err
	}
	if err := validateFileArtifact("initrd", p.cfg.InitrdPath); err != nil {
		return curIdle, err
	}
	if err := validateFileArtifact("golden rootfs", p.alloc.GoldenPath); err != nil {
		return curIdle, err
	}

	p.mu.Lock()
	need := p.cfg.Size - len(p.idle)
	p.mu.Unlock()
	if need <= 0 {
		return curIdle, nil
	}

	booted := 0
	var bootErrs []error
	for i := 0; i < need; i++ {
		if err := ctx.Err(); err != nil {
			bootErrs = append(bootErrs, err)
			break
		}
		w, err := p.bootVM(ctx)
		if err != nil {
			p.log.ErrorContext(ctx, "warm pool boot failed", "attempt", i+1, "error", err)
			bootErrs = append(bootErrs, err)
			continue
		}

		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			if w.Egress != nil {
				_ = w.Egress.Close()
			}
			if w.VM != nil {
				_ = w.VM.Stop()
			}
			if p.alloc != nil && w.Disk != "" {
				_ = p.alloc.Destroy(w.Disk)
			}
			bootErrs = append(bootErrs, errors.New("pool: warm pool closed during Fill"))
			break
		}
		p.idle = append(p.idle, w)
		p.core.SetIdleCount(len(p.idle))
		p.mu.Unlock()
		booted++
	}

	p.mu.Lock()
	idleCount := len(p.idle)
	p.core.SetIdleCount(idleCount)
	p.mu.Unlock()

	if booted == 0 && idleCount == 0 {
		if len(bootErrs) > 0 {
			return idleCount, fmt.Errorf("pool: failed to boot any VM: %w", errors.Join(bootErrs...))
		}
		if err := ctx.Err(); err != nil {
			return idleCount, err
		}
		return idleCount, errors.New("pool: failed to boot any VM")
	}
	return idleCount, nil
}

// Claim atomically binds an idle VM to (runID, sandboxID, profile), records
// claim latency telemetry, emits an audited vm_claim event with TraceID/SpanID,
// and persists the active sandbox to stateStore when configured.
func (p *WarmPool) Claim(ctx context.Context, runID, sandboxID, profile string) (*WarmVM, error) {
	w, _, err := p.claimInternal(ctx, runID, sandboxID, profile, "", time.Time{})
	return w, err
}

// ClaimIdempotent atomically binds an idle VM to (runID, sandboxID, profile)
// with activityToken for retry safety. If activityToken is non-empty and
// matches an already-bound VM in this pool, it returns that existing *WarmVM
// with reused=true without claiming a second VM.
func (p *WarmPool) ClaimIdempotent(
	ctx context.Context,
	runID, sandboxID, profile, activityToken string,
	expiresAt time.Time,
) (*WarmVM, bool, error) {
	return p.claimInternal(ctx, runID, sandboxID, profile, activityToken, expiresAt)
}

func (p *WarmPool) claimInternal(
	ctx context.Context,
	runID, sandboxID, profile, activityToken string,
	expiresAt time.Time,
) (*WarmVM, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	claimStart := time.Now()
	runID = strings.TrimSpace(runID)
	sandboxID = strings.TrimSpace(sandboxID)
	profile = strings.TrimSpace(profile)
	activityToken = strings.TrimSpace(activityToken)

	if sandboxID == "" {
		err := ErrEmptySandboxID
		telemetry.RecordVMClaim(ctx, p.log, runID, sandboxID, profile, elapsedMS(claimStart), err)
		return nil, false, err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		err := errors.New("pool: warm pool is closed")
		telemetry.RecordVMClaim(ctx, p.log, runID, sandboxID, profile, elapsedMS(claimStart), err)
		return nil, false, err
	}

	// 1. Idempotent hit by ActivityToken before popping an idle VM.
	if activityToken != "" {
		if existing, ok := p.byToken[activityToken]; ok && existing != nil {
			existingRun := strVal(existing.RunID.Load())
			if runID != "" && existingRun != "" && runID != existingRun {
				p.mu.Unlock()
				err := fmt.Errorf("%w: activity token bound to different run", ErrDuplicateSandbox)
				telemetry.RecordVMClaim(ctx, p.log, runID, sandboxID, profile, elapsedMS(claimStart), err)
				return nil, false, err
			}
			p.mu.Unlock()
			return existing, true, nil
		}
		if coreExisting, ok := p.core.GetByToken(activityToken); ok && coreExisting.SandboxID != "" {
			p.mu.Unlock()
			err := fmt.Errorf("%w: activity token already bound to %s", ErrDuplicateSandbox, coreExisting.SandboxID)
			telemetry.RecordVMClaim(ctx, p.log, runID, sandboxID, profile, elapsedMS(claimStart), err)
			return nil, false, err
		}
	}

	// 2. Duplicate active SandboxID check.
	if existing, exists := p.bound[sandboxID]; exists && existing != nil {
		existingToken := strVal(existing.ActivityToken.Load())
		existingRun := strVal(existing.RunID.Load())
		if activityToken != "" && existingToken == activityToken && (runID == "" || existingRun == "" || runID == existingRun) {
			p.mu.Unlock()
			return existing, true, nil
		}
		p.mu.Unlock()
		err := fmt.Errorf("%w: %s", ErrDuplicateSandbox, sandboxID)
		telemetry.RecordVMClaim(ctx, p.log, runID, sandboxID, profile, elapsedMS(claimStart), err)
		return nil, false, err
	}

	// 3. Pop a ready idle VM.
	if len(p.idle) == 0 {
		p.mu.Unlock()
		err := fmt.Errorf("%w for %s", ErrNoIdleVM, sandboxID)
		telemetry.RecordVMClaim(ctx, p.log, runID, sandboxID, profile, elapsedMS(claimStart), err)
		return nil, false, err
	}
	w := p.idle[0]
	p.idle = p.idle[1:]
	p.core.SetIdleCount(len(p.idle))

	// Do not hand out an unready VM.
	if !w.Ready() {
		p.idle = append([]*WarmVM{w}, p.idle...)
		p.core.SetIdleCount(len(p.idle))
		p.mu.Unlock()
		err := fmt.Errorf("pool: idle VM %s is not ready", w.ID())
		telemetry.RecordVMClaim(ctx, p.log, runID, sandboxID, profile, elapsedMS(claimStart), err)
		return nil, false, err
	}

	// Store binding fields on the VM and in maps.
	w.boundID.Store(&sandboxID)
	w.RunID.Store(&runID)
	w.Profile.Store(&profile)
	if activityToken != "" {
		tok := activityToken
		w.ActivityToken.Store(&tok)
	} else {
		w.ActivityToken.Store(nil)
	}
	if !expiresAt.IsZero() {
		exp := expiresAt.UTC().Round(0)
		w.ExpiresAt.Store(&exp)
	} else {
		w.ExpiresAt.Store(nil)
	}
	p.bound[sandboxID] = w
	if activityToken != "" {
		p.byToken[activityToken] = w
	}

	// Bind in PoolCore (emits telemetry.RecordVMClaim + audit.Record + stateStore.SaveSandbox).
	entry := SandboxEntry{
		SandboxID:     sandboxID,
		RunID:         runID,
		Profile:       profile,
		ActivityToken: activityToken,
		VMID:          w.ID(),
		DiskPath:      w.Disk,
		CreatedAt:     time.Now().UTC().Round(0),
		ExpiresAt:     expiresAt,
	}
	_, alreadyBound, bindErr := p.core.BindSandboxWithResult(ctx, entry, elapsedMS(claimStart))
	if bindErr != nil {
		// Roll back VM binding and return VM to idle so capacity is not leaked.
		delete(p.bound, sandboxID)
		if activityToken != "" {
			if cur, ok := p.byToken[activityToken]; ok && cur == w {
				delete(p.byToken, activityToken)
			}
		}
		w.boundID.Store(nil)
		w.RunID.Store(nil)
		w.Profile.Store(nil)
		w.ActivityToken.Store(nil)
		w.ExpiresAt.Store(nil)
		if !p.closed {
			p.idle = append(p.idle, w)
			p.core.SetIdleCount(len(p.idle))
			p.mu.Unlock()
		} else {
			p.mu.Unlock()
			if w.Egress != nil {
				_ = w.Egress.Close()
			}
			if w.VM != nil {
				_ = w.VM.Stop()
			}
			if p.alloc != nil && w.Disk != "" {
				_ = p.alloc.Destroy(w.Disk)
			}
		}
		return nil, false, bindErr
	}

	if alreadyBound {
		// Concurrent race resolved against an already-bound token in PoolCore.
		delete(p.bound, sandboxID)
		if activityToken != "" {
			if cur, ok := p.byToken[activityToken]; ok && cur == w {
				delete(p.byToken, activityToken)
			}
		}
		w.boundID.Store(nil)
		w.RunID.Store(nil)
		w.Profile.Store(nil)
		w.ActivityToken.Store(nil)
		w.ExpiresAt.Store(nil)
		var existingVM *WarmVM
		if activityToken != "" {
			existingVM = p.byToken[activityToken]
		}
		if existingVM == nil {
			if coreEntry, ok := p.core.GetByToken(activityToken); ok {
				existingVM = p.bound[coreEntry.SandboxID]
			}
		}
		if !p.closed {
			p.idle = append(p.idle, w)
			p.core.SetIdleCount(len(p.idle))
			p.mu.Unlock()
		} else {
			p.mu.Unlock()
			if w.Egress != nil {
				_ = w.Egress.Close()
			}
			if w.VM != nil {
				_ = w.VM.Stop()
			}
			if p.alloc != nil && w.Disk != "" {
				_ = p.alloc.Destroy(w.Disk)
			}
		}
		if existingVM != nil {
			return existingVM, true, nil
		}
		return nil, false, fmt.Errorf("%w: %s", ErrDuplicateSandbox, sandboxID)
	}

	replenishCtx := p.egressCtx
	if replenishCtx == nil {
		replenishCtx = context.Background()
	}
	p.mu.Unlock()

	// Async replenish so warm capacity recovers after a claim.
	go func() {
		_, _ = p.Fill(replenishCtx)
	}()
	return w, false, nil
}

// Destroy stops the VM, unbinds it, removes its CoW disk, deletes its durable
// state record, and records an audited vm_teardown event with TraceID/SpanID.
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
	activityToken := strVal(w.ActivityToken.Load())

	p.mu.Lock()
	if sandboxID != "" {
		if cur, ok := p.bound[sandboxID]; ok && cur == w {
			delete(p.bound, sandboxID)
		}
	}
	if activityToken != "" {
		if cur, ok := p.byToken[activityToken]; ok && cur == w {
			delete(p.byToken, activityToken)
		}
	}
	for i, idleVM := range p.idle {
		if idleVM == w {
			p.idle = append(p.idle[:i], p.idle[i+1:]...)
			break
		}
	}
	p.core.SetIdleCount(len(p.idle))
	p.mu.Unlock()

	// Clear boundID BEFORE closing Egress / stopping VM so any racing
	// acceptLoop rejects incoming connections immediately.
	w.boundID.Store(nil)
	w.RunID.Store(nil)
	w.Profile.Store(nil)
	w.ActivityToken.Store(nil)
	w.ExpiresAt.Store(nil)
	w.ready.Store(false)

	var errs []error
	if w.Egress != nil {
		_ = w.Egress.Close()
	}
	if w.VM != nil {
		if err := w.VM.Stop(); err != nil {
			p.log.WarnContext(ctx, "vm stop failed", "sandbox_id", sandboxID, "error", err)
			errs = append(errs, err)
		}
	}
	if p.alloc != nil && w.Disk != "" {
		if err := p.alloc.Destroy(w.Disk); err != nil {
			errs = append(errs, err)
		}
	}
	if sandboxID != "" {
		if err := p.core.UnbindSandboxWithProfile(ctx, sandboxID, runID, profile); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Close stops every VM and removes all CoW disks. Call on daemon shutdown.
func (p *WarmPool) Close(ctx context.Context) {
	if p == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p.mu.Lock()
	p.closed = true
	vms := append([]*WarmVM(nil), p.idle...)
	p.idle = nil
	boundList := make([]*WarmVM, 0, len(p.bound))
	for _, w := range p.bound {
		boundList = append(boundList, w)
	}
	vms = append(vms, boundList...)
	p.bound = map[string]*WarmVM{}
	p.byToken = map[string]*WarmVM{}
	p.core.SetIdleCount(0)
	p.mu.Unlock()

	for _, w := range vms {
		sandboxID := w.BoundID()
		runID := strVal(w.RunID.Load())
		w.boundID.Store(nil)
		w.RunID.Store(nil)
		w.Profile.Store(nil)
		w.ActivityToken.Store(nil)
		w.ExpiresAt.Store(nil)
		w.ready.Store(false)

		if w.Egress != nil {
			_ = w.Egress.Close()
		}
		if w.VM != nil {
			if err := w.VM.Stop(); err != nil {
				p.log.WarnContext(ctx, "pool close: vm stop", "vm", w.id, "error", err)
			}
		}
		if p.alloc != nil && w.Disk != "" {
			if err := p.alloc.Destroy(w.Disk); err != nil {
				p.log.WarnContext(ctx, "pool close: disk destroy", "vm", w.id, "error", err)
			}
		}
		if sandboxID != "" {
			if err := p.core.UnbindSandbox(ctx, sandboxID, runID); err != nil {
				p.log.WarnContext(ctx, "pool close: unbind sandbox", "sandbox_id", sandboxID, "error", err)
			}
		}
	}
}

// Resolver returns an IdentityResolver that maps a vsock egress connection
// to the bound sandbox of the VM that received it. The pool hands each
// accepted conn a sandboxID via boundResolver.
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

// boundConn wraps an accepted vsock conn with its owning VM.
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

// ServeEgress registers the MITM proxy and starts accept loops on every
// current VM's vsock:8080 listener. VMs booted later (via Fill replenish)
// get their loop from bootVM once px is set here.
func (p *WarmPool) ServeEgress(ctx context.Context, px *proxy.MITMProxy) {
	if p == nil || px == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p.mu.Lock()
	p.px.Store(px)
	p.egressCtx = ctx
	vms := append([]*WarmVM(nil), p.idle...)
	for _, w := range p.bound {
		vms = append(vms, w)
	}
	p.mu.Unlock()
	for _, w := range vms {
		p.ensureAcceptLoop(ctx, w, px)
	}
}

func (p *WarmPool) ensureAcceptLoop(ctx context.Context, w *WarmVM, px *proxy.MITMProxy) {
	if w == nil || w.Egress == nil || px == nil {
		return
	}
	if !w.egressStarted.CompareAndSwap(false, true) {
		return
	}
	go p.acceptLoop(ctx, w, px)
}

func (p *WarmPool) ensureAcceptLoopLocked(ctx context.Context, w *WarmVM, px *proxy.MITMProxy) {
	if w == nil || w.Egress == nil || px == nil {
		return
	}
	if !w.egressStarted.CompareAndSwap(false, true) {
		return
	}
	go p.acceptLoop(ctx, w, px)
}

func (p *WarmPool) acceptLoop(ctx context.Context, w *WarmVM, px *proxy.MITMProxy) {
	if w == nil || w.Egress == nil || px == nil {
		return
	}
	for {
		conn, err := w.Egress.Accept()
		if err != nil {
			return
		}
		sandboxID := w.BoundID()
		if !ShouldAcceptEgress(sandboxID) {
			_ = conn.Close()
			continue
		}
		go px.ServeConnWithID(ctx, &boundConn{Conn: conn, w: w}, sandboxID)
	}
}
