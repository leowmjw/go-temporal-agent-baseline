//go:build darwin

// Package pool manages a warm pool of pre-booted networkless Linux microVMs
// backed by Apple Virtualization.framework (Code-Hex/vz/v4).
package pool

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"

	"github.com/Code-Hex/vz/v4"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/proxy"
	"github.com/leow/agentbaseline/internal/storage"
)

// Config controls the warm pool.
type Config struct {
	Size          int    // number of idle VMs to keep pre-booted
	VMLinuxPath   string // vmlinux
	InitrdPath    string // initrd.img
	CPUCount      uint   // default 2
	MemoryBytes   uint64 // default 1 GiB
	KernelCmdline string // extra kernel args
}

// WarmVM is a pre-booted microVM that can be bound to at most one run.
type WarmVM struct {
	VM      *vz.VirtualMachine
	Socket  *vz.VirtioSocketDevice
	Egress  *vz.VirtioSocketListener // host listener on vsock:8080
	boundID atomic.Pointer[string]
	RunID   atomic.Pointer[string]
	Profile atomic.Pointer[string]
	Disk    string
	id      string
}

// BoundID returns the hypervisor-bound sandbox identity (or "").
func (w *WarmVM) BoundID() string {
	if p := w.boundID.Load(); p != nil {
		return *p
	}
	return ""
}

// DialVsock implements exec.Dialer for host->guest exec on port 9000.
func (w *WarmVM) DialVsock(ctx context.Context, port uint32) (net.Conn, error) {
	return w.Socket.ConnectContext(ctx, port)
}

// WarmPool keeps Config.Size idle VMs pre-booted for <10ms claims.
type WarmPool struct {
	cfg    Config
	alloc  *storage.Allocator
	ledger *audit.Ledger
	log    *slog.Logger

	mu      sync.Mutex
	idle    []*WarmVM
	bound   map[string]*WarmVM // sandboxID -> vm
	counter atomic.Int64

	// px is set by ServeEgress; bootVM starts an accept loop for every new
	// VM once set, so replenished VMs can serve egress too.
	px atomic.Pointer[proxy.MITMProxy]
}

// New creates the pool. Boot VMs lazily via Fill.
func New(cfg Config, alloc *storage.Allocator, ledger *audit.Ledger, log *slog.Logger) *WarmPool {
	if cfg.Size <= 0 {
		cfg.Size = 2
	}
	if cfg.CPUCount == 0 {
		cfg.CPUCount = 2
	}
	if cfg.MemoryBytes == 0 {
		cfg.MemoryBytes = 1 << 30
	}
	if log == nil {
		log = slog.Default()
	}
	return &WarmPool{cfg: cfg, alloc: alloc, ledger: ledger, log: log, bound: map[string]*WarmVM{}}
}

// bootVM clones the golden rootfs and starts one microVM.
func (p *WarmPool) bootVM(ctx context.Context) (_ *WarmVM, err error) {
	n := p.counter.Add(1)
	id := fmt.Sprintf("sbx-%d", n)
	disk, err := p.alloc.Clone(id)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = p.alloc.Destroy(disk) // don't leak the CoW clone on failure
		}
	}()
	boot, err := vz.NewLinuxBootLoader(p.cfg.VMLinuxPath,
		vz.WithInitrd(p.cfg.InitrdPath),
		vz.WithCommandLine("console=hvc0 "+p.cfg.KernelCmdline))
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
		return nil, fmt.Errorf("pool: invalid VM config: %w", verr)
	}
	vm, err := vz.NewVirtualMachine(vmCfg)
	if err != nil {
		return nil, err
	}
	if err := vm.Start(); err != nil {
		return nil, fmt.Errorf("pool: start %s: %w", id, err)
	}

	w := &WarmVM{VM: vm, Disk: disk, id: id}
	devs := vm.SocketDevices()
	if len(devs) == 0 {
		vm.Stop()
		return nil, fmt.Errorf("pool: %s missing vsock device", id)
	}
	w.Socket = devs[0]
	l, err := w.Socket.Listen(8080)
	if err != nil {
		vm.Stop()
		return nil, fmt.Errorf("pool: %s listen vsock:8080: %w", id, err)
	}
	w.Egress = l
	// Check px under mu so a VM booted while ServeEgress is registering
	// can't slip past both the store and the snapshot.
	p.mu.Lock()
	if px := p.px.Load(); px != nil {
		go p.acceptLoop(ctx, w, px)
	}
	p.mu.Unlock()
	return w, nil
}

// Fill replenishes the idle pool to Config.Size.
func (p *WarmPool) Fill(ctx context.Context) {
	p.mu.Lock()
	need := p.cfg.Size - len(p.idle)
	p.mu.Unlock()
	for i := 0; i < need; i++ {
		w, err := p.bootVM(ctx)
		if err != nil {
			p.log.ErrorContext(ctx, "warm pool boot failed", "error", err)
			return
		}
		p.mu.Lock()
		p.idle = append(p.idle, w)
		p.mu.Unlock()
	}
}

// Claim atomically binds an idle VM to (runID, sandboxID, profile).
func (p *WarmPool) Claim(ctx context.Context, runID, sandboxID, profile string) (*WarmVM, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.idle) == 0 {
		return nil, fmt.Errorf("pool: no idle VM for %s", sandboxID)
	}
	w := p.idle[0]
	p.idle = p.idle[1:]
	w.boundID.Store(&sandboxID)
	w.RunID.Store(&runID)
	w.Profile.Store(&profile)
	p.bound[sandboxID] = w
	go p.Fill(context.Background()) // async replenish
	p.auditBoundary(ctx, runID, sandboxID, "sandbox", "vm_claim")
	return w, nil
}

// Destroy stops the VM, unbinds it, and removes its CoW disk.
func (p *WarmPool) Destroy(ctx context.Context, w *WarmVM) error {
	sandboxID := w.BoundID()
	p.mu.Lock()
	delete(p.bound, sandboxID)
	p.mu.Unlock()
	w.boundID.Store(nil)
	if w.Egress != nil {
		w.Egress.Close()
	}
	if w.VM != nil {
		if err := w.VM.Stop(); err != nil {
			p.log.WarnContext(ctx, "vm stop failed", "sandbox_id", sandboxID, "error", err)
		}
	}
	if err := p.alloc.Destroy(w.Disk); err != nil {
		return err
	}
	p.auditBoundary(ctx, str(w.RunID.Load()), sandboxID, "sandbox", "vm_teardown")
	return nil
}

// Close stops every VM and removes all CoW disks. Call on daemon shutdown.
func (p *WarmPool) Close(ctx context.Context) {
	p.mu.Lock()
	vms := append([]*WarmVM(nil), p.idle...)
	p.idle = nil
	for _, w := range p.bound {
		vms = append(vms, w)
	}
	p.bound = map[string]*WarmVM{}
	p.mu.Unlock()
	for _, w := range vms {
		if w.Egress != nil {
			w.Egress.Close()
		}
		if w.VM != nil {
			if err := w.VM.Stop(); err != nil {
				p.log.WarnContext(ctx, "pool close: vm stop", "vm", w.id, "error", err)
			}
		}
		if err := p.alloc.Destroy(w.Disk); err != nil {
			p.log.WarnContext(ctx, "pool close: disk destroy", "vm", w.id, "error", err)
		}
	}
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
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

func (c *boundConn) sandboxID() string { return c.w.BoundID() }

// ServeEgress registers the MITM proxy and starts accept loops on every
// current VM's vsock:8080 listener. VMs booted later (via Fill replenish)
// get their loop from bootVM once px is set here.
func (p *WarmPool) ServeEgress(ctx context.Context, px *proxy.MITMProxy) {
	p.mu.Lock()
	p.px.Store(px)
	vms := append([]*WarmVM(nil), p.idle...)
	for _, w := range p.bound {
		vms = append(vms, w)
	}
	p.mu.Unlock()
	for _, w := range vms {
		go p.acceptLoop(ctx, w, px)
	}
}

func (p *WarmPool) acceptLoop(ctx context.Context, w *WarmVM, px *proxy.MITMProxy) {
	for {
		conn, err := w.Egress.Accept()
		if err != nil {
			return
		}
		go px.ServeConnWithID(ctx, &boundConn{Conn: conn, w: w}, w.BoundID())
	}
}

func (p *WarmPool) auditBoundary(ctx context.Context, runID, sandboxID, boundary, decision string) {
	if p.ledger == nil {
		return
	}
	_, _ = p.ledger.Append(ctx, audit.Record{
		RunID: runID, SandboxID: sandboxID,
		Boundary: boundary, Decision: decision,
	})
}
