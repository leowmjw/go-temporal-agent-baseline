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
	"os"
	"strings"
	"sync"
	"time"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/state"
	"github.com/leow/agentbaseline/internal/storage"
	"github.com/leow/agentbaseline/internal/telemetry"
)

const (
	// DefaultReadinessTimeout is the maximum time bootVM waits for guest-agent
	// to answer __sbx_ping__ on vsock port 9000 before failing the boot.
	DefaultReadinessTimeout = 15 * time.Second

	defaultPoolSize          = 2
	defaultCPUCount          = 2
	defaultMemoryBytes uint64 = 1 << 30 // 1 GiB
)

// Sentinel errors returned by pool operations.
var (
	ErrUnsupportedPlatform = errors.New("pool: Virtualization.framework requires darwin/arm64")
	ErrEmptySandboxID      = errors.New("pool: empty sandbox_id")
	ErrDuplicateSandbox    = errors.New("pool: active sandbox already bound")
	ErrNoIdleVM            = errors.New("pool: no idle VM available")
)

// Config controls the warm pool.
type Config struct {
	Size             int           // number of idle VMs to keep pre-booted (default 2)
	VMLinuxPath      string        // vmlinux
	InitrdPath       string        // initrd.img
	CPUCount         uint          // default 2
	MemoryBytes      uint64        // default 1 GiB
	KernelCmdline    string        // extra kernel args
	ReadOnlyRootFS   bool          // include "ro" in kernel cmdline when true (default true when configured)
	AllowRWRootFS    bool          // explicitly opt out of default ReadOnlyRootFS when ReadOnlyRootFS is false
	ReadinessTimeout time.Duration // guest-agent vsock:9000 readiness probe timeout (default 15s)
}

// SandboxEntry describes a bound sandbox managed by PoolCore.
type SandboxEntry struct {
	SandboxID     string
	RunID         string
	Profile       string
	ActivityToken string
	VMID          string
	DiskPath      string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// PoolCore manages idle accounting, active sandbox bindings, idempotency
// tokens, audit/telemetry recording, and state-store reconciliation
// independently of the hypervisor.
type PoolCore struct {
	mu         sync.Mutex
	idleCount  int
	bound      map[string]SandboxEntry // sandboxID -> entry
	byToken    map[string]SandboxEntry // activityToken -> entry
	ledger     *audit.Ledger
	stateStore *state.Store
	log        *slog.Logger
}

// NewPoolCore creates a cross-platform PoolCore with optional audit ledger and logger.
func NewPoolCore(ledger *audit.Ledger, log *slog.Logger) *PoolCore {
	return NewPoolCoreWithState(ledger, nil, log)
}

// NewPoolCoreWithState creates a PoolCore wired with an optional audit ledger,
// state store, and logger.
func NewPoolCoreWithState(ledger *audit.Ledger, stateStore *state.Store, log *slog.Logger) *PoolCore {
	if log == nil {
		log = slog.Default()
	}
	return &PoolCore{
		bound:      map[string]SandboxEntry{},
		byToken:    map[string]SandboxEntry{},
		ledger:     ledger,
		stateStore: stateStore,
		log:        log,
	}
}

// SetLedger updates the audit ledger used by PoolCore.
func (c *PoolCore) SetLedger(l *audit.Ledger) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.ledger = l
	c.mu.Unlock()
}

// SetStateStore updates the durable state store used by PoolCore.
func (c *PoolCore) SetStateStore(st *state.Store) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.stateStore = st
	c.mu.Unlock()
}

// SetLogger updates the structured logger used by PoolCore.
func (c *PoolCore) SetLogger(log *slog.Logger) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if log == nil {
		c.log = slog.Default()
	} else {
		c.log = log
	}
	c.mu.Unlock()
}

// SetIdleCount records the current idle VM count.
func (c *PoolCore) SetIdleCount(n int) {
	if c == nil {
		return
	}
	if n < 0 {
		n = 0
	}
	c.mu.Lock()
	c.idleCount = n
	c.mu.Unlock()
}

// IdleCount returns the current tracked idle VM count.
func (c *PoolCore) IdleCount() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.idleCount
}

// ActiveCount returns the number of currently bound sandboxes.
func (c *PoolCore) ActiveCount() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bound)
}

// GetSandbox looks up an active sandbox binding by sandboxID.
func (c *PoolCore) GetSandbox(sandboxID string) (SandboxEntry, bool) {
	if c == nil {
		return SandboxEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.bound[sandboxID]
	return e, ok
}

// GetByToken looks up an active sandbox binding by non-empty activityToken.
func (c *PoolCore) GetByToken(activityToken string) (SandboxEntry, bool) {
	if c == nil || activityToken == "" {
		return SandboxEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byToken[activityToken]
	return e, ok
}

// IsBound reports whether sandboxID is currently bound.
func (c *PoolCore) IsBound(sandboxID string) bool {
	_, ok := c.GetSandbox(sandboxID)
	return ok
}

// ActiveEntries returns a snapshot of all currently bound SandboxEntry records.
func (c *PoolCore) ActiveEntries() []SandboxEntry {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]SandboxEntry, 0, len(c.bound))
	for _, e := range c.bound {
		out = append(out, e)
	}
	return out
}

// BindSandbox binds entry in PoolCore, persists it to stateStore (if set),
// emits TraceID/SpanID + telemetry.RecordVMClaim (duration_ms) + audit.Record
// ("vm_claim"), and enforces idempotent re-binding when ActivityToken matches an
// already-bound sandbox. Rejects empty SandboxID and colliding active bindings.
func (c *PoolCore) BindSandbox(ctx context.Context, entry SandboxEntry) error {
	if c == nil {
		return errors.New("pool: nil PoolCore")
	}
	start := time.Now()
	_, _, err := c.BindSandboxWithResult(ctx, entry, elapsedMS(start))
	return err
}

// BindSandboxWithResult performs the same binding and idempotency checks as
// BindSandbox, returning the bound (or existing) SandboxEntry and whether the
// call resolved idempotently against an already-bound ActivityToken.
// If durationMS is negative, elapsed duration is measured automatically.
func (c *PoolCore) BindSandboxWithResult(
	ctx context.Context,
	entry SandboxEntry,
	durationMS float64,
) (bound SandboxEntry, alreadyBound bool, err error) {
	if c == nil {
		return SandboxEntry{}, false, errors.New("pool: nil PoolCore")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	sandboxID := strings.TrimSpace(entry.SandboxID)
	if sandboxID == "" {
		err = ErrEmptySandboxID
		c.emitClaimTelemetry(ctx, entry, durationMS, start, err)
		return SandboxEntry{}, false, err
	}
	entry.SandboxID = sandboxID
	entry.RunID = strings.TrimSpace(entry.RunID)
	entry.Profile = strings.TrimSpace(entry.Profile)
	entry.ActivityToken = strings.TrimSpace(entry.ActivityToken)
	entry.VMID = strings.TrimSpace(entry.VMID)
	entry.DiskPath = strings.TrimSpace(entry.DiskPath)
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC().Round(0)
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC().Round(0)
	}
	if !entry.ExpiresAt.IsZero() {
		entry.ExpiresAt = entry.ExpiresAt.UTC().Round(0)
	}

	c.mu.Lock()
	// 1. Check idempotent match via non-empty ActivityToken first so retries
	// return the existing entry without leaking a second VM.
	if entry.ActivityToken != "" {
		if existing, ok := c.byToken[entry.ActivityToken]; ok {
			if entry.RunID != "" && existing.RunID != "" && entry.RunID != existing.RunID {
				c.mu.Unlock()
				err = fmt.Errorf("%w: activity token already bound to run %s", ErrDuplicateSandbox, existing.RunID)
				c.emitClaimTelemetry(ctx, entry, durationMS, start, err)
				return SandboxEntry{}, false, err
			}
			if cur, exists := c.bound[entry.SandboxID]; exists && cur.SandboxID != existing.SandboxID {
				c.mu.Unlock()
				err = fmt.Errorf("%w: sandbox %s already active", ErrDuplicateSandbox, entry.SandboxID)
				c.emitClaimTelemetry(ctx, entry, durationMS, start, err)
				return SandboxEntry{}, false, err
			}
			c.mu.Unlock()
			return existing, true, nil
		}
	}

	// 2. Check collision on SandboxID.
	if existing, exists := c.bound[entry.SandboxID]; exists {
		// Allow idempotent re-bind only when ActivityToken is non-empty and matches.
		if entry.ActivityToken != "" && existing.ActivityToken == entry.ActivityToken &&
			(entry.RunID == "" || existing.RunID == "" || entry.RunID == existing.RunID) {
			c.mu.Unlock()
			return existing, true, nil
		}
		c.mu.Unlock()
		err = fmt.Errorf("%w: %s", ErrDuplicateSandbox, entry.SandboxID)
		c.emitClaimTelemetry(ctx, entry, durationMS, start, err)
		return SandboxEntry{}, false, err
	}

	// 3. Fresh bind: persist to stateStore before committing in-memory state.
	if c.bound == nil {
		c.bound = map[string]SandboxEntry{}
	}
	if c.byToken == nil {
		c.byToken = map[string]SandboxEntry{}
	}
	st := c.stateStore
	ledger := c.ledger
	log := c.log

	if st != nil {
		rec := state.SandboxRecord{
			SandboxID:     entry.SandboxID,
			VMID:          entry.VMID,
			DiskPath:      entry.DiskPath,
			RunID:         entry.RunID,
			Profile:       entry.Profile,
			ActivityToken: entry.ActivityToken,
			Status:        "running",
			CreatedAt:     entry.CreatedAt,
			ExpiresAt:     entry.ExpiresAt,
		}
		if saveErr := st.SaveSandbox(ctx, rec); saveErr != nil {
			c.mu.Unlock()
			err = fmt.Errorf("pool: persist sandbox %s: %w", entry.SandboxID, saveErr)
			recordDurationMS(ctx, log, entry, durationMS, start, err)
			return SandboxEntry{}, false, err
		}
	}

	c.bound[entry.SandboxID] = entry
	if entry.ActivityToken != "" {
		c.byToken[entry.ActivityToken] = entry
	}
	c.mu.Unlock()

	// 4. Emit telemetry wide event + span and tamper-evident audit record.
	traceID, spanID := telemetry.TraceIDs(ctx)
	recordDurationMS(ctx, log, entry, durationMS, start, nil)

	if ledger != nil {
		if _, auditErr := ledger.Append(ctx, audit.Record{
			RunID:     entry.RunID,
			SandboxID: entry.SandboxID,
			TraceID:   traceID,
			SpanID:    spanID,
			Boundary:  audit.BoundarySandbox,
			Profile:   entry.Profile,
			Decision:  "vm_claim",
		}); auditErr != nil {
			// Roll back in-memory and persisted binding so pool, state, and audit do not diverge.
			c.mu.Lock()
			delete(c.bound, entry.SandboxID)
			if entry.ActivityToken != "" {
				if cur, ok := c.byToken[entry.ActivityToken]; ok && cur.SandboxID == entry.SandboxID {
					delete(c.byToken, entry.ActivityToken)
				}
			}
			stRollback := c.stateStore
			c.mu.Unlock()
			if stRollback != nil {
				_ = stRollback.DeleteSandbox(ctx, entry.SandboxID)
			}
			return SandboxEntry{}, false, fmt.Errorf("pool: audit vm_claim %s: %w", entry.SandboxID, auditErr)
		}
	}
	return entry, false, nil
}

func (c *PoolCore) emitClaimTelemetry(ctx context.Context, entry SandboxEntry, durationMS float64, start time.Time, err error) {
	c.mu.Lock()
	log := c.log
	c.mu.Unlock()
	recordDurationMS(ctx, log, entry, durationMS, start, err)
}

func recordDurationMS(ctx context.Context, log *slog.Logger, entry SandboxEntry, durationMS float64, start time.Time, err error) {
	if durationMS < 0 {
		durationMS = elapsedMS(start)
	}
	telemetry.RecordVMClaim(ctx, log, entry.RunID, entry.SandboxID, entry.Profile, durationMS, err)
}

// UnbindSandbox removes sandboxID from bound/byToken, records a "vm_teardown"
// audit event with TraceID/SpanID, and deletes the persisted state record.
func (c *PoolCore) UnbindSandbox(ctx context.Context, sandboxID, runID string) error {
	return c.UnbindSandboxWithProfile(ctx, sandboxID, runID, "")
}

// UnbindSandboxWithProfile behaves like UnbindSandbox while also supplying a
// fallback profile when the sandbox entry was not present in memory.
func (c *PoolCore) UnbindSandboxWithProfile(ctx context.Context, sandboxID, runID, profile string) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return ErrEmptySandboxID
	}
	runID = strings.TrimSpace(runID)
	profile = strings.TrimSpace(profile)

	c.mu.Lock()
	existing, existed := c.bound[sandboxID]
	delete(c.bound, sandboxID)
	if existed && existing.ActivityToken != "" {
		if cur, ok := c.byToken[existing.ActivityToken]; ok && cur.SandboxID == sandboxID {
			delete(c.byToken, existing.ActivityToken)
		}
	}
	if runID == "" && existed && existing.RunID != "" {
		runID = existing.RunID
	}
	if profile == "" && existed && existing.Profile != "" {
		profile = existing.Profile
	}
	st := c.stateStore
	ledger := c.ledger
	log := c.log
	c.mu.Unlock()

	var errs []error
	if st != nil {
		if err := st.DeleteSandbox(ctx, sandboxID); err != nil {
			errs = append(errs, fmt.Errorf("pool: delete sandbox state %s: %w", sandboxID, err))
		}
	}
	if ledger != nil {
		traceID, spanID := telemetry.TraceIDs(ctx)
		if _, err := ledger.Append(ctx, audit.Record{
			RunID:     runID,
			SandboxID: sandboxID,
			TraceID:   traceID,
			SpanID:    spanID,
			Boundary:  audit.BoundarySandbox,
			Profile:   profile,
			Decision:  "vm_teardown",
		}); err != nil {
			if log != nil {
				log.ErrorContext(ctx, "audit vm_teardown failed", "sandbox_id", sandboxID, "error", err)
			}
			errs = append(errs, fmt.Errorf("pool: audit vm_teardown %s: %w", sandboxID, err))
		}
	}
	return errors.Join(errs...)
}

// DeleteSandboxState deletes a single sandbox record from stateStore (if configured)
// without emitting an audit event. Used during crash-recovery cleanup.
func (c *PoolCore) DeleteSandboxState(ctx context.Context, sandboxID string) error {
	if c == nil || ctx == nil {
		if c == nil {
			return nil
		}
		ctx = context.Background()
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil
	}
	c.mu.Lock()
	st := c.stateStore
	c.mu.Unlock()
	if st == nil {
		return nil
	}
	return st.DeleteSandbox(ctx, sandboxID)
}

// ReconcileState inspects stateStore.ListSandboxes(ctx) against active
// in-memory bindings to identify orphaned sandbox records and disks left behind
// by a prior crash. activeDisks contains disk paths belonging to currently
// active sandboxes; orphans contains persisted records with no live binding.
func (c *PoolCore) ReconcileState(ctx context.Context) (activeDisks map[string]bool, orphans []state.SandboxRecord, err error) {
	activeDisks = map[string]bool{}
	if c == nil {
		return activeDisks, nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.Lock()
	st := c.stateStore
	activeIDs := make(map[string]SandboxEntry, len(c.bound))
	for id, e := range c.bound {
		activeIDs[id] = e
		if e.DiskPath != "" {
			activeDisks[e.DiskPath] = true
		}
	}
	c.mu.Unlock()

	if st == nil {
		return activeDisks, nil, nil
	}

	records, err := st.ListSandboxes(ctx)
	if err != nil {
		return activeDisks, nil, fmt.Errorf("pool: list persisted sandboxes: %w", err)
	}
	for _, rec := range records {
		if _, ok := activeIDs[rec.SandboxID]; ok {
			if rec.DiskPath != "" {
				activeDisks[rec.DiskPath] = true
			}
			continue
		}
		orphans = append(orphans, rec)
	}
	return activeDisks, orphans, nil
}

// ShouldAcceptEgress reports whether an egress connection carrying boundID may
// be accepted by the host MITM proxy. Unbound connections (empty or whitespace
// boundID) are rejected immediately.
func ShouldAcceptEgress(boundID string) bool {
	return strings.TrimSpace(boundID) != ""
}

// --- Shared cross-platform helpers -----------------------------------------

func normalizeConfig(cfg Config) Config {
	if cfg.Size <= 0 {
		cfg.Size = defaultPoolSize
	}
	if cfg.CPUCount == 0 {
		cfg.CPUCount = defaultCPUCount
	}
	if cfg.MemoryBytes == 0 {
		cfg.MemoryBytes = defaultMemoryBytes
	}
	if cfg.ReadinessTimeout <= 0 {
		cfg.ReadinessTimeout = DefaultReadinessTimeout
	}
	// Read-only rootfs defaults to true when configured, unless explicitly
	// opted out via AllowRWRootFS or an explicit "rw" kernel cmdline token.
	if !cfg.ReadOnlyRootFS && !cfg.AllowRWRootFS && !hasCmdlineToken(cfg.KernelCmdline, "rw") {
		cfg.ReadOnlyRootFS = true
	}
	return cfg
}

func buildKernelCmdline(cfg Config) string {
	tokens := strings.Fields(cfg.KernelCmdline)
	hasConsole := false
	hasRO := false
	hasRW := false
	for _, tok := range tokens {
		switch {
		case tok == "console" || strings.HasPrefix(tok, "console="):
			hasConsole = true
		case tok == "ro":
			hasRO = true
		case tok == "rw":
			hasRW = true
		}
	}
	parts := make([]string, 0, len(tokens)+2)
	if !hasConsole {
		parts = append(parts, "console=hvc0")
	}
	if cfg.ReadOnlyRootFS && !hasRO && !hasRW {
		parts = append(parts, "ro")
	}
	parts = append(parts, tokens...)
	return strings.Join(parts, " ")
}

func hasCmdlineToken(cmdline, want string) bool {
	for _, tok := range strings.Fields(cmdline) {
		if tok == want {
			return true
		}
	}
	return false
}

func validateFileArtifact(label, path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("pool: missing %s path", label)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("pool: %s %s not accessible: %w", label, path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("pool: %s %s is a directory, expected file", label, path)
	}
	return nil
}

func elapsedMS(start time.Time) float64 {
	ms := float64(time.Since(start).Microseconds()) / 1000.0
	if ms < 0 {
		return 0
	}
	return ms
}

func strVal(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func reconcilePoolStartup(ctx context.Context, core *PoolCore, alloc *storage.Allocator, log *slog.Logger, activeCount int) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if core == nil {
		return nil
	}
	activeDisks, orphans, err := core.ReconcileState(ctx)
	if err != nil {
		return err
	}

	var errs []error
	if len(orphans) > 0 && log != nil {
		log.WarnContext(ctx, "reconciled orphaned sandbox records from prior run",
			"orphan_count", len(orphans))
	}

	if alloc != nil {
		// When no active VMs exist, pass nil keep set to remove all leftover CoW
		// .img files. Otherwise preserve activeDisks while still cleaning orphans.
		keep := activeDisks
		if activeCount == 0 && len(activeDisks) == 0 {
			keep = nil
		}
		removed, cleanErr := alloc.CleanupOrphanDisks(keep)
		if cleanErr != nil {
			errs = append(errs, fmt.Errorf("pool: cleanup orphan disks: %w", cleanErr))
		} else if len(removed) > 0 && log != nil {
			log.InfoContext(ctx, "cleaned orphaned CoW disks on startup",
				"removed_count", len(removed))
		}
	}

	for _, o := range orphans {
		if err := core.DeleteSandboxState(ctx, o.SandboxID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
