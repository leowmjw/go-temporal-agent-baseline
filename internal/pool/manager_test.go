package pool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/leow/agentbaseline/internal/audit"
	"github.com/leow/agentbaseline/internal/state"
	"github.com/leow/agentbaseline/internal/storage"
)

func openTempStateStore(t *testing.T) *state.Store {
	t.Helper()
	s, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open state store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func openTempLedger(t *testing.T) *audit.Ledger {
	t.Helper()
	l, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("open audit ledger: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func auditRowsForTest(t *testing.T, ledger *audit.Ledger) []audit.Record {
	t.Helper()
	rows, err := ledger.DB().Query(`
		SELECT seq, run_id, sandbox_id, trace_id, span_id, boundary, profile, decision
		FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		t.Fatalf("query audit_log: %v", err)
	}
	defer rows.Close()

	var out []audit.Record
	for rows.Next() {
		var r audit.Record
		if err := rows.Scan(&r.Seq, &r.RunID, &r.SandboxID, &r.TraceID, &r.SpanID, &r.Boundary, &r.Profile, &r.Decision); err != nil {
			t.Fatalf("scan audit_log: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err: %v", err)
	}
	return out
}

func TestShouldAcceptEgress(t *testing.T) {
	if ShouldAcceptEgress("") {
		t.Fatalf("ShouldAcceptEgress(\"\") = true, want false")
	}
	if ShouldAcceptEgress("   \t\n") {
		t.Fatalf("ShouldAcceptEgress(whitespace) = true, want false")
	}
	if !ShouldAcceptEgress("sbx-1") {
		t.Fatalf("ShouldAcceptEgress(\"sbx-1\") = false, want true")
	}
	if !ShouldAcceptEgress("  sbx-1  ") {
		t.Fatalf("ShouldAcceptEgress(\"  sbx-1  \") = false, want true")
	}
}

func TestConfigNormalizationAndKernelCmdline(t *testing.T) {
	cfg := normalizeConfig(Config{})
	if cfg.Size != 2 {
		t.Errorf("default Size = %d, want 2", cfg.Size)
	}
	if cfg.CPUCount != 2 {
		t.Errorf("default CPUCount = %d, want 2", cfg.CPUCount)
	}
	if cfg.MemoryBytes != 1<<30 {
		t.Errorf("default MemoryBytes = %d, want %d", cfg.MemoryBytes, uint64(1<<30))
	}
	if cfg.ReadinessTimeout != DefaultReadinessTimeout {
		t.Errorf("default ReadinessTimeout = %v, want %v", cfg.ReadinessTimeout, DefaultReadinessTimeout)
	}
	if !cfg.ReadOnlyRootFS {
		t.Errorf("default ReadOnlyRootFS = false, want true when configured")
	}
	if got := buildKernelCmdline(cfg); got != "console=hvc0 ro" {
		t.Errorf("default kernel cmdline = %q, want %q", got, "console=hvc0 ro")
	}

	// Explicit extra args should preserve ro.
	cfgWithArgs := normalizeConfig(Config{KernelCmdline: "quiet loglevel=3"})
	if got := buildKernelCmdline(cfgWithArgs); got != "console=hvc0 ro quiet loglevel=3" {
		t.Errorf("cmdline with args = %q, want %q", got, "console=hvc0 ro quiet loglevel=3")
	}

	// Do not duplicate ro if already present in KernelCmdline.
	cfgDupRO := normalizeConfig(Config{KernelCmdline: "quiet ro"})
	if got := buildKernelCmdline(cfgDupRO); got != "console=hvc0 quiet ro" {
		t.Errorf("cmdline with existing ro = %q, want %q", got, "console=hvc0 quiet ro")
	}

	// AllowRWRootFS opts out of default ReadOnlyRootFS.
	cfgRW := normalizeConfig(Config{AllowRWRootFS: true})
	if cfgRW.ReadOnlyRootFS {
		t.Errorf("AllowRWRootFS=true should keep ReadOnlyRootFS=false")
	}
	if got := buildKernelCmdline(cfgRW); got != "console=hvc0" {
		t.Errorf("rw cmdline = %q, want %q", got, "console=hvc0")
	}

	// Explicit rw token in KernelCmdline opts out of ro.
	cfgTokenRW := normalizeConfig(Config{KernelCmdline: "rw init=/init"})
	if cfgTokenRW.ReadOnlyRootFS {
		t.Errorf("KernelCmdline with rw should not enable ReadOnlyRootFS")
	}
	if got := buildKernelCmdline(cfgTokenRW); got != "console=hvc0 rw init=/init" {
		t.Errorf("token rw cmdline = %q, want %q", got, "console=hvc0 rw init=/init")
	}

	// Custom ReadinessTimeout is preserved.
	cfgCustom := normalizeConfig(Config{Size: 4, CPUCount: 4, MemoryBytes: 2 << 30, ReadOnlyRootFS: true, ReadinessTimeout: 5 * time.Second})
	if cfgCustom.Size != 4 || cfgCustom.CPUCount != 4 || cfgCustom.MemoryBytes != 2<<30 || cfgCustom.ReadinessTimeout != 5*time.Second || !cfgCustom.ReadOnlyRootFS {
		t.Errorf("custom config mismatch: %+v", cfgCustom)
	}

	// validateFileArtifact checks empty, missing, dir, and valid file.
	tmp := t.TempDir()
	validFile := filepath.Join(tmp, "vmlinux")
	if err := os.WriteFile(validFile, []byte("kernel"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateFileArtifact("vmlinux", ""); err == nil {
		t.Errorf("expected error for empty artifact path")
	}
	if err := validateFileArtifact("vmlinux", filepath.Join(tmp, "missing")); err == nil {
		t.Errorf("expected error for missing artifact path")
	}
	if err := validateFileArtifact("vmlinux", tmp); err == nil {
		t.Errorf("expected error when artifact path is a directory")
	}
	if err := validateFileArtifact("vmlinux", validFile); err != nil {
		t.Errorf("unexpected error for valid artifact file: %v", err)
	}
}

func TestPoolCoreBindValidationAndIdempotency(t *testing.T) {
	ctx := context.Background()
	core := NewPoolCore(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// Empty SandboxID must be rejected.
	if err := core.BindSandbox(ctx, SandboxEntry{SandboxID: ""}); !errors.Is(err, ErrEmptySandboxID) {
		t.Fatalf("BindSandbox empty SandboxID err = %v, want ErrEmptySandboxID", err)
	}
	if err := core.BindSandbox(ctx, SandboxEntry{SandboxID: "   "}); !errors.Is(err, ErrEmptySandboxID) {
		t.Fatalf("BindSandbox whitespace SandboxID err = %v, want ErrEmptySandboxID", err)
	}

	// Initial bind succeeds.
	exp := time.Now().UTC().Add(time.Hour).Round(0)
	first := SandboxEntry{
		SandboxID:     "sbx-1",
		RunID:         "run-1",
		Profile:       "coding",
		ActivityToken: "tok-1",
		VMID:          "vm-1",
		DiskPath:      "/work/sbx-1.img",
		ExpiresAt:     exp,
	}
	if err := core.BindSandbox(ctx, first); err != nil {
		t.Fatalf("first BindSandbox failed: %v", err)
	}
	if core.ActiveCount() != 1 || !core.IsBound("sbx-1") {
		t.Fatalf("expected sbx-1 active, count=%d", core.ActiveCount())
	}

	// Duplicate active SandboxID without ActivityToken must be rejected.
	if err := core.BindSandbox(ctx, SandboxEntry{SandboxID: "sbx-1", RunID: "run-1"}); !errors.Is(err, ErrDuplicateSandbox) {
		t.Fatalf("colliding SandboxID without token err = %v, want ErrDuplicateSandbox", err)
	}

	// Duplicate active SandboxID with mismatched ActivityToken must be rejected.
	if err := core.BindSandbox(ctx, SandboxEntry{SandboxID: "sbx-1", RunID: "run-1", ActivityToken: "tok-other"}); !errors.Is(err, ErrDuplicateSandbox) {
		t.Fatalf("colliding SandboxID with wrong token err = %v, want ErrDuplicateSandbox", err)
	}

	// Same ActivityToken from a different RunID must be rejected.
	if err := core.BindSandbox(ctx, SandboxEntry{SandboxID: "sbx-2", RunID: "run-EVIL", ActivityToken: "tok-1"}); !errors.Is(err, ErrDuplicateSandbox) {
		t.Fatalf("token collision across runs err = %v, want ErrDuplicateSandbox", err)
	}

	// Idempotent re-bind with same SandboxID and matching ActivityToken succeeds.
	if err := core.BindSandbox(ctx, SandboxEntry{
		SandboxID:     "sbx-1",
		RunID:         "run-1",
		Profile:       "coding",
		ActivityToken: "tok-1",
		VMID:          "vm-DIFFERENT-SHOULD-NOT-REPLACE",
	}); err != nil {
		t.Fatalf("idempotent re-bind failed: %v", err)
	}

	// Idempotent re-bind with same ActivityToken and new SandboxID returns existing entry without leaking a second VM!
	gotEntry, alreadyBound, err := core.BindSandboxWithResult(ctx, SandboxEntry{
		SandboxID:     "sbx-2-retry",
		RunID:         "run-1",
		Profile:       "coding",
		ActivityToken: "tok-1",
		VMID:          "vm-2",
		DiskPath:      "/work/sbx-2.img",
	}, 5.0)
	if err != nil {
		t.Fatalf("idempotent retry with same token failed: %v", err)
	}
	if !alreadyBound {
		t.Fatalf("expected alreadyBound=true on matching ActivityToken")
	}
	if gotEntry.SandboxID != "sbx-1" || gotEntry.VMID != "vm-1" || gotEntry.DiskPath != "/work/sbx-1.img" {
		t.Fatalf("idempotent bind returned %+v, want original sbx-1 entry", gotEntry)
	}
	if core.ActiveCount() != 1 || core.IsBound("sbx-2-retry") {
		t.Fatalf("idempotent retry leaked a second binding: active=%d sbx-2-retry=%v", core.ActiveCount(), core.IsBound("sbx-2-retry"))
	}

	// Bind without ActivityToken twice must fail on the second attempt (empty token is never idempotent).
	if err := core.BindSandbox(ctx, SandboxEntry{SandboxID: "sbx-no-tok", RunID: "run-2"}); err != nil {
		t.Fatalf("first bind without token failed: %v", err)
	}
	if err := core.BindSandbox(ctx, SandboxEntry{SandboxID: "sbx-no-tok", RunID: "run-2"}); !errors.Is(err, ErrDuplicateSandbox) {
		t.Fatalf("second bind without token err = %v, want ErrDuplicateSandbox", err)
	}

	// Unbind clears both bound and byToken, allowing subsequent fresh bind.
	if err := core.UnbindSandbox(ctx, "sbx-1", "run-1"); err != nil {
		t.Fatalf("UnbindSandbox failed: %v", err)
	}
	if core.IsBound("sbx-1") {
		t.Fatalf("sbx-1 should not be bound after unbind")
	}
	if _, ok := core.GetByToken("tok-1"); ok {
		t.Fatalf("tok-1 should not remain indexed after unbind")
	}
	if err := core.BindSandbox(ctx, first); err != nil {
		t.Fatalf("re-bind after unbind failed: %v", err)
	}
	if core.ActiveCount() != 2 {
		t.Fatalf("active count = %d, want 2", core.ActiveCount())
	}
}

func TestPoolCoreBindAndUnbindStateAuditAndTelemetry(t *testing.T) {
	ctx := context.Background()
	st := openTempStateStore(t)
	ledger := openTempLedger(t)

	spanExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sdktrace.NewSimpleSpanProcessor(spanExp)))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.Background())
	}()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	core := NewPoolCoreWithState(ledger, st, logger)

	// Create a real span on ctx so TraceID and SpanID are propagated into audit and telemetry.
	bindCtx, bindSpan := tp.Tracer("pool-test").Start(ctx, "authorize-and-spawn")
	wantTraceID := bindSpan.SpanContext().TraceID().String()
	wantBindSpanID := bindSpan.SpanContext().SpanID().String()

	now := time.Now().UTC().Round(0)
	exp := now.Add(30 * time.Minute)
	entry := SandboxEntry{
		SandboxID:     "sbx-audit-1",
		RunID:         "run-audit-1",
		Profile:       "level2-coding",
		ActivityToken: "act-tok-1",
		VMID:          "vm-audit-1",
		DiskPath:      "/var/sandboxes/sbx-audit-1.img",
		CreatedAt:     now,
		ExpiresAt:     exp,
	}

	if err := core.BindSandbox(bindCtx, entry); err != nil {
		t.Fatalf("BindSandbox: %v", err)
	}
	bindSpan.End()

	// 1. Verify state.Store persistence.
	rec, ok, err := st.GetSandbox(ctx, "sbx-audit-1")
	if err != nil || !ok {
		t.Fatalf("stateStore.GetSandbox: ok=%v err=%v", ok, err)
	}
	if rec.SandboxID != entry.SandboxID || rec.VMID != entry.VMID || rec.DiskPath != entry.DiskPath ||
		rec.RunID != entry.RunID || rec.Profile != entry.Profile || rec.ActivityToken != entry.ActivityToken ||
		rec.Status != "running" || !rec.CreatedAt.Equal(now) || !rec.ExpiresAt.Equal(exp) {
		t.Fatalf("persisted SandboxRecord mismatch: got %+v, want %+v", rec, entry)
	}

	// 2. Verify audit ledger recorded vm_claim with TraceID & SpanID and chain is valid.
	if n, err := ledger.VerifyChain(ctx); err != nil || n != 1 {
		t.Fatalf("VerifyChain after bind: n=%d err=%v, want 1", n, err)
	}
	rows := auditRowsForTest(t, ledger)
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}
	if rows[0].Boundary != audit.BoundarySandbox || rows[0].Decision != "vm_claim" ||
		rows[0].RunID != "run-audit-1" || rows[0].SandboxID != "sbx-audit-1" ||
		rows[0].Profile != "level2-coding" || rows[0].TraceID != wantTraceID || rows[0].SpanID != wantBindSpanID {
		t.Fatalf("unexpected vm_claim audit row: %+v (want trace=%s span=%s)", rows[0], wantTraceID, wantBindSpanID)
	}

	// 3. Verify telemetry.RecordVMClaim emitted span with duration_ms + wide log event.
	spans := spanExp.GetSpans()
	var claimSpanFound bool
	for _, sp := range spans {
		if sp.Name == "vm_claim" {
			claimSpanFound = true
			var hasDuration bool
			for _, kv := range sp.Attributes {
				if string(kv.Key) == "duration_ms" {
					hasDuration = true
				}
			}
			if !hasDuration {
				t.Errorf("vm_claim span missing duration_ms attribute: %+v", sp.Attributes)
			}
		}
	}
	if !claimSpanFound {
		t.Fatalf("expected vm_claim span from telemetry.RecordVMClaim, got %+v", spans)
	}
	logText := logBuf.String()
	if !strings.Contains(logText, `"msg":"vm_claim"`) || !strings.Contains(logText, `"duration_ms"`) || !strings.Contains(logText, `"sbx-audit-1"`) {
		t.Fatalf("expected wide slog vm_claim event with duration_ms, got: %s", logText)
	}

	// 4. Idempotent re-bind with same ActivityToken must NOT emit duplicate vm_claim audit rows.
	if err := core.BindSandbox(bindCtx, entry); err != nil {
		t.Fatalf("idempotent re-bind: %v", err)
	}
	if n, err := ledger.VerifyChain(ctx); err != nil || n != 1 {
		t.Fatalf("expected still 1 audit row after idempotent re-bind, got n=%d err=%v", n, err)
	}

	// 5. UnbindSandbox deletes state, clears in-memory maps, and records vm_teardown with TraceID/SpanID.
	unbindCtx, unbindSpan := tp.Tracer("pool-test").Start(bindCtx, "destroy-sandbox")
	wantUnbindTraceID := unbindSpan.SpanContext().TraceID().String()
	wantUnbindSpanID := unbindSpan.SpanContext().SpanID().String()

	if err := core.UnbindSandbox(unbindCtx, "sbx-audit-1", "run-audit-1"); err != nil {
		t.Fatalf("UnbindSandbox: %v", err)
	}
	unbindSpan.End()

	if _, ok, err := st.GetSandbox(ctx, "sbx-audit-1"); err != nil || ok {
		t.Fatalf("expected sandbox deleted from stateStore after unbind, ok=%v err=%v", ok, err)
	}
	if core.IsBound("sbx-audit-1") || core.ActiveCount() != 0 {
		t.Fatalf("expected active maps cleared after unbind")
	}
	if n, err := ledger.VerifyChain(ctx); err != nil || n != 2 {
		t.Fatalf("VerifyChain after unbind: n=%d err=%v, want 2", n, err)
	}
	rows = auditRowsForTest(t, ledger)
	if len(rows) != 2 {
		t.Fatalf("expected 2 audit rows, got %d", len(rows))
	}
	teardown := rows[1]
	if teardown.Boundary != audit.BoundarySandbox || teardown.Decision != "vm_teardown" ||
		teardown.RunID != "run-audit-1" || teardown.SandboxID != "sbx-audit-1" ||
		teardown.Profile != "level2-coding" || teardown.TraceID != wantUnbindTraceID || teardown.SpanID != wantUnbindSpanID {
		t.Fatalf("unexpected vm_teardown audit row: %+v (want trace=%s span=%s)", teardown, wantUnbindTraceID, wantUnbindSpanID)
	}
}

func TestPoolCoreReconcileState(t *testing.T) {
	ctx := context.Background()
	st := openTempStateStore(t)

	// Simulate sandboxes left in state.Store by a prior daemon crash.
	crashed1 := state.SandboxRecord{
		SandboxID:     "sbx-crashed-1",
		VMID:          "vm-old-1",
		DiskPath:      "/work/sbx-crashed-1.img",
		RunID:         "run-old-1",
		Profile:       "coding",
		ActivityToken: "tok-old-1",
		Status:        "running",
		CreatedAt:     time.Now().UTC().Add(-time.Hour),
	}
	crashed2 := state.SandboxRecord{
		SandboxID:     "sbx-crashed-2",
		VMID:          "vm-old-2",
		DiskPath:      "/work/sbx-crashed-2.img",
		RunID:         "run-old-2",
		Profile:       "research",
		ActivityToken: "tok-old-2",
		Status:        "running",
		CreatedAt:     time.Now().UTC().Add(-30 * time.Minute),
	}
	if err := st.SaveSandbox(ctx, crashed1); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSandbox(ctx, crashed2); err != nil {
		t.Fatal(err)
	}

	// Fresh PoolCore on startup has no in-memory bindings -> both persisted records are orphans.
	core := NewPoolCoreWithState(nil, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	activeDisks, orphans, err := core.ReconcileState(ctx)
	if err != nil {
		t.Fatalf("ReconcileState on startup: %v", err)
	}
	if len(activeDisks) != 0 {
		t.Fatalf("expected 0 activeDisks on startup, got %v", activeDisks)
	}
	if len(orphans) != 2 || orphans[0].SandboxID != "sbx-crashed-1" || orphans[1].SandboxID != "sbx-crashed-2" {
		t.Fatalf("expected 2 crashed orphans, got %+v", orphans)
	}

	// Now bind an active sandbox -> ReconcileState must report active disk separately from crashed orphans.
	activeEntry := SandboxEntry{
		SandboxID:     "sbx-live-1",
		VMID:          "vm-live-1",
		DiskPath:      "/work/sbx-live-1.img",
		RunID:         "run-live-1",
		Profile:       "coding",
		ActivityToken: "tok-live-1",
	}
	if err := core.BindSandbox(ctx, activeEntry); err != nil {
		t.Fatalf("BindSandbox active: %v", err)
	}
	activeDisks, orphans, err = core.ReconcileState(ctx)
	if err != nil {
		t.Fatalf("ReconcileState with live + crashed: %v", err)
	}
	if !activeDisks["/work/sbx-live-1.img"] || len(activeDisks) != 1 {
		t.Fatalf("activeDisks = %v, want {/work/sbx-live-1.img: true}", activeDisks)
	}
	if len(orphans) != 2 || orphans[0].SandboxID != "sbx-crashed-1" || orphans[1].SandboxID != "sbx-crashed-2" {
		t.Fatalf("expected 2 crashed orphans excluding live sandbox, got %+v", orphans)
	}

	// Nil stateStore and nil PoolCore should return safely without error.
	noStateCore := NewPoolCore(nil, nil)
	noStateCore.SetIdleCount(3)
	if noStateCore.IdleCount() != 3 {
		t.Fatalf("IdleCount = %d, want 3", noStateCore.IdleCount())
	}
	if disks, orph, err := noStateCore.ReconcileState(ctx); err != nil || len(disks) != 0 || len(orph) != 0 {
		t.Fatalf("noStateCore.ReconcileState = (%v, %v, %v)", disks, orph, err)
	}
	var nilCore *PoolCore
	if disks, orph, err := nilCore.ReconcileState(ctx); err != nil || disks == nil || len(orph) != 0 {
		t.Fatalf("nilCore.ReconcileState = (%v, %v, %v)", disks, orph, err)
	}
}

func TestWarmPoolCrossPlatformStartupReconcileAndResolver(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	golden := filepath.Join(tmp, "rootfs.img")
	workDir := filepath.Join(tmp, "work")
	if err := os.WriteFile(golden, []byte("golden-rootfs"), 0o644); err != nil {
		t.Fatal(err)
	}
	alloc, err := storage.NewAllocator(golden, workDir)
	if err != nil {
		t.Fatalf("NewAllocator: %v", err)
	}
	st := openTempStateStore(t)
	ledger := openTempLedger(t)

	wp := New(Config{
		Size:        2,
		VMLinuxPath: filepath.Join(tmp, "vmlinux"),
		InitrdPath:  filepath.Join(tmp, "initrd.img"),
	}, alloc, ledger, slog.New(slog.NewTextHandler(io.Discard, nil)))
	wp.SetStateStore(st)

	// Simulate leftover CoW disks and crashed state records from a prior crash.
	d1, err := alloc.Clone("crashed-1")
	if err != nil {
		t.Fatal(err)
	}
	d2, err := alloc.Clone("crashed-2")
	if err != nil {
		t.Fatal(err)
	}
	nonImg := filepath.Join(workDir, "sandbox-root-ca.pem")
	if err := os.WriteFile(nonImg, []byte("ca-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSandbox(ctx, state.SandboxRecord{
		SandboxID: "crashed-1", VMID: "vm-1", DiskPath: d1, Status: "running",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSandbox(ctx, state.SandboxRecord{
		SandboxID: "crashed-2", VMID: "vm-2", DiskPath: d2, Status: "running",
	}); err != nil {
		t.Fatal(err)
	}

	// ReconcileOnStartup cleans crashed records from stateStore and removes orphaned .img files.
	if err := wp.ReconcileOnStartup(ctx); err != nil {
		t.Fatalf("ReconcileOnStartup: %v", err)
	}
	if _, err := os.Stat(d1); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed, stat err=%v", d1, err)
	}
	if _, err := os.Stat(d2); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed, stat err=%v", d2, err)
	}
	if _, err := os.Stat(nonImg); err != nil {
		t.Fatalf("non-img CA file should be preserved: %v", err)
	}
	if _, err := os.Stat(golden); err != nil {
		t.Fatalf("golden rootfs should be preserved: %v", err)
	}
	remaining, err := st.ListSandboxes(ctx)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected crashed state records cleaned, got %+v err=%v", remaining, err)
	}

	// Verify Resolver and ShouldAcceptEgress integration.
	resolve := wp.Resolver()
	unboundVM := &WarmVM{}
	if id, ok := resolve(&boundConn{Conn: &net.TCPConn{}, w: unboundVM}); ok || id != "" {
		t.Fatalf("unbound resolver got (%q, %v), want (\"\", false)", id, ok)
	}
	sid := "sbx-resolved-1"
	unboundVM.boundID.Store(&sid)
	if id, ok := resolve(&boundConn{Conn: &net.TCPConn{}, w: unboundVM}); !ok || id != "sbx-resolved-1" {
		t.Fatalf("bound resolver got (%q, %v), want (\"sbx-resolved-1\", true)", id, ok)
	}
	if id, ok := resolve(&net.TCPConn{}); ok || id != "" {
		t.Fatalf("non-boundConn resolver got (%q, %v), want (\"\", false)", id, ok)
	}

	// On non-darwin platforms, VM boot/claim operations must return ErrUnsupportedPlatform.
	if runtime.GOOS != "darwin" {
		if _, err := wp.Fill(ctx); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatalf("Fill on non-darwin err = %v, want ErrUnsupportedPlatform", err)
		}
		if _, err := wp.Claim(ctx, "r1", "s1", "p1"); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatalf("Claim on non-darwin err = %v, want ErrUnsupportedPlatform", err)
		}
		if _, reused, err := wp.ClaimIdempotent(ctx, "r1", "s1", "p1", "tok", time.Time{}); !errors.Is(err, ErrUnsupportedPlatform) || reused {
			t.Fatalf("ClaimIdempotent on non-darwin = (%v, %v), want (false, ErrUnsupportedPlatform)", reused, err)
		}
		if _, err := unboundVM.DialVsock(ctx, 9000); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatalf("DialVsock on non-darwin err = %v, want ErrUnsupportedPlatform", err)
		}
	}

	wp.Close(ctx)
	wp.Close(ctx) // idempotent close
}

func TestPoolCoreConcurrentBindUnbindIdempotent(t *testing.T) {
	ctx := context.Background()
	st := openTempStateStore(t)
	ledger := openTempLedger(t)
	core := NewPoolCoreWithState(ledger, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

	const tokens = 10
	const retriesPerToken = 4

	var wg sync.WaitGroup
	errCh := make(chan error, tokens*retriesPerToken)
	for i := 0; i < tokens; i++ {
		tok := fmt.Sprintf("tok-%d", i)
		runID := fmt.Sprintf("run-%d", i)
		for j := 0; j < retriesPerToken; j++ {
			wg.Add(1)
			go func(idx, attempt int, token, rid string) {
				defer wg.Done()
				entry := SandboxEntry{
					SandboxID:     fmt.Sprintf("sbx-%d-%d", idx, attempt),
					RunID:         rid,
					Profile:       "concurrent",
					ActivityToken: token,
					VMID:          fmt.Sprintf("vm-%d-%d", idx, attempt),
					DiskPath:      fmt.Sprintf("/work/sbx-%d-%d.img", idx, attempt),
				}
				if err := core.BindSandbox(ctx, entry); err != nil {
					errCh <- err
					return
				}
				if _, _, err := core.ReconcileState(ctx); err != nil {
					errCh <- err
				}
			}(i, j, tok, runID)
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent BindSandbox/ReconcileState error: %v", err)
	}

	// Exactly one active sandbox per unique token (no leaked duplicates!).
	if got := core.ActiveCount(); got != tokens {
		t.Fatalf("ActiveCount = %d, want %d", got, tokens)
	}
	if n, err := ledger.VerifyChain(ctx); err != nil || n != tokens {
		t.Fatalf("VerifyChain = (%d, %v), want (%d, nil)", n, err, tokens)
	}

	entries := core.ActiveEntries()
	errCh2 := make(chan error, tokens)
	for _, e := range entries {
		wg.Add(1)
		go func(ent SandboxEntry) {
			defer wg.Done()
			if err := core.UnbindSandbox(ctx, ent.SandboxID, ent.RunID); err != nil {
				errCh2 <- fmt.Errorf("unbind %s: %w", ent.SandboxID, err)
			}
		}(e)
	}
	wg.Wait()
	close(errCh2)
	for err := range errCh2 {
		t.Fatalf("concurrent UnbindSandbox error: %v", err)
	}
	if core.ActiveCount() != 0 {
		t.Fatalf("expected 0 active sandboxes after unbind, got %d", core.ActiveCount())
	}
	remaining, err := st.ListSandboxes(ctx)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 remaining state records, got %+v err=%v", remaining, err)
	}
	if n, err := ledger.VerifyChain(ctx); err != nil || n != int64(tokens*2) {
		t.Fatalf("VerifyChain after unbind = (%d, %v), want (%d, nil)", n, err, tokens*2)
	}
}
