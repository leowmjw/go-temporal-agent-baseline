package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTempStore(t *testing.T) (*Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dbPath
}

func TestStoreFilePermissionsAndPragmas(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "secure", "state")
	dbPath := filepath.Join(dir, "state.db")

	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir permissions = %o, want 700", dirInfo.Mode().Perm())
	}

	dbInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if dbInfo.Mode().Perm() != 0o600 {
		t.Fatalf("db permissions = %o, want 600", dbInfo.Mode().Perm())
	}

	var journalMode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}

	var syncMode int
	if err := s.db.QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatal(err)
	}
	if syncMode != 2 { // 2 == FULL in SQLite
		t.Fatalf("synchronous = %d, want 2 (FULL)", syncMode)
	}

	// Pre-existing world-readable DB file must be tightened to 0600.
	existingPath := filepath.Join(base, "existing.db")
	if err := os.WriteFile(existingPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existingPath, 0o644); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	info2, err := os.Stat(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	if info2.Mode().Perm() != 0o600 {
		t.Fatalf("pre-existing db permissions = %o, want 600", info2.Mode().Perm())
	}
}

func TestStoreSandboxCRUDAndPersistence(t *testing.T) {
	s, dbPath := openTempStore(t)
	ctx := context.Background()

	created := time.Date(2026, 4, 1, 10, 0, 0, 123456789, time.UTC)
	exp := created.Add(2 * time.Hour)

	sb1 := SandboxRecord{
		SandboxID:     "sbx-1",
		VMID:          "vm-1",
		DiskPath:      "/var/sandboxes/sbx-1.img",
		RunID:         "run-1",
		Profile:       "level2-coding",
		ActivityToken: "tok-abc",
		Status:        "running",
		CreatedAt:     created,
		ExpiresAt:     exp,
	}
	sb2 := SandboxRecord{
		SandboxID:     "sbx-2",
		VMID:          "vm-2",
		DiskPath:      "/var/sandboxes/sbx-2.img",
		RunID:         "run-2",
		Profile:       "level2-research",
		ActivityToken: "",
		Status:        "starting",
		CreatedAt:     created.Add(time.Minute),
	}

	if err := s.SaveSandbox(ctx, sb1); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSandbox(ctx, sb2); err != nil {
		t.Fatal(err)
	}

	got, ok, err := s.GetSandbox(ctx, "sbx-1")
	if err != nil || !ok {
		t.Fatalf("GetSandbox sbx-1: ok=%v err=%v", ok, err)
	}
	if got.SandboxID != sb1.SandboxID || got.VMID != sb1.VMID || got.DiskPath != sb1.DiskPath ||
		got.RunID != sb1.RunID || got.Profile != sb1.Profile || got.ActivityToken != sb1.ActivityToken ||
		got.Status != sb1.Status || !got.CreatedAt.Equal(created) || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("GetSandbox mismatch: got %+v, want %+v", got, sb1)
	}

	// Lookup by activity token.
	byTok, ok, err := s.GetSandboxByActivityToken(ctx, "tok-abc")
	if err != nil || !ok || byTok.SandboxID != "sbx-1" {
		t.Fatalf("GetSandboxByActivityToken: got=%+v ok=%v err=%v", byTok, ok, err)
	}

	// Empty activity token must never match sbx-2 (which has empty ActivityToken).
	if rec, ok, err := s.GetSandboxByActivityToken(ctx, ""); err != nil || ok {
		t.Fatalf("empty token lookup must miss, got=%+v ok=%v err=%v", rec, ok, err)
	}

	// Update status via upsert.
	sb1.Status = "stopped"
	if err := s.SaveSandbox(ctx, sb1); err != nil {
		t.Fatal(err)
	}

	// Missing lookups return ok=false, err=nil.
	if _, ok, err := s.GetSandbox(ctx, "missing"); err != nil || ok {
		t.Fatalf("missing GetSandbox: ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.GetSandboxByActivityToken(ctx, "missing-tok"); err != nil || ok {
		t.Fatalf("missing GetSandboxByActivityToken: ok=%v err=%v", ok, err)
	}

	// Close and reopen to verify persistence.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	list, err := s2.ListSandboxes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].SandboxID != "sbx-1" || list[1].SandboxID != "sbx-2" {
		t.Fatalf("unexpected sandbox list: %+v", list)
	}
	if list[0].Status != "stopped" || !list[1].ExpiresAt.IsZero() {
		t.Fatalf("unexpected persisted fields: %+v", list)
	}

	// Delete sbx-1.
	if err := s2.DeleteSandbox(ctx, "sbx-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s2.GetSandbox(ctx, "sbx-1"); err != nil || ok {
		t.Fatalf("expected sbx-1 deleted, ok=%v err=%v", ok, err)
	}
	list, err = s2.ListSandboxes(ctx)
	if err != nil || len(list) != 1 || list[0].SandboxID != "sbx-2" {
		t.Fatalf("list after delete: %+v err=%v", list, err)
	}
}

func TestStoreGrantCRUDAndPersistence(t *testing.T) {
	s, dbPath := openTempStore(t)
	ctx := context.Background()

	exp := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	g1 := GrantRecord{SandboxID: "sbx-1", Profile: "p1", RunID: "run-1", ExpiresAt: exp}
	g2 := GrantRecord{SandboxID: "sbx-2", Profile: "p2", RunID: "run-2", ExpiresAt: exp.Add(time.Hour)}

	if err := s.SaveGrant(ctx, g1); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveGrant(ctx, g2); err != nil {
		t.Fatal(err)
	}

	got, ok, err := s.GetGrant(ctx, "sbx-1")
	if err != nil || !ok {
		t.Fatalf("GetGrant sbx-1: ok=%v err=%v", ok, err)
	}
	if got != g1 {
		t.Fatalf("GetGrant got %+v, want %+v", got, g1)
	}

	// Upsert grant.
	g1.ExpiresAt = exp.Add(30 * time.Minute)
	if err := s.SaveGrant(ctx, g1); err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	list, err := s2.ListGrants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ExpiresAt != g1.ExpiresAt || list[1] != g2 {
		t.Fatalf("ListGrants got %+v", list)
	}

	if err := s2.DeleteGrant(ctx, "sbx-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s2.GetGrant(ctx, "sbx-1"); err != nil || ok {
		t.Fatalf("expected grant deleted, ok=%v err=%v", ok, err)
	}
}

func TestStoreBudgetCRUDAndConcurrentAddBudgetUsage(t *testing.T) {
	s, dbPath := openTempStore(t)
	ctx := context.Background()

	if _, err := s.AddBudgetUsage(ctx, "missing", 10, 100); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("AddBudgetUsage on missing sandbox err = %v, want sql.ErrNoRows", err)
	}

	b := BudgetRecord{
		SandboxID:   "sbx-budget",
		TokenLimit:  100000,
		CostMicro:   500000,
		TokensSpent: 0,
		CostSpent:   0,
	}
	if err := s.SaveBudget(ctx, b); err != nil {
		t.Fatal(err)
	}

	const goroutines = 25
	const tokensPerCall = int64(7)
	const costPerCall = int64(13)

	errCh := make(chan error, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.AddBudgetUsage(ctx, "sbx-budget", tokensPerCall, costPerCall); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent AddBudgetUsage error: %v", err)
	}

	got, ok, err := s.GetBudget(ctx, "sbx-budget")
	if err != nil || !ok {
		t.Fatalf("GetBudget: ok=%v err=%v", ok, err)
	}
	wantTokens := goroutines * tokensPerCall
	wantCost := goroutines * costPerCall
	if got.TokensSpent != wantTokens || got.CostSpent != wantCost || got.TokenLimit != 100000 || got.CostMicro != 500000 {
		t.Fatalf("GetBudget got %+v, want tokens=%d cost=%d limits=(100000,500000)", got, wantTokens, wantCost)
	}

	// Persistence across close/reopen.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	got2, ok, err := s2.GetBudget(ctx, "sbx-budget")
	if err != nil || !ok || got2 != got {
		t.Fatalf("reopened GetBudget got=%+v ok=%v err=%v, want %+v", got2, ok, err, got)
	}

	if err := s2.DeleteBudget(ctx, "sbx-budget"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s2.GetBudget(ctx, "sbx-budget"); err != nil || ok {
		t.Fatalf("expected budget deleted, ok=%v err=%v", ok, err)
	}
}

func TestStoreBaselineWindowMultiLeaseIsolation(t *testing.T) {
	s, dbPath := openTempStore(t)
	ctx := context.Background()

	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	leaseA := BaselineWindowRecord{
		Profile:       "coding",
		LeaseID:       "lease-a",
		Approver:      "alice",
		AllowWildcard: false,
		ExpiresAt:     now.Add(time.Hour),
	}
	leaseB := BaselineWindowRecord{
		Profile:       "coding",
		LeaseID:       "lease-b",
		Approver:      "bob",
		AllowWildcard: true,
		ExpiresAt:     now.Add(2 * time.Hour),
	}
	leaseOtherProfile := BaselineWindowRecord{
		Profile:       "research",
		LeaseID:       "lease-c",
		Approver:      "carol",
		AllowWildcard: true,
		ExpiresAt:     now.Add(time.Hour),
	}
	leaseExpired := BaselineWindowRecord{
		Profile:       "coding",
		LeaseID:       "lease-expired",
		Approver:      "dave",
		AllowWildcard: true,
		ExpiresAt:     now.Add(-time.Minute),
	}
	leaseZeroExpiry := BaselineWindowRecord{
		Profile:       "coding",
		LeaseID:       "lease-zero",
		Approver:      "eve",
		AllowWildcard: true,
	}

	for _, w := range []BaselineWindowRecord{leaseA, leaseB, leaseOtherProfile, leaseExpired, leaseZeroExpiry} {
		if err := s.SaveBaselineWindow(ctx, w); err != nil {
			t.Fatal(err)
		}
	}

	// Both concurrent leases on "coding" must be active without clobbering each other.
	active, err := s.GetActiveBaselineWindows(ctx, "coding", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 2 || active[0] != leaseA || active[1] != leaseB {
		t.Fatalf("active coding leases = %+v, want [lease-a, lease-b]", active)
	}

	// Empty profile must not leak other profiles' windows.
	if leaked, err := s.GetActiveBaselineWindows(ctx, "", now); err != nil || len(leaked) != 0 {
		t.Fatalf("empty profile leaked windows: %+v err=%v", leaked, err)
	}

	// Non-UTC now at exact expiry instant for leaseA must treat leaseA as expired.
	sgt := time.FixedZone("SGT", 8*3600)
	exactExpirySGT := leaseA.ExpiresAt.In(sgt)
	atBoundary, err := s.GetActiveBaselineWindows(ctx, "coding", exactExpirySGT)
	if err != nil {
		t.Fatal(err)
	}
	if len(atBoundary) != 1 || atBoundary[0] != leaseB {
		t.Fatalf("at exact leaseA expiry in non-UTC tz, got %+v, want [lease-b]", atBoundary)
	}

	// Advancing time past leaseA leaves only leaseB active.
	activeLater, err := s.GetActiveBaselineWindows(ctx, "coding", now.Add(90*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(activeLater) != 1 || activeLater[0] != leaseB {
		t.Fatalf("active coding leases at +90m = %+v, want [lease-b]", activeLater)
	}

	// Revoking lease A must NOT revoke lease B!
	if err := s.DeleteBaselineWindowLease(ctx, "coding", "lease-a"); err != nil {
		t.Fatal(err)
	}
	activeAfterRevoke, err := s.GetActiveBaselineWindows(ctx, "coding", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(activeAfterRevoke) != 1 || activeAfterRevoke[0] != leaseB {
		t.Fatalf("after revoking lease-a, active = %+v, want [lease-b]", activeAfterRevoke)
	}

	// Persistence across close/reopen.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	activeReopened, err := s2.GetActiveBaselineWindows(ctx, "coding", now)
	if err != nil || len(activeReopened) != 1 || activeReopened[0] != leaseB {
		t.Fatalf("reopened coding leases = %+v err=%v, want [lease-b]", activeReopened, err)
	}

	// Delete all windows for "coding" -> "research" must remain completely untouched.
	if err := s2.DeleteBaselineWindowsByProfile(ctx, "coding"); err != nil {
		t.Fatal(err)
	}
	if got, err := s2.GetActiveBaselineWindows(ctx, "coding", now); err != nil || len(got) != 0 {
		t.Fatalf("expected coding windows empty, got %+v err=%v", got, err)
	}
	if got, err := s2.GetActiveBaselineWindows(ctx, "research", now); err != nil || len(got) != 1 || got[0] != leaseOtherProfile {
		t.Fatalf("research windows affected: got %+v err=%v", got, err)
	}
}

func TestStoreOpenDBShared(t *testing.T) {
	ctx := context.Background()

	if _, err := Open(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := OpenDB(nil); err == nil {
		t.Fatal("expected error for nil db")
	}

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	s, err := OpenDB(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveGrant(ctx, GrantRecord{SandboxID: "sbx-shared", Profile: "p1"}); err != nil {
		t.Fatal(err)
	}
	if g, ok, err := s.GetGrant(ctx, "sbx-shared"); err != nil || !ok || g.Profile != "p1" {
		t.Fatalf("shared OpenDB GetGrant: g=%+v ok=%v err=%v", g, ok, err)
	}

	// Closing a Store created via OpenDB must not close the caller's shared *sql.DB.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("caller db should remain open after Store.Close() from OpenDB: %v", err)
	}
	if g, ok, err := s.GetGrant(ctx, "sbx-shared"); err != nil || !ok || g.Profile != "p1" {
		t.Fatalf("GetGrant on shared db after Store.Close(): g=%+v ok=%v err=%v", g, ok, err)
	}
}

func TestStoreSaveValidation(t *testing.T) {
	s, _ := openTempStore(t)
	ctx := context.Background()

	if err := s.SaveSandbox(ctx, SandboxRecord{}); err == nil {
		t.Fatal("expected error for empty SandboxID")
	}
	if err := s.SaveGrant(ctx, GrantRecord{}); err == nil {
		t.Fatal("expected error for empty grant SandboxID")
	}
	if err := s.SaveBudget(ctx, BudgetRecord{}); err == nil {
		t.Fatal("expected error for empty budget SandboxID")
	}
	if err := s.SaveBaselineWindow(ctx, BaselineWindowRecord{Profile: "", LeaseID: "l1"}); err == nil {
		t.Fatal("expected error for empty baseline window Profile")
	}
	if err := s.SaveBaselineWindow(ctx, BaselineWindowRecord{Profile: "p1", LeaseID: ""}); err == nil {
		t.Fatal("expected error for empty baseline window LeaseID")
	}
}

func TestStoreConcurrentMixedOperations(t *testing.T) {
	s, _ := openTempStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.SaveBudget(ctx, BudgetRecord{SandboxID: "sbx-shared", TokenLimit: 10000, CostMicro: 50000}); err != nil {
		t.Fatal(err)
	}

	const workers = 12
	errCh := make(chan error, workers*4)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sid := fmt.Sprintf("sbx-%d", id)
			tok := fmt.Sprintf("tok-%d", id)
			if err := s.SaveSandbox(ctx, SandboxRecord{
				SandboxID: sid, RunID: fmt.Sprintf("run-%d", id), ActivityToken: tok,
				Status: "running", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				errCh <- err
				return
			}
			if _, ok, err := s.GetSandboxByActivityToken(ctx, tok); err != nil || !ok {
				errCh <- fmt.Errorf("lookup by token %s: ok=%v err=%w", tok, ok, err)
				return
			}
			if err := s.SaveGrant(ctx, GrantRecord{SandboxID: sid, Profile: "p1", RunID: fmt.Sprintf("run-%d", id), ExpiresAt: now.Add(time.Hour)}); err != nil {
				errCh <- err
				return
			}
			if err := s.SaveBaselineWindow(ctx, BaselineWindowRecord{
				Profile: "p1", LeaseID: fmt.Sprintf("lease-%d", id), Approver: "admin",
				ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				errCh <- err
				return
			}
			if _, err := s.AddBudgetUsage(ctx, "sbx-shared", 5, 10); err != nil {
				errCh <- err
				return
			}
			if _, err := s.ListSandboxes(ctx); err != nil {
				errCh <- err
				return
			}
			if _, err := s.ListGrants(ctx); err != nil {
				errCh <- err
				return
			}
			if _, err := s.GetActiveBaselineWindows(ctx, "p1", now); err != nil {
				errCh <- err
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent mixed op failed: %v", err)
	}

	active, err := s.GetActiveBaselineWindows(ctx, "p1", now)
	if err != nil || len(active) != workers {
		t.Fatalf("active windows = %d err=%v, want %d", len(active), err, workers)
	}
	b, ok, err := s.GetBudget(ctx, "sbx-shared")
	if err != nil || !ok || b.TokensSpent != workers*5 || b.CostSpent != workers*10 {
		t.Fatalf("shared budget = %+v ok=%v err=%v", b, ok, err)
	}
}
