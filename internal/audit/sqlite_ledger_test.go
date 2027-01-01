package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTemp(t *testing.T) (*Ledger, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	l, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, dbPath
}

func TestBoundaryConstants(t *testing.T) {
	cases := map[string]string{
		"BoundarySandbox":     BoundarySandbox,
		"BoundaryNetwork":     BoundaryNetwork,
		"BoundarySupplyChain": BoundarySupplyChain,
		"BoundaryIdentity":    BoundaryIdentity,
		"BoundaryPolicy":      BoundaryPolicy,
	}
	want := map[string]string{
		"BoundarySandbox":     "sandbox",
		"BoundaryNetwork":     "network",
		"BoundarySupplyChain": "supply_chain",
		"BoundaryIdentity":    "identity",
		"BoundaryPolicy":      "policy",
	}
	for k, got := range cases {
		if got != want[k] {
			t.Fatalf("%s = %q, want %q", k, got, want[k])
		}
	}
}

func TestLedgerAppendAndVerify(t *testing.T) {
	l, dbPath := openTemp(t)
	ctx := context.Background()

	boundaries := []string{
		BoundarySandbox, BoundaryNetwork, BoundarySupplyChain, BoundaryIdentity, BoundaryPolicy,
	}
	var prev string
	var last Record
	for i, b := range boundaries {
		tz := time.FixedZone("TEST+02", 2*3600)
		ts := time.Date(2026, 3, 15, 10, 0, i, 123456789, tz)
		r, err := l.Append(ctx, Record{
			Timestamp: ts,
			RunID:     "run-1", SandboxID: "sbx-1", Boundary: b,
			Profile: "level2", Decision: "permitted", Host: "api.openai.com",
		})
		if err != nil {
			t.Fatal(err)
		}
		if r.Seq != int64(i+1) {
			t.Fatalf("seq = %d, want %d", r.Seq, i+1)
		}
		if r.PrevHash != prev {
			t.Fatalf("seq %d: prev_hash %q != %q", r.Seq, r.PrevHash, prev)
		}
		if r.Hash == "" {
			t.Fatalf("seq %d: empty hash", r.Seq)
		}
		if r.Signature == "" {
			t.Fatalf("seq %d: empty signature", r.Seq)
		}
		prev = r.Hash
		last = r
	}
	n, err := l.VerifyChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(boundaries)) {
		t.Fatalf("verified %d records, want %d", n, len(boundaries))
	}

	// Reopen and verify persistence + witness integrity.
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l2, err := OpenWithOptions(dbPath, Options{RequireWitness: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	n, err = l2.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("reopen verify failed: %v", err)
	}
	if n != int64(len(boundaries)) {
		t.Fatalf("reopen verified %d records, want %d", n, len(boundaries))
	}

	// Append one more record after reopen.
	r6, err := l2.Append(ctx, Record{
		RunID: "run-1", SandboxID: "sbx-1", Boundary: BoundaryPolicy, Decision: "enforce_deny",
	})
	if err != nil {
		t.Fatalf("append after reopen failed: %v", err)
	}
	if r6.Seq != 6 || r6.PrevHash != last.Hash {
		t.Fatalf("reopened append got seq=%d prev=%q, want seq=6 prev=%q", r6.Seq, r6.PrevHash, last.Hash)
	}
	n, err = l2.VerifyChainWithTip(ctx, r6.Seq, r6.Hash)
	if err != nil {
		t.Fatalf("verify with tip after reopen failed: %v", err)
	}
	if n != 6 {
		t.Fatalf("verified %d records, want 6", n)
	}
}

func TestLedgerConcurrentAppend20Goroutines(t *testing.T) {
	l, dbPath := openTemp(t)
	ctx := context.Background()

	const goroutines = 20
	const perGoroutine = 4
	const total = goroutines * perGoroutine

	seqs := make(chan int64, total)
	errs := make(chan error, goroutines+10)

	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < perGoroutine; j++ {
				r, err := l.Append(ctx, Record{
					RunID:     fmt.Sprintf("run-%d", id),
					SandboxID: fmt.Sprintf("sbx-%d", id),
					Boundary:  BoundaryNetwork,
					Decision:  "permitted",
					Host:      fmt.Sprintf("host-%d-%d.example", id, j),
				})
				if err != nil {
					errs <- err
					return
				}
				seqs <- r.Seq
			}
		}(g)
	}

	// Run concurrent VerifyChain calls while appends are in flight.
	var verifyWG sync.WaitGroup
	for v := 0; v < 5; v++ {
		verifyWG.Add(1)
		go func() {
			defer verifyWG.Done()
			if _, err := l.VerifyChain(ctx); err != nil {
				errs <- fmt.Errorf("concurrent VerifyChain failed: %w", err)
			}
		}()
	}

	wg.Wait()
	verifyWG.Wait()
	close(seqs)
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent error: %v", err)
	}

	seen := make(map[int64]bool, total)
	for s := range seqs {
		if s < 1 || s > total {
			t.Fatalf("out-of-range seq %d", s)
		}
		if seen[s] {
			t.Fatalf("duplicate seq %d", s)
		}
		seen[s] = true
	}
	if len(seen) != total {
		t.Fatalf("got %d unique seqs, want %d", len(seen), total)
	}

	// Run VerifyChain 10 times in a row to verify 100% consistency.
	for i := 0; i < 10; i++ {
		n, err := l.VerifyChain(ctx)
		if err != nil {
			t.Fatalf("VerifyChain iteration %d failed: %v", i, err)
		}
		if n != total {
			t.Fatalf("VerifyChain iteration %d verified %d records, want %d", i, n, total)
		}
	}

	// Verify witness matches tip and has 0600 permissions.
	info, err := os.Stat(dbPath + ".witness")
	if err != nil {
		t.Fatalf("stat witness: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("witness permissions = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(dbPath + ".witness")
	if err != nil {
		t.Fatal(err)
	}
	var w witnessFile
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatalf("parse witness: %v", err)
	}
	if w.Seq != total || w.Hash == "" || w.Sig == "" {
		t.Fatalf("unexpected witness contents: %+v", w)
	}
}

func TestLedgerTamperDetection(t *testing.T) {
	l, _ := openTemp(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := l.Append(ctx, Record{RunID: "run-1", Host: "pypi.org"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.DB().Exec(`UPDATE audit_log SET host='evil.example' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.VerifyChain(ctx); err == nil {
		t.Fatal("expected tamper detection, got nil error")
	}
}

func TestLedgerTamperSignatureColumnFails(t *testing.T) {
	l, _ := openTemp(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := l.Append(ctx, Record{RunID: "run-1", Host: "api.openai.com"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.DB().Exec(`UPDATE audit_log SET signature='deadbeef' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.VerifyChain(ctx); err == nil {
		t.Fatal("expected invalid signature error, got nil")
	}
}

func TestLedgerTamperedOrRenumberedSeqDetection(t *testing.T) {
	ctx := context.Background()

	t.Run("seq covered by computeRecordHash", func(t *testing.T) {
		r1 := Record{
			Seq: 1, Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			RunID: "run-1", Host: "example.com", PrevHash: "",
		}
		r2 := r1
		r2.Seq = 2
		if computeRecordHash(r1) == computeRecordHash(r2) {
			t.Fatal("computeRecordHash must cover Seq, but hashes matched for different Seq values")
		}
	})

	t.Run("renumbered seq fails", func(t *testing.T) {
		l, _ := openTemp(t)
		for i := 0; i < 3; i++ {
			if _, err := l.Append(ctx, Record{RunID: "run-1", Host: "example.com"}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := l.DB().Exec(`UPDATE audit_log SET seq = seq + 10`); err != nil {
			t.Fatal(err)
		}
		if _, err := l.VerifyChain(ctx); err == nil {
			t.Fatal("expected error on renumbered seq, got nil")
		}
	})

	t.Run("seq zero fails", func(t *testing.T) {
		l, _ := openTemp(t)
		for i := 0; i < 2; i++ {
			if _, err := l.Append(ctx, Record{RunID: "run-1", Host: "example.com"}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := l.DB().Exec(`UPDATE audit_log SET seq = 0 WHERE seq = 1`); err != nil {
			t.Fatal(err)
		}
		if _, err := l.VerifyChain(ctx); err == nil {
			t.Fatal("expected error on seq=0, got nil")
		}
	})

	t.Run("seq gap fails", func(t *testing.T) {
		l, _ := openTemp(t)
		for i := 0; i < 3; i++ {
			if _, err := l.Append(ctx, Record{RunID: "run-1", Host: "example.com"}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := l.DB().Exec(`DELETE FROM audit_log WHERE seq = 2`); err != nil {
			t.Fatal(err)
		}
		if _, err := l.VerifyChain(ctx); err == nil {
			t.Fatal("expected error on seq gap, got nil")
		}
	})

	t.Run("delete row and renumber subsequent row fails", func(t *testing.T) {
		l, _ := openTemp(t)
		for i := 0; i < 3; i++ {
			if _, err := l.Append(ctx, Record{RunID: "run-1", Host: fmt.Sprintf("h%d.example", i)}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := l.DB().Exec(`DELETE FROM audit_log WHERE seq = 2`); err != nil {
			t.Fatal(err)
		}
		if _, err := l.DB().Exec(`UPDATE audit_log SET seq = 2 WHERE seq = 3`); err != nil {
			t.Fatal(err)
		}
		if _, err := l.VerifyChain(ctx); err == nil {
			t.Fatal("expected error on delete+renumber, got nil")
		}
	})
}

func TestLedgerTailTruncationDetectedByWitness(t *testing.T) {
	l, dbPath := openTemp(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := l.Append(ctx, Record{RunID: "run-1", Host: fmt.Sprintf("h%d.example", i)}); err != nil {
			t.Fatal(err)
		}
	}

	// Delete tail rows 4 and 5.
	if _, err := l.DB().Exec(`DELETE FROM audit_log WHERE seq >= 4`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.VerifyChain(ctx); err == nil {
		t.Fatal("expected tail truncation to fail VerifyChain via witness, got nil")
	}
	// Subsequent Append must also refuse to overwrite the witness and launder truncation.
	if _, err := l.Append(ctx, Record{RunID: "run-1", Host: "h4.example"}); err == nil {
		t.Fatal("expected Append after tail truncation to fail, got nil")
	}

	// Truncate entire table -> must still fail because witness remains.
	if _, err := l.DB().Exec(`DELETE FROM audit_log`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.VerifyChain(ctx); err == nil {
		t.Fatal("expected full truncation to fail VerifyChain via witness, got nil")
	}

	// Ensure witness file still exists on disk.
	if _, err := os.Stat(dbPath + ".witness"); err != nil {
		t.Fatalf("expected witness file to exist: %v", err)
	}
}

func TestLedgerForgedTableWithoutHMACKeyFails(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	ctx := context.Background()
	secretKey := []byte("host-secret-hmac-key-32-bytes!!")

	l, err := OpenWithOptions(dbPath, Options{Key: secretKey, RequireWitness: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := l.Append(ctx, Record{
			RunID: "run-1", Boundary: BoundaryNetwork, Decision: "permitted", Host: fmt.Sprintf("good%d.example", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	// Attacker has direct SQL access to audit.db, does NOT have secretKey,
	// deletes the witness file, and rewrites the entire audit_log table with
	// valid-looking SHA256 hash chaining (and empty or forged signatures).
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`DELETE FROM audit_log`); err != nil {
		t.Fatal(err)
	}
	var prev string
	var lastHash string
	for i := 1; i <= 4; i++ {
		rec := Record{
			Seq:       int64(i),
			Timestamp: time.Date(2026, 3, 15, 12, 0, i, 0, time.UTC),
			RunID:     "run-1",
			Boundary:  BoundaryNetwork,
			Decision:  "permitted",
			Host:      "forged.example",
			PrevHash:  prev,
		}
		rec.Hash = computeRecordHash(rec)
		if _, err := rawDB.Exec(`
INSERT INTO audit_log (seq, ts, run_id, sandbox_id, trace_id, span_id, boundary,
	profile, method, host, path, model, package_name, decision, reason,
	tokens_in, tokens_out, cost_micro_usd, prev_hash, hash, signature)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			rec.Seq, rec.Timestamp.Format(time.RFC3339Nano), rec.RunID, "", "", "",
			rec.Boundary, "", "", rec.Host, "", "", "", rec.Decision, "",
			0, 0, 0, rec.PrevHash, rec.Hash, "forgedsig"); err != nil {
			t.Fatal(err)
		}
		prev = rec.Hash
		lastHash = rec.Hash
	}
	_ = rawDB.Close()
	_ = os.Remove(dbPath + ".witness")

	// Even if attacker also writes a forged witness file, verification MUST fail.
	forgedWitness, _ := json.Marshal(witnessFile{Seq: 4, Hash: lastHash, Sig: "forgedsig"})
	if err := os.WriteFile(dbPath+".witness", forgedWitness, 0o600); err != nil {
		t.Fatal(err)
	}

	l2, err := OpenWithOptions(dbPath, Options{Key: secretKey, RequireWitness: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	if _, err := l2.VerifyChain(ctx); err == nil {
		t.Fatal("expected forged table without HMAC key to fail VerifyChain, got nil")
	}
}

func TestLedgerForgedSelfConsistentHashChainWithoutHMACKeyFails(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	ctx := context.Background()
	secretKey := []byte("another-secret-key-32-bytes-long")

	l, err := OpenWithOptions(dbPath, Options{Key: secretKey})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append(ctx, Record{
			RunID: "run-1", Boundary: BoundaryNetwork, Decision: "permitted", Host: fmt.Sprintf("orig%d.example", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()

	// Attacker updates row 2 and recomputes a 100% self-consistent SHA256 hash
	// chain across all rows (seq 1..3) with empty signatures.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := rawDB.Query(`SELECT ` + selectCols + ` FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		t.Fatal(err)
	}
	var recs []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	_ = rows.Close()

	prev := ""
	for i := range recs {
		if i == 1 {
			recs[i].Host = "evil-rewritten.example"
		}
		recs[i].PrevHash = prev
		recs[i].Signature = ""
		recs[i].Hash = computeRecordHash(recs[i])
		if _, err := rawDB.Exec(`UPDATE audit_log SET host=?, prev_hash=?, hash=?, signature='' WHERE seq=?`,
			recs[i].Host, recs[i].PrevHash, recs[i].Hash, recs[i].Seq); err != nil {
			t.Fatal(err)
		}
		prev = recs[i].Hash
	}
	_ = rawDB.Close()

	l2, err := OpenWithOptions(dbPath, Options{Key: secretKey})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	if _, err := l2.VerifyChain(ctx); err == nil {
		t.Fatal("expected forged self-consistent hash chain without HMAC signature to fail VerifyChain")
	}
}

func TestLedgerNoStrayTempFilesAndConcurrentOpen(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "audit.db")
	ctx := context.Background()

	var wg sync.WaitGroup
	ledgers := make([]*Ledger, 8)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			l, err := Open(dbPath)
			if err != nil {
				errs <- err
				return
			}
			ledgers[idx] = l
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Open failed: %v", err)
	}

	// Only one ledger appends and verifies.
	if _, err := ledgers[0].Append(ctx, Record{RunID: "run-c", Boundary: BoundarySandbox}); err != nil {
		t.Fatal(err)
	}
	if n, err := ledgers[0].VerifyChain(ctx); err != nil || n != 1 {
		t.Fatalf("verify failed: n=%d err=%v", n, err)
	}
	for _, l := range ledgers {
		if l != nil {
			_ = l.Close()
		}
	}

	// Ensure no stray .audit-key-* or .audit-witness-* temp files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if len(name) >= 12 && name[:12] == ".audit-key-*"[:12] {
			t.Fatalf("stray temp key file left behind: %s", name)
		}
		if len(name) >= 16 && name[:16] == ".audit-witness-*"[:16] {
			t.Fatalf("stray temp witness file left behind: %s", name)
		}
	}
}

func TestLedgerVerifyChainWithTip(t *testing.T) {
	l, dbPath := openTemp(t)
	ctx := context.Background()

	var last Record
	for i := 0; i < 4; i++ {
		var err error
		last, err = l.Append(ctx, Record{RunID: "run-1", Host: fmt.Sprintf("h%d.example", i)})
		if err != nil {
			t.Fatal(err)
		}
	}

	if n, err := l.VerifyChainWithTip(ctx, last.Seq, last.Hash); err != nil || n != 4 {
		t.Fatalf("exact tip verify: n=%d err=%v, want 4 nil", n, err)
	}
	if _, err := l.VerifyChainWithTip(ctx, last.Seq-1, last.Hash); err == nil {
		t.Fatal("expected error for wrong expectedSeq, got nil")
	}
	if _, err := l.VerifyChainWithTip(ctx, last.Seq, "0000000000000000"); err == nil {
		t.Fatal("expected error for wrong expectedHash, got nil")
	}
	if _, err := l.VerifyChainWithTip(ctx, 5, last.Hash); err == nil {
		t.Fatal("expected error for expectedSeq ahead of ledger, got nil")
	}
	if _, err := l.VerifyChainWithTip(ctx, -1, ""); err == nil {
		t.Fatal("expected error for negative expectedSeq, got nil")
	}
	if _, err := l.VerifyChainWithTip(ctx, 0, "nonempty"); err == nil {
		t.Fatal("expected error for empty seq with non-empty hash on non-empty ledger, got nil")
	}

	// Truncating tail AND deleting witness must still fail VerifyChainWithTip.
	if _, err := l.DB().Exec(`DELETE FROM audit_log WHERE seq = 4`); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(dbPath + ".witness")
	if _, err := l.VerifyChainWithTip(ctx, last.Seq, last.Hash); err == nil {
		t.Fatal("expected VerifyChainWithTip to fail after tail truncation even without witness, got nil")
	}
}

func TestLedgerRequireWitnessAndTamperedWitness(t *testing.T) {
	ctx := context.Background()

	// Empty DB with RequireWitness: true is valid (0 records).
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	l, err := OpenWithOptions(dbPath, Options{RequireWitness: true})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := l.VerifyChain(ctx); err != nil || n != 0 {
		t.Fatalf("empty DB with RequireWitness: n=%d err=%v, want 0 nil", n, err)
	}

	// Append records -> witness created -> VerifyChain succeeds.
	for i := 0; i < 3; i++ {
		if _, err := l.Append(ctx, Record{RunID: "run-1", Host: "api.github.com"}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := l.VerifyChain(ctx); err != nil || n != 3 {
		t.Fatalf("verified n=%d err=%v, want 3 nil", n, err)
	}

	// Delete witness file -> fails when RequireWitness is true and count > 0.
	wPath := dbPath + ".witness"
	if err := os.Remove(wPath); err != nil {
		t.Fatal(err)
	}
	if _, err := l.VerifyChain(ctx); err == nil {
		t.Fatal("expected error when witness deleted with RequireWitness=true, got nil")
	}
	if _, err := l.Append(ctx, Record{RunID: "run-1", Host: "api.github.com"}); err == nil {
		t.Fatal("expected Append error when witness missing with RequireWitness=true, got nil")
	}
	_ = l.Close()

	// When RequireWitness is false, missing witness is allowed, but tampered witness ALWAYS fails.
	l2, err := OpenWithOptions(dbPath, Options{RequireWitness: false})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	if n, err := l2.VerifyChain(ctx); err != nil || n != 3 {
		t.Fatalf("missing witness with RequireWitness=false: n=%d err=%v, want 3 nil", n, err)
	}

	// Tamper witness contents -> must fail even with RequireWitness=false.
	if err := os.WriteFile(wPath, []byte(`{"seq":3,"hash":"abc","sig":"bad"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l2.VerifyChain(ctx); err == nil {
		t.Fatal("expected tampered witness to fail VerifyChain even with RequireWitness=false")
	}
}

func TestLedgerFilePermissions(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "private", "audit")
	dbPath := filepath.Join(dir, "audit.db")

	l, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if _, err := l.Append(context.Background(), Record{RunID: "run-1", Boundary: BoundaryIdentity}); err != nil {
		t.Fatal(err)
	}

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

	keyInfo, err := os.Stat(dbPath + ".key")
	if err != nil {
		t.Fatalf("key file missing: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key permissions = %o, want 600", keyInfo.Mode().Perm())
	}
	if keyInfo.Size() != 32 {
		t.Fatalf("key size = %d, want 32", keyInfo.Size())
	}

	witInfo, err := os.Stat(dbPath + ".witness")
	if err != nil {
		t.Fatalf("witness file missing: %v", err)
	}
	if witInfo.Mode().Perm() != 0o600 {
		t.Fatalf("witness permissions = %o, want 600", witInfo.Mode().Perm())
	}

	// Pre-existing world-readable DB file must be tightened to 0600.
	dbPath2 := filepath.Join(base, "existing.db")
	if err := os.WriteFile(dbPath2, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath2, 0o644); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(dbPath2)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	info2, err := os.Stat(dbPath2)
	if err != nil {
		t.Fatal(err)
	}
	if info2.Mode().Perm() != 0o600 {
		t.Fatalf("pre-existing db permissions = %o, want 600", info2.Mode().Perm())
	}
}

func TestLedgerEnvKeyAndKeyPath(t *testing.T) {
	ctx := context.Background()

	t.Run("SANDBOX_AUDIT_HMAC_KEY", func(t *testing.T) {
		t.Setenv("SANDBOX_AUDIT_HMAC_KEY", "env-secret-hmac-key")
		dbPath := filepath.Join(t.TempDir(), "audit.db")
		l, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(ctx, Record{RunID: "run-env", Boundary: BoundaryPolicy}); err != nil {
			t.Fatal(err)
		}
		if n, err := l.VerifyChain(ctx); err != nil || n != 1 {
			t.Fatalf("verify failed: n=%d err=%v", n, err)
		}
		// Must NOT generate audit.db.key on disk when env key is provided.
		if _, err := os.Stat(dbPath + ".key"); !os.IsNotExist(err) {
			t.Fatalf("expected no .key file on disk when SANDBOX_AUDIT_HMAC_KEY is set, err=%v", err)
		}
		_ = l.Close()

		// Reopening with wrong key must fail verification.
		lWrong, err := OpenWithOptions(dbPath, Options{Key: []byte("wrong-key")})
		if err != nil {
			t.Fatal(err)
		}
		defer lWrong.Close()
		if _, err := lWrong.VerifyChain(ctx); err == nil {
			t.Fatal("expected verification failure with wrong HMAC key")
		}
	})

	t.Run("SANDBOX_AUDIT_KEY_PATH", func(t *testing.T) {
		t.Setenv("SANDBOX_AUDIT_HMAC_KEY", "")
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "audit.db")
		customKeyPath := filepath.Join(dir, "keys", "custom.hmac")
		t.Setenv("SANDBOX_AUDIT_KEY_PATH", customKeyPath)

		l, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if _, err := l.Append(ctx, Record{RunID: "run-keypath"}); err != nil {
			t.Fatal(err)
		}
		if _, err := l.VerifyChain(ctx); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(customKeyPath)
		if err != nil {
			t.Fatalf("expected custom key file at %s: %v", customKeyPath, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("custom key mode = %o, want 600", info.Mode().Perm())
		}
		if _, err := os.Stat(dbPath + ".key"); !os.IsNotExist(err) {
			t.Fatalf("expected default .key file not created, err=%v", err)
		}
	})
}

func TestLedgerLegacyEmptyDBMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	ctx := context.Background()

	// Create a DB using the legacy schema without the signature column.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacyDDL := `
CREATE TABLE audit_log (
	seq            INTEGER PRIMARY KEY AUTOINCREMENT,
	ts             TEXT    NOT NULL,
	run_id         TEXT    NOT NULL DEFAULT '',
	sandbox_id     TEXT    NOT NULL DEFAULT '',
	trace_id       TEXT    NOT NULL DEFAULT '',
	span_id        TEXT    NOT NULL DEFAULT '',
	boundary       TEXT    NOT NULL DEFAULT '',
	profile        TEXT    NOT NULL DEFAULT '',
	method         TEXT    NOT NULL DEFAULT '',
	host           TEXT    NOT NULL DEFAULT '',
	path           TEXT    NOT NULL DEFAULT '',
	model          TEXT    NOT NULL DEFAULT '',
	package_name   TEXT    NOT NULL DEFAULT '',
	decision       TEXT    NOT NULL DEFAULT '',
	reason         TEXT    NOT NULL DEFAULT '',
	tokens_in      INTEGER NOT NULL DEFAULT 0,
	tokens_out     INTEGER NOT NULL DEFAULT 0,
	cost_micro_usd INTEGER NOT NULL DEFAULT 0,
	prev_hash      TEXT    NOT NULL DEFAULT '',
	hash           TEXT    NOT NULL DEFAULT ''
);`
	if _, err := rawDB.Exec(legacyDDL); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	// Opening must migrate the schema and verify an empty legacy DB cleanly.
	l, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open on legacy DB failed: %v", err)
	}
	defer l.Close()

	if n, err := l.VerifyChain(ctx); err != nil || n != 0 {
		t.Fatalf("verify empty legacy DB: n=%d err=%v, want 0 nil", n, err)
	}
	if _, err := l.Append(ctx, Record{RunID: "run-post-migrate", Boundary: BoundarySandbox}); err != nil {
		t.Fatalf("append after legacy migration failed: %v", err)
	}
	if n, err := l.VerifyChain(ctx); err != nil || n != 1 {
		t.Fatalf("verify after migration append: n=%d err=%v, want 1 nil", n, err)
	}
}

func TestLedgerInMemoryAndLifecycle(t *testing.T) {
	ctx := context.Background()

	if _, err := Open(""); err == nil {
		t.Fatal("expected error for empty path")
	}

	l, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if l.DB() == nil {
		t.Fatal("expected non-nil DB()")
	}
	if _, err := l.Append(ctx, Record{RunID: "run-mem", Boundary: BoundarySupplyChain}); err != nil {
		t.Fatal(err)
	}
	if n, err := l.VerifyChain(ctx); err != nil || n != 1 {
		t.Fatalf("in-memory verify: n=%d err=%v, want 1 nil", n, err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.VerifyChain(ctx); err == nil {
		t.Fatal("expected error on VerifyChain after Close")
	}
}
