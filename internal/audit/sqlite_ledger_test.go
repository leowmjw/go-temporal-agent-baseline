package audit

import (
	"context"
	"path/filepath"
	"testing"
)

func openTemp(t *testing.T) *Ledger {
	t.Helper()
	l, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestLedgerAppendAndVerify(t *testing.T) {
	l := openTemp(t)
	ctx := context.Background()
	var prev string
	for i := 0; i < 5; i++ {
		r, err := l.Append(ctx, Record{
			RunID: "run-1", SandboxID: "sbx-1", Boundary: "network",
			Decision: "permitted", Host: "api.openai.com",
		})
		if err != nil {
			t.Fatal(err)
		}
		if r.PrevHash != prev {
			t.Fatalf("seq %d: prev_hash %q != %q", r.Seq, r.PrevHash, prev)
		}
		prev = r.Hash
	}
	n, err := l.VerifyChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 5 {
		t.Fatalf("verified %d records, want 5", n)
	}
}

func TestLedgerTamperDetection(t *testing.T) {
	l := openTemp(t)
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
