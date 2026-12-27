// Package audit implements the tamper-evident SQLite ledger for every
// boundary decision in the AgentBaseline Level 2 control plane.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Record is a single canonical boundary event in the audit ledger.
type Record struct {
	Seq          int64     `json:"seq"`
	Timestamp    time.Time `json:"ts"`
	RunID        string    `json:"run_id"`
	SandboxID    string    `json:"sandbox_id"`
	TraceID      string    `json:"trace_id,omitempty"`
	SpanID       string    `json:"span_id,omitempty"`
	Boundary     string    `json:"boundary"` // sandbox | network | supply_chain | identity
	Profile      string    `json:"profile"`
	Method       string    `json:"method,omitempty"`
	Host         string    `json:"host,omitempty"`
	Path         string    `json:"path,omitempty"`
	Model        string    `json:"model,omitempty"`
	PackageName  string    `json:"package_name,omitempty"`
	Decision     string    `json:"decision"` // permitted | baseline_allow | baseline_expand | enforce_deny | enforce_forbid
	Reason       string    `json:"reason,omitempty"`
	TokensIn     int64     `json:"tokens_in,omitempty"`
	TokensOut    int64     `json:"tokens_out,omitempty"`
	CostMicroUSD int64     `json:"cost_micro_usd,omitempty"`
	PrevHash     string    `json:"prev_hash"`
	Hash         string    `json:"hash"`
}

// computeRecordHash reproduces the hash formula from the spec:
// SHA256(json.Marshal(Record{Seq: 0, Hash: "", PrevHash: prevHash, ...})).
func computeRecordHash(r Record) string {
	r.Seq = 0
	r.Hash = ""
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Ledger is a WAL-mode, hash-chained SQLite ledger.
type Ledger struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS audit_log (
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

// Open opens (creating if needed) the ledger database at path.
func Open(path string) (*Ledger, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, p := range []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = FULL",
	} {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("audit: %s: %w", p, err)
		}
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Ledger{db: db}, nil
}

// Close closes the underlying database.
func (l *Ledger) Close() error { return l.db.Close() }

// DB exposes the shared database handle (used by the policy baseliner).
func (l *Ledger) DB() *sql.DB { return l.db }

// Append computes PrevHash/Hash for r and inserts it into audit_log.
func (l *Ledger) Append(ctx context.Context, r Record) (Record, error) {
	var prevHash string
	row := l.db.QueryRowContext(ctx,
		`SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1`)
	switch err := row.Scan(&prevHash); {
	case errors.Is(err, sql.ErrNoRows):
		prevHash = ""
	case err != nil:
		return r, fmt.Errorf("audit: read tip: %w", err)
	}
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now().UTC()
	}
	r.PrevHash = prevHash
	r.Hash = computeRecordHash(r)
	res, err := l.db.ExecContext(ctx, `
INSERT INTO audit_log (ts, run_id, sandbox_id, trace_id, span_id, boundary,
	profile, method, host, path, model, package_name, decision, reason,
	tokens_in, tokens_out, cost_micro_usd, prev_hash, hash)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Timestamp.UTC().Format(time.RFC3339Nano), r.RunID, r.SandboxID,
		r.TraceID, r.SpanID, r.Boundary, r.Profile, r.Method, r.Host, r.Path,
		r.Model, r.PackageName, r.Decision, r.Reason, r.TokensIn, r.TokensOut,
		r.CostMicroUSD, r.PrevHash, r.Hash)
	if err != nil {
		return r, fmt.Errorf("audit: insert: %w", err)
	}
	r.Seq, _ = res.LastInsertId()
	return r, nil
}

const selectCols = `seq, ts, run_id, sandbox_id, trace_id, span_id, boundary,
	profile, method, host, path, model, package_name, decision, reason,
	tokens_in, tokens_out, cost_micro_usd, prev_hash, hash`

func scanRecord(row interface{ Scan(...any) error }) (Record, error) {
	var r Record
	var ts string
	err := row.Scan(&r.Seq, &ts, &r.RunID, &r.SandboxID, &r.TraceID, &r.SpanID,
		&r.Boundary, &r.Profile, &r.Method, &r.Host, &r.Path, &r.Model,
		&r.PackageName, &r.Decision, &r.Reason, &r.TokensIn, &r.TokensOut,
		&r.CostMicroUSD, &r.PrevHash, &r.Hash)
	if err != nil {
		return r, err
	}
	r.Timestamp, err = time.Parse(time.RFC3339Nano, ts)
	return r, err
}

// VerifyChain streams audit_log ordered by seq and asserts that each row's
// prev_hash equals the previous row's hash and that each row's hash matches
// its recomputed value. It returns the number of verified records.
func (l *Ledger) VerifyChain(ctx context.Context) (int64, error) {
	rows, err := l.db.QueryContext(ctx,
		`SELECT `+selectCols+` FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var (
		count        int64
		expectedPrev string
	)
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return count, fmt.Errorf("audit: scan: %w", err)
		}
		if r.PrevHash != expectedPrev {
			return count, fmt.Errorf("audit: chain broken at seq %d: prev_hash mismatch", r.Seq)
		}
		if got := computeRecordHash(r); got != r.Hash {
			return count, fmt.Errorf("audit: tampered record at seq %d: hash mismatch", r.Seq)
		}
		expectedPrev = r.Hash
		count++
	}
	return count, rows.Err()
}
