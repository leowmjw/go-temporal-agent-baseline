// Package audit implements the tamper-evident SQLite ledger for every
// boundary decision in the AgentBaseline Level 2 control plane.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// Boundary constants identify the trust boundary crossed by an audited event.
const (
	BoundarySandbox     = "sandbox"
	BoundaryNetwork     = "network"
	BoundarySupplyChain = "supply_chain"
	BoundaryIdentity    = "identity"
	BoundaryPolicy      = "policy"
)

// Options configures how an audit Ledger opens, signs, and verifies records.
type Options struct {
	Key            []byte
	KeyPath        string
	RequireWitness bool
}

// Record is a single canonical boundary event in the audit ledger.
type Record struct {
	Seq          int64     `json:"seq"`
	Timestamp    time.Time `json:"ts"`
	RunID        string    `json:"run_id"`
	SandboxID    string    `json:"sandbox_id"`
	TraceID      string    `json:"trace_id,omitempty"`
	SpanID       string    `json:"span_id,omitempty"`
	Boundary     string    `json:"boundary"` // sandbox | network | supply_chain | identity | policy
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
	Signature    string    `json:"signature,omitempty"`
}

type witnessFile struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
	Sig  string `json:"sig"`
}

// computeRecordHash computes SHA256 of the canonical JSON of r with only
// Hash and Signature cleared. Seq is intentionally NOT zeroed so sequence
// renumbering is detected by the hash chain.
func computeRecordHash(r Record) string {
	r.Hash = ""
	r.Signature = ""
	if !r.Timestamp.IsZero() {
		r.Timestamp = r.Timestamp.UTC().Round(0)
	}
	b, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func signHash(key []byte, hash string) string {
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(hash))
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyHashSignature(key []byte, hash, sig string) bool {
	if len(key) == 0 || sig == "" {
		return false
	}
	return verifyMAC(key, []byte(hash), sig)
}

func signWitness(key []byte, seq int64, hash string) string {
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "witness:%d:%s", seq, hash)
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyMAC(key []byte, msg []byte, hexSig string) bool {
	if len(key) == 0 || hexSig == "" {
		return false
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return hmac.Equal(mac.Sum(nil), got)
}

// Ledger is a WAL-mode, hash-chained and HMAC-signed SQLite ledger.
type Ledger struct {
	mu             sync.Mutex
	db             *sql.DB
	dbPath         string
	key            []byte
	requireWitness bool
	isMemory       bool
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
	hash           TEXT    NOT NULL DEFAULT '',
	signature      TEXT    NOT NULL DEFAULT ''
);`

// Open opens (creating if needed) the ledger database at path using default options.
func Open(path string) (*Ledger, error) {
	return OpenWithOptions(path, Options{})
}

// OpenWithOptions opens (creating if needed) the ledger database at path with
// explicit HMAC key and witness verification options.
func OpenWithOptions(path string, opts Options) (*Ledger, error) {
	if path == "" {
		return nil, errors.New("audit: empty database path")
	}
	isMemory := path == ":memory:"
	if !isMemory {
		if err := ensureSecureDBFile(path); err != nil {
			return nil, err
		}
	}

	key, err := resolveHMACKey(path, isMemory, opts)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, p := range []string{
		"PRAGMA busy_timeout = 5000",
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = FULL",
	} {
		if err := execWithBusyRetry(db, p); err != nil {
			db.Close()
			return nil, fmt.Errorf("audit: %s: %w", p, err)
		}
	}
	if err := execWithBusyRetry(db, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("audit: init schema: %w", err)
	}
	// Safely migrate existing databases created prior to the signature column.
	if err := execWithBusyRetry(db, `ALTER TABLE audit_log ADD COLUMN signature TEXT NOT NULL DEFAULT ''`); err != nil {
		if !isDuplicateColumnErr(err) {
			db.Close()
			return nil, fmt.Errorf("audit: migrate signature column: %w", err)
		}
	}
	if !isMemory {
		hardenSQLiteSidecars(path)
	}

	dbPath := ""
	if !isMemory {
		dbPath = path
	}
	return &Ledger{
		db:             db,
		dbPath:         dbPath,
		key:            key,
		requireWitness: opts.RequireWitness,
		isMemory:       isMemory,
	}, nil
}

func isDuplicateColumnErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "duplicate column")
}

func isBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") || strings.Contains(msg, "sqlite_busy")
}

func execWithBusyRetry(db *sql.DB, stmt string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := db.Exec(stmt)
		if err == nil {
			return nil
		}
		if !isBusyErr(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func shouldHardenDir(dir string) bool {
	if dir == "" || dir == "." || dir == string(filepath.Separator) {
		return false
	}
	clean := filepath.Clean(dir)
	if clean == filepath.Clean(os.TempDir()) {
		return false
	}
	return true
}

func ensureSecureDBFile(path string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("audit: mkdir %s: %w", dir, err)
		}
		if shouldHardenDir(dir) {
			if err := os.Chmod(dir, 0o700); err != nil {
				return fmt.Errorf("audit: chmod dir %s: %w", dir, err)
			}
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("audit: create db %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("audit: close db file %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("audit: chmod db %s: %w", path, err)
	}
	return nil
}

func hardenSQLiteSidecars(path string) {
	for _, suffix := range []string{"-wal", "-shm"} {
		p := path + suffix
		if _, err := os.Stat(p); err == nil {
			_ = os.Chmod(p, 0o600)
		}
	}
}

func resolveHMACKey(dbPath string, isMemory bool, opts Options) ([]byte, error) {
	if len(opts.Key) > 0 {
		k := make([]byte, len(opts.Key))
		copy(k, opts.Key)
		return k, nil
	}
	if opts.KeyPath != "" {
		return loadOrCreateKey(opts.KeyPath)
	}
	if envKey := os.Getenv("SANDBOX_AUDIT_HMAC_KEY"); envKey != "" {
		return []byte(envKey), nil
	}
	if envKeyPath := os.Getenv("SANDBOX_AUDIT_KEY_PATH"); envKeyPath != "" {
		return loadOrCreateKey(envKeyPath)
	}
	if isMemory {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, fmt.Errorf("audit: generate in-memory key: %w", err)
		}
		return k, nil
	}
	return loadOrCreateKey(dbPath + ".key")
}

func loadOrCreateKey(keyPath string) ([]byte, error) {
	data, err := os.ReadFile(keyPath)
	if err == nil {
		if len(data) == 0 {
			return nil, fmt.Errorf("audit: key file %s is empty", keyPath)
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return nil, fmt.Errorf("audit: chmod key %s: %w", keyPath, err)
		}
		return data, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("audit: read key %s: %w", keyPath, err)
	}

	dir := filepath.Dir(keyPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("audit: mkdir key dir %s: %w", dir, err)
		}
		if shouldHardenDir(dir) {
			if err := os.Chmod(dir, 0o700); err != nil {
				return nil, fmt.Errorf("audit: chmod key dir %s: %w", dir, err)
			}
		}
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("audit: generate key: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".audit-key-*")
	if err != nil {
		return nil, fmt.Errorf("audit: create temp key: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("audit: chmod temp key: %w", err)
	}
	if _, err := tmp.Write(key); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("audit: write temp key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("audit: sync temp key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("audit: close temp key: %w", err)
	}

	// Prefer atomic link so concurrent openers cannot clobber each other's key;
	// fall back to rename on filesystems without hard-link support.
	if err := os.Link(tmpPath, keyPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			_ = os.Remove(tmpPath)
			cleanup = false
			existing, readErr := os.ReadFile(keyPath)
			if readErr != nil {
				return nil, fmt.Errorf("audit: read concurrently created key %s: %w", keyPath, readErr)
			}
			if len(existing) == 0 {
				return nil, fmt.Errorf("audit: key file %s is empty", keyPath)
			}
			if chmodErr := os.Chmod(keyPath, 0o600); chmodErr != nil {
				return nil, fmt.Errorf("audit: chmod key %s: %w", keyPath, chmodErr)
			}
			return existing, nil
		}
		if renErr := os.Rename(tmpPath, keyPath); renErr != nil {
			return nil, fmt.Errorf("audit: install key %s: %w", keyPath, renErr)
		}
	} else {
		_ = os.Remove(tmpPath)
	}
	cleanup = false

	if err := os.Chmod(keyPath, 0o600); err != nil {
		return nil, fmt.Errorf("audit: chmod key %s: %w", keyPath, err)
	}
	return key, nil
}

// Close closes the underlying database.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.db.Close()
}

// DB exposes the shared database handle (used by the policy baseliner).
func (l *Ledger) DB() *sql.DB { return l.db }

// Append computes PrevHash/Seq/Hash/Signature for r, inserts it into audit_log
// inside a BEGIN IMMEDIATE transaction, and atomically updates the signed
// witness file on disk.
func (l *Ledger) Append(ctx context.Context, r Record) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	conn, err := l.db.Conn(ctx)
	if err != nil {
		return r, fmt.Errorf("audit: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return r, fmt.Errorf("audit: begin immediate: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	var (
		prevSeq  int64
		prevHash string
	)
	row := conn.QueryRowContext(ctx,
		`SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`)
	switch err := row.Scan(&prevSeq, &prevHash); {
	case errors.Is(err, sql.ErrNoRows):
		prevSeq = 0
		prevHash = ""
	case err != nil:
		return r, fmt.Errorf("audit: read tip: %w", err)
	}

	if err := l.checkPreAppendWitnessLocked(prevSeq, prevHash); err != nil {
		return r, err
	}

	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now().UTC().Round(0)
	} else {
		r.Timestamp = r.Timestamp.UTC().Round(0)
	}
	r.PrevHash = prevHash
	r.Seq = prevSeq + 1
	r.Hash = computeRecordHash(r)
	if len(l.key) > 0 {
		r.Signature = signHash(l.key, r.Hash)
	} else {
		r.Signature = ""
	}

	_, err = conn.ExecContext(ctx, `
INSERT INTO audit_log (seq, ts, run_id, sandbox_id, trace_id, span_id, boundary,
	profile, method, host, path, model, package_name, decision, reason,
	tokens_in, tokens_out, cost_micro_usd, prev_hash, hash, signature)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Seq, r.Timestamp.UTC().Format(time.RFC3339Nano), r.RunID, r.SandboxID,
		r.TraceID, r.SpanID, r.Boundary, r.Profile, r.Method, r.Host, r.Path,
		r.Model, r.PackageName, r.Decision, r.Reason, r.TokensIn, r.TokensOut,
		r.CostMicroUSD, r.PrevHash, r.Hash, r.Signature)
	if err != nil {
		return r, fmt.Errorf("audit: insert: %w", err)
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return r, fmt.Errorf("audit: commit: %w", err)
	}
	committed = true

	if !l.isMemory && l.dbPath != "" {
		w := witnessFile{
			Seq:  r.Seq,
			Hash: r.Hash,
			Sig:  signWitness(l.key, r.Seq, r.Hash),
		}
		if err := l.writeWitnessLocked(w); err != nil {
			return r, fmt.Errorf("audit: write witness: %w", err)
		}
	}
	return r, nil
}

func (l *Ledger) witnessPath() string {
	return l.dbPath + ".witness"
}

func (l *Ledger) checkPreAppendWitnessLocked(prevSeq int64, prevHash string) error {
	if l.isMemory || l.dbPath == "" {
		return nil
	}
	wPath := l.witnessPath()
	w, exists, err := l.readAndVerifyWitnessLocked(wPath)
	if err != nil {
		return err
	}
	if !exists {
		if l.requireWitness && prevSeq > 0 {
			return fmt.Errorf("audit: witness file %s is missing while ledger has %d records", wPath, prevSeq)
		}
		return nil
	}
	if w.Seq != prevSeq || w.Hash != prevHash {
		return fmt.Errorf("audit: witness mismatch before append: witness=(seq=%d, hash=%s) db=(seq=%d, hash=%s)",
			w.Seq, w.Hash, prevSeq, prevHash)
	}
	return nil
}

func (l *Ledger) writeWitnessLocked(w witnessFile) error {
	wPath := l.witnessPath()
	data, err := json.Marshal(w)
	if err != nil {
		return err
	}
	dir := filepath.Dir(wPath)
	tmp, err := os.CreateTemp(dir, ".audit-witness-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, wPath); err != nil {
		return err
	}
	cleanup = false
	if err := os.Chmod(wPath, 0o600); err != nil {
		return err
	}
	return nil
}

func (l *Ledger) readAndVerifyWitnessLocked(wPath string) (witnessFile, bool, error) {
	data, err := os.ReadFile(wPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return witnessFile{}, false, nil
		}
		return witnessFile{}, false, fmt.Errorf("audit: read witness %s: %w", wPath, err)
	}
	var w witnessFile
	if err := json.Unmarshal(data, &w); err != nil {
		return witnessFile{}, true, fmt.Errorf("audit: parse witness %s: %w", wPath, err)
	}
	if len(l.key) > 0 {
		if !verifyMAC(l.key, []byte(fmt.Sprintf("witness:%d:%s", w.Seq, w.Hash)), w.Sig) {
			return witnessFile{}, true, fmt.Errorf("audit: invalid witness signature at %s", wPath)
		}
	} else if w.Sig != "" {
		return witnessFile{}, true, fmt.Errorf("audit: witness signature present at %s without HMAC key", wPath)
	}
	return w, true, nil
}

const selectCols = `seq, ts, run_id, sandbox_id, trace_id, span_id, boundary,
	profile, method, host, path, model, package_name, decision, reason,
	tokens_in, tokens_out, cost_micro_usd, prev_hash, hash, signature`

func scanRecord(row interface{ Scan(...any) error }) (Record, error) {
	var r Record
	var ts string
	err := row.Scan(&r.Seq, &ts, &r.RunID, &r.SandboxID, &r.TraceID, &r.SpanID,
		&r.Boundary, &r.Profile, &r.Method, &r.Host, &r.Path, &r.Model,
		&r.PackageName, &r.Decision, &r.Reason, &r.TokensIn, &r.TokensOut,
		&r.CostMicroUSD, &r.PrevHash, &r.Hash, &r.Signature)
	if err != nil {
		return r, err
	}
	r.Timestamp, err = time.Parse(time.RFC3339Nano, ts)
	return r, err
}

// VerifyChain streams audit_log ordered by seq and verifies sequence continuity,
// hash chaining (including seq), per-record HMAC-SHA256 signatures, and the
// signed witness file. It returns the number of verified records.
func (l *Ledger) VerifyChain(ctx context.Context) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	count, _, err := l.verifyChainLocked(ctx)
	return count, err
}

// VerifyChainWithTip verifies the full audit chain and additionally asserts
// that the ledger's tip matches expectedSeq and expectedHash when specified.
func (l *Ledger) VerifyChainWithTip(ctx context.Context, expectedSeq int64, expectedHash string) (int64, error) {
	if expectedSeq < 0 {
		return 0, fmt.Errorf("audit: invalid expected seq %d", expectedSeq)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	count, lastHash, err := l.verifyChainLocked(ctx)
	if err != nil {
		return count, err
	}
	if expectedSeq > 0 || expectedHash != "" {
		if count != expectedSeq || lastHash != expectedHash {
			return count, fmt.Errorf("audit: tip mismatch: got (seq=%d, hash=%q), want (seq=%d, hash=%q)",
				count, lastHash, expectedSeq, expectedHash)
		}
	}
	return count, nil
}

func (l *Ledger) verifyChainLocked(ctx context.Context) (int64, string, error) {
	rows, err := l.db.QueryContext(ctx,
		`SELECT `+selectCols+` FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()

	var (
		count        int64
		expectedSeq  int64 = 1
		expectedPrev string
		lastHash     string
	)
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return count, "", fmt.Errorf("audit: scan: %w", err)
		}
		if r.Seq != expectedSeq {
			return count, "", fmt.Errorf("audit: invalid seq at position %d: got seq %d, want %d", expectedSeq, r.Seq, expectedSeq)
		}
		if r.PrevHash != expectedPrev {
			return count, "", fmt.Errorf("audit: chain broken at seq %d: prev_hash mismatch", r.Seq)
		}
		if got := computeRecordHash(r); got != r.Hash {
			return count, "", fmt.Errorf("audit: tampered record at seq %d: hash mismatch", r.Seq)
		}
		if len(l.key) > 0 {
			if r.Signature == "" {
				return count, "", fmt.Errorf("audit: missing HMAC signature at seq %d", r.Seq)
			}
			if !verifyHashSignature(l.key, r.Hash, r.Signature) {
				return count, "", fmt.Errorf("audit: invalid HMAC signature at seq %d", r.Seq)
			}
		}
		expectedPrev = r.Hash
		lastHash = r.Hash
		expectedSeq++
		count++
	}
	if err := rows.Err(); err != nil {
		return count, "", err
	}

	if !l.isMemory && l.dbPath != "" {
		wPath := l.witnessPath()
		w, exists, err := l.readAndVerifyWitnessLocked(wPath)
		if err != nil {
			return count, "", err
		}
		if exists {
			if count != w.Seq || lastHash != w.Hash {
				return count, "", fmt.Errorf("audit: witness mismatch: witness=(seq=%d, hash=%s) ledger=(seq=%d, hash=%s)",
					w.Seq, w.Hash, count, lastHash)
			}
		} else if l.requireWitness && count > 0 {
			return count, "", fmt.Errorf("audit: witness file %s missing while ledger has %d records", wPath, count)
		}
	}
	return count, lastHash, nil
}
