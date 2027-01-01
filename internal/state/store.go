// Package state implements the durable pure-Go SQLite state store for
// sandboxes, capability grants, metered budgets, and baseline windows in the
// AgentBaseline Level 2 control plane.
package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// SandboxRecord tracks the lifecycle and identity metadata of a sandbox.
type SandboxRecord struct {
	SandboxID     string    `json:"sandbox_id"`
	VMID          string    `json:"vmid,omitempty"`
	DiskPath      string    `json:"disk_path,omitempty"`
	RunID         string    `json:"run_id,omitempty"`
	Profile       string    `json:"profile,omitempty"`
	ActivityToken string    `json:"activity_token,omitempty"`
	Status        string    `json:"status,omitempty"`
	CreatedAt     time.Time `json:"created_at,omitempty"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
}

// GrantRecord persists an active per-sandbox capability grant.
type GrantRecord struct {
	SandboxID string    `json:"sandbox_id"`
	Profile   string    `json:"profile"`
	RunID     string    `json:"run_id,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// BudgetRecord persists token and cost limits and accumulated spend for a sandbox.
type BudgetRecord struct {
	SandboxID   string `json:"sandbox_id"`
	TokenLimit  int64  `json:"token_limit"`
	CostMicro   int64  `json:"cost_micro"`
	TokensSpent int64  `json:"tokens_spent"`
	CostSpent   int64  `json:"cost_spent"`
}

// BaselineWindowRecord represents one approved baselining lease on a profile.
// Multiple concurrent leases on the same profile are keyed by (Profile, LeaseID).
type BaselineWindowRecord struct {
	Profile       string    `json:"profile"`
	LeaseID       string    `json:"lease_id"`
	Approver      string    `json:"approver,omitempty"`
	AllowWildcard bool      `json:"allow_wildcard"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
}

// Store is a thread-safe, WAL-mode SQLite persistence layer for control-plane state.
type Store struct {
	mu     sync.Mutex
	db     *sql.DB
	ownsDB bool
	closed bool
}

const schema = `
CREATE TABLE IF NOT EXISTS sandboxes (
	sandbox_id     TEXT PRIMARY KEY,
	vmid           TEXT NOT NULL DEFAULT '',
	disk_path      TEXT NOT NULL DEFAULT '',
	run_id         TEXT NOT NULL DEFAULT '',
	profile        TEXT NOT NULL DEFAULT '',
	activity_token TEXT NOT NULL DEFAULT '',
	status         TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL DEFAULT '',
	expires_at     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sandboxes_activity_token
	ON sandboxes (activity_token);

CREATE TABLE IF NOT EXISTS grants (
	sandbox_id TEXT PRIMARY KEY,
	profile    TEXT NOT NULL DEFAULT '',
	run_id     TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS budgets (
	sandbox_id   TEXT    PRIMARY KEY,
	token_limit  INTEGER NOT NULL DEFAULT 0,
	cost_micro   INTEGER NOT NULL DEFAULT 0,
	tokens_spent INTEGER NOT NULL DEFAULT 0,
	cost_spent   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS baseline_windows (
	profile        TEXT    NOT NULL,
	lease_id       TEXT    NOT NULL,
	approver       TEXT    NOT NULL DEFAULT '',
	allow_wildcard INTEGER NOT NULL DEFAULT 0,
	expires_at     TEXT    NOT NULL DEFAULT '',
	PRIMARY KEY (profile, lease_id)
);
CREATE INDEX IF NOT EXISTS idx_baseline_windows_profile
	ON baseline_windows (profile);`

// Open opens (creating if needed) a state database at path with hardened
// directory (0700) and file (0600) permissions, WAL mode, and synchronous=FULL.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("state: empty database path")
	}
	isMemory := path == ":memory:"
	if !isMemory {
		if err := ensureSecureDBFile(path); err != nil {
			return nil, err
		}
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
			_ = db.Close()
			return nil, fmt.Errorf("state: %s: %w", p, err)
		}
	}
	if err := execWithBusyRetry(db, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: init schema: %w", err)
	}
	if !isMemory {
		hardenSQLiteSidecars(path)
	}
	return &Store{db: db, ownsDB: true}, nil
}

// OpenDB initializes control-plane state tables on an existing *sql.DB handle.
// The caller retains ownership of db and is responsible for closing it.
func OpenDB(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("state: nil db")
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("state: init schema: %w", err)
	}
	return &Store{db: db, ownsDB: false}, nil
}

// Close releases the underlying database if owned by this Store.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if !s.ownsDB {
		return nil
	}
	return s.db.Close()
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
			return fmt.Errorf("state: mkdir %s: %w", dir, err)
		}
		if shouldHardenDir(dir) {
			if err := os.Chmod(dir, 0o700); err != nil {
				return fmt.Errorf("state: chmod dir %s: %w", dir, err)
			}
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("state: create db %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("state: close db file %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("state: chmod db %s: %w", path, err)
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

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Round(0).Format(time.RFC3339Nano)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, s)
}

// --- Sandbox methods ---

// SaveSandbox inserts or updates a sandbox record.
func (s *Store) SaveSandbox(ctx context.Context, r SandboxRecord) error {
	if r.SandboxID == "" {
		return errors.New("state: empty sandbox_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO sandboxes (sandbox_id, vmid, disk_path, run_id, profile, activity_token, status, created_at, expires_at)
VALUES (?,?,?,?,?,?,?,?,?)
ON CONFLICT(sandbox_id) DO UPDATE SET
	vmid = excluded.vmid,
	disk_path = excluded.disk_path,
	run_id = excluded.run_id,
	profile = excluded.profile,
	activity_token = excluded.activity_token,
	status = excluded.status,
	created_at = excluded.created_at,
	expires_at = excluded.expires_at`,
		r.SandboxID, r.VMID, r.DiskPath, r.RunID, r.Profile, r.ActivityToken, r.Status,
		formatTime(r.CreatedAt), formatTime(r.ExpiresAt))
	if err != nil {
		return fmt.Errorf("state: save sandbox: %w", err)
	}
	return nil
}

// GetSandbox looks up a sandbox by its sandbox ID.
func (s *Store) GetSandbox(ctx context.Context, sandboxID string) (SandboxRecord, bool, error) {
	if sandboxID == "" {
		return SandboxRecord{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx, `
SELECT sandbox_id, vmid, disk_path, run_id, profile, activity_token, status, created_at, expires_at
FROM sandboxes WHERE sandbox_id = ?`, sandboxID)
	r, err := scanSandbox(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SandboxRecord{}, false, nil
	}
	if err != nil {
		return SandboxRecord{}, false, fmt.Errorf("state: get sandbox: %w", err)
	}
	return r, true, nil
}

// GetSandboxByActivityToken looks up a sandbox by its activity token.
func (s *Store) GetSandboxByActivityToken(ctx context.Context, token string) (SandboxRecord, bool, error) {
	if token == "" {
		return SandboxRecord{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx, `
SELECT sandbox_id, vmid, disk_path, run_id, profile, activity_token, status, created_at, expires_at
FROM sandboxes WHERE activity_token = ?
ORDER BY created_at DESC, sandbox_id ASC LIMIT 1`, token)
	r, err := scanSandbox(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SandboxRecord{}, false, nil
	}
	if err != nil {
		return SandboxRecord{}, false, fmt.Errorf("state: get sandbox by activity token: %w", err)
	}
	return r, true, nil
}

// DeleteSandbox removes a sandbox record by sandbox ID.
func (s *Store) DeleteSandbox(ctx context.Context, sandboxID string) error {
	if sandboxID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sandboxes WHERE sandbox_id = ?`, sandboxID); err != nil {
		return fmt.Errorf("state: delete sandbox: %w", err)
	}
	return nil
}

// ListSandboxes returns all persisted sandbox records ordered by sandbox ID.
func (s *Store) ListSandboxes(ctx context.Context) ([]SandboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx, `
SELECT sandbox_id, vmid, disk_path, run_id, profile, activity_token, status, created_at, expires_at
FROM sandboxes ORDER BY sandbox_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("state: list sandboxes: %w", err)
	}
	defer rows.Close()

	var out []SandboxRecord
	for rows.Next() {
		r, err := scanSandbox(rows)
		if err != nil {
			return nil, fmt.Errorf("state: scan sandbox: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func scanSandbox(row interface{ Scan(...any) error }) (SandboxRecord, error) {
	var (
		r                 SandboxRecord
		createdAt, expStr string
	)
	if err := row.Scan(&r.SandboxID, &r.VMID, &r.DiskPath, &r.RunID, &r.Profile,
		&r.ActivityToken, &r.Status, &createdAt, &expStr); err != nil {
		return SandboxRecord{}, err
	}
	var err error
	if r.CreatedAt, err = parseTime(createdAt); err != nil {
		return SandboxRecord{}, err
	}
	if r.ExpiresAt, err = parseTime(expStr); err != nil {
		return SandboxRecord{}, err
	}
	return r, nil
}

// --- Grant methods ---

// SaveGrant inserts or updates a capability grant record.
func (s *Store) SaveGrant(ctx context.Context, g GrantRecord) error {
	if g.SandboxID == "" {
		return errors.New("state: empty sandbox_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO grants (sandbox_id, profile, run_id, expires_at)
VALUES (?,?,?,?)
ON CONFLICT(sandbox_id) DO UPDATE SET
	profile = excluded.profile,
	run_id = excluded.run_id,
	expires_at = excluded.expires_at`,
		g.SandboxID, g.Profile, g.RunID, formatTime(g.ExpiresAt))
	if err != nil {
		return fmt.Errorf("state: save grant: %w", err)
	}
	return nil
}

// GetGrant looks up a grant by sandbox ID.
func (s *Store) GetGrant(ctx context.Context, sandboxID string) (GrantRecord, bool, error) {
	if sandboxID == "" {
		return GrantRecord{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx, `
SELECT sandbox_id, profile, run_id, expires_at
FROM grants WHERE sandbox_id = ?`, sandboxID)
	g, err := scanGrant(row)
	if errors.Is(err, sql.ErrNoRows) {
		return GrantRecord{}, false, nil
	}
	if err != nil {
		return GrantRecord{}, false, fmt.Errorf("state: get grant: %w", err)
	}
	return g, true, nil
}

// DeleteGrant removes a grant record by sandbox ID.
func (s *Store) DeleteGrant(ctx context.Context, sandboxID string) error {
	if sandboxID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM grants WHERE sandbox_id = ?`, sandboxID); err != nil {
		return fmt.Errorf("state: delete grant: %w", err)
	}
	return nil
}

// ListGrants returns all persisted grant records ordered by sandbox ID.
func (s *Store) ListGrants(ctx context.Context) ([]GrantRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx, `
SELECT sandbox_id, profile, run_id, expires_at
FROM grants ORDER BY sandbox_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("state: list grants: %w", err)
	}
	defer rows.Close()

	var out []GrantRecord
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, fmt.Errorf("state: scan grant: %w", err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func scanGrant(row interface{ Scan(...any) error }) (GrantRecord, error) {
	var (
		g      GrantRecord
		expStr string
	)
	if err := row.Scan(&g.SandboxID, &g.Profile, &g.RunID, &expStr); err != nil {
		return GrantRecord{}, err
	}
	var err error
	if g.ExpiresAt, err = parseTime(expStr); err != nil {
		return GrantRecord{}, err
	}
	return g, nil
}

// --- Budget methods ---

// SaveBudget inserts or updates a sandbox budget record.
func (s *Store) SaveBudget(ctx context.Context, b BudgetRecord) error {
	if b.SandboxID == "" {
		return errors.New("state: empty sandbox_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO budgets (sandbox_id, token_limit, cost_micro, tokens_spent, cost_spent)
VALUES (?,?,?,?,?)
ON CONFLICT(sandbox_id) DO UPDATE SET
	token_limit = excluded.token_limit,
	cost_micro = excluded.cost_micro,
	tokens_spent = excluded.tokens_spent,
	cost_spent = excluded.cost_spent`,
		b.SandboxID, b.TokenLimit, b.CostMicro, b.TokensSpent, b.CostSpent)
	if err != nil {
		return fmt.Errorf("state: save budget: %w", err)
	}
	return nil
}

// GetBudget looks up a budget record by sandbox ID.
func (s *Store) GetBudget(ctx context.Context, sandboxID string) (BudgetRecord, bool, error) {
	if sandboxID == "" {
		return BudgetRecord{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx, `
SELECT sandbox_id, token_limit, cost_micro, tokens_spent, cost_spent
FROM budgets WHERE sandbox_id = ?`, sandboxID)
	var b BudgetRecord
	err := row.Scan(&b.SandboxID, &b.TokenLimit, &b.CostMicro, &b.TokensSpent, &b.CostSpent)
	if errors.Is(err, sql.ErrNoRows) {
		return BudgetRecord{}, false, nil
	}
	if err != nil {
		return BudgetRecord{}, false, fmt.Errorf("state: get budget: %w", err)
	}
	return b, true, nil
}

// AddBudgetUsage atomically adds tokensDelta and costDelta to a sandbox's
// accumulated usage under mutex and a BEGIN IMMEDIATE transaction, returning
// the updated budget record.
func (s *Store) AddBudgetUsage(ctx context.Context, sandboxID string, tokensDelta, costDelta int64) (BudgetRecord, error) {
	if sandboxID == "" {
		return BudgetRecord{}, errors.New("state: empty sandbox_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return BudgetRecord{}, fmt.Errorf("state: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return BudgetRecord{}, fmt.Errorf("state: begin immediate: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	var b BudgetRecord
	err = conn.QueryRowContext(ctx, `
SELECT sandbox_id, token_limit, cost_micro, tokens_spent, cost_spent
FROM budgets WHERE sandbox_id = ?`, sandboxID).Scan(
		&b.SandboxID, &b.TokenLimit, &b.CostMicro, &b.TokensSpent, &b.CostSpent)
	if errors.Is(err, sql.ErrNoRows) {
		return BudgetRecord{}, fmt.Errorf("state: budget for sandbox %q not found: %w", sandboxID, sql.ErrNoRows)
	}
	if err != nil {
		return BudgetRecord{}, fmt.Errorf("state: read budget: %w", err)
	}

	b.TokensSpent += tokensDelta
	b.CostSpent += costDelta

	if _, err := conn.ExecContext(ctx, `
UPDATE budgets SET tokens_spent = ?, cost_spent = ? WHERE sandbox_id = ?`,
		b.TokensSpent, b.CostSpent, sandboxID); err != nil {
		return BudgetRecord{}, fmt.Errorf("state: update budget usage: %w", err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return BudgetRecord{}, fmt.Errorf("state: commit budget usage: %w", err)
	}
	committed = true
	return b, nil
}

// DeleteBudget removes a budget record by sandbox ID.
func (s *Store) DeleteBudget(ctx context.Context, sandboxID string) error {
	if sandboxID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM budgets WHERE sandbox_id = ?`, sandboxID); err != nil {
		return fmt.Errorf("state: delete budget: %w", err)
	}
	return nil
}

// --- Baseline window methods ---

// SaveBaselineWindow inserts or updates a baseline window lease keyed by
// (Profile, LeaseID) so concurrent leases on the same profile do not clobber
// each other.
func (s *Store) SaveBaselineWindow(ctx context.Context, w BaselineWindowRecord) error {
	if w.Profile == "" {
		return errors.New("state: empty profile")
	}
	if w.LeaseID == "" {
		return errors.New("state: empty lease_id")
	}
	wildcard := 0
	if w.AllowWildcard {
		wildcard = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO baseline_windows (profile, lease_id, approver, allow_wildcard, expires_at)
VALUES (?,?,?,?,?)
ON CONFLICT(profile, lease_id) DO UPDATE SET
	approver = excluded.approver,
	allow_wildcard = excluded.allow_wildcard,
	expires_at = excluded.expires_at`,
		w.Profile, w.LeaseID, w.Approver, wildcard, formatTime(w.ExpiresAt))
	if err != nil {
		return fmt.Errorf("state: save baseline window: %w", err)
	}
	return nil
}

// GetActiveBaselineWindows returns all non-expired baseline window leases for
// profile as of now, ordered by lease ID.
func (s *Store) GetActiveBaselineWindows(ctx context.Context, profile string, now time.Time) ([]BaselineWindowRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx, `
SELECT profile, lease_id, approver, allow_wildcard, expires_at
FROM baseline_windows
WHERE profile = ?
ORDER BY lease_id ASC`, profile)
	if err != nil {
		return nil, fmt.Errorf("state: get active baseline windows: %w", err)
	}
	defer rows.Close()

	var out []BaselineWindowRecord
	for rows.Next() {
		var (
			w        BaselineWindowRecord
			wildcard int
			expStr   string
		)
		if err := rows.Scan(&w.Profile, &w.LeaseID, &w.Approver, &wildcard, &expStr); err != nil {
			return nil, fmt.Errorf("state: scan baseline window: %w", err)
		}
		exp, err := parseTime(expStr)
		if err != nil {
			return nil, fmt.Errorf("state: parse baseline window expires_at: %w", err)
		}
		w.AllowWildcard = wildcard != 0
		w.ExpiresAt = exp
		if !w.ExpiresAt.IsZero() && now.Before(w.ExpiresAt) {
			out = append(out, w)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteBaselineWindowLease removes a single baseline window lease without
// affecting other concurrent leases on the same profile.
func (s *Store) DeleteBaselineWindowLease(ctx context.Context, profile, leaseID string) error {
	if profile == "" || leaseID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM baseline_windows WHERE profile = ? AND lease_id = ?`,
		profile, leaseID); err != nil {
		return fmt.Errorf("state: delete baseline window lease: %w", err)
	}
	return nil
}

// DeleteBaselineWindowsByProfile removes all baseline window leases for profile.
func (s *Store) DeleteBaselineWindowsByProfile(ctx context.Context, profile string) error {
	if profile == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM baseline_windows WHERE profile = ?`,
		profile); err != nil {
		return fmt.Errorf("state: delete baseline windows by profile: %w", err)
	}
	return nil
}
