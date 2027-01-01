package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/leow/agentbaseline/internal/state"
)

// maxLineBytes bounds MeteringReadCloser's internal line buffer so a malicious
// upstream or guest streaming bytes without newlines cannot OOM the proxy.
const maxLineBytes = 1 << 20 // 1 MiB

// Default per-request reservations used to prevent concurrent LLM calls from
// bursting past configured token/cost ceilings.
const (
	defaultInFlightTokenReserve = int64(1024)
	defaultInFlightCostReserve  = int64(100_000) // $0.10 in micro-USD
)

// UsageDelta carries metered token + cost deltas for one response.
type UsageDelta struct {
	TokensIn     int64
	TokensOut    int64
	CostMicroUSD int64
}

// microUSD per 1M tokens for known models (host-side metering table).
var modelPricingMicroUSD = map[string][2]int64{ // {input, output} per 1M tokens
	"gpt-4.1":           {2_000_000, 8_000_000},
	"gpt-4o":            {2_500_000, 10_000_000},
	"gpt-4o-mini":       {150_000, 600_000},
	"o3":                {2_000_000, 8_000_000},
	"o4-mini":           {1_100_000, 4_400_000},
	"claude-sonnet-4":   {3_000_000, 15_000_000},
	"claude-3-7-sonnet": {3_000_000, 15_000_000},
	"claude-3-5-sonnet": {3_000_000, 15_000_000},
	"claude-sonnet":     {3_000_000, 15_000_000},
	"claude-opus":       {15_000_000, 75_000_000},
	"claude-haiku":      {800_000, 4_000_000},
	"default":           {3_000_000, 15_000_000},
}

// CostMicroUSD estimates the micro-USD cost for a model/usage pair using the
// longest matching model prefix (case-insensitive).
func CostMicroUSD(model string, in, out int64) int64 {
	if in < 0 {
		in = 0
	}
	if out < 0 {
		out = 0
	}
	m := strings.ToLower(strings.TrimSpace(model))
	rates, ok := modelPricingMicroUSD[m]
	if !ok {
		bestLen := 0
		for k, r := range modelPricingMicroUSD {
			if k != "default" && strings.HasPrefix(m, k) && len(k) > bestLen {
				rates = r
				bestLen = len(k)
				ok = true
			}
		}
		if !ok {
			rates = modelPricingMicroUSD["default"]
		}
	}
	return in*rates[0]/1_000_000 + out*rates[1]/1_000_000
}

// MeteringReadCloser wraps an upstream response body, scanning SSE `data:`
// frames and JSON payloads for OpenAI, OpenAI Responses API, and Anthropic usage
// fields with a strictly bounded internal line buffer, then reports the total
// on Close.
type MeteringReadCloser struct {
	rc                  io.ReadCloser
	model               string
	onUsage             func(UsageDelta)
	buf                 bytes.Buffer
	discardUntilNewline bool
	tokensIn            int64
	tokensOut           int64
	usage               UsageDelta
	reportMu            sync.Once
	closeOnce           sync.Once
	closeErr            error
}

// NewMeteringReadCloser wraps rc; onUsage fires once when the body closes.
func NewMeteringReadCloser(rc io.ReadCloser, model string, onUsage func(UsageDelta)) *MeteringReadCloser {
	return &MeteringReadCloser{rc: rc, model: model, onUsage: onUsage}
}

func (m *MeteringReadCloser) Read(p []byte) (int, error) {
	n, err := m.rc.Read(p)
	if n > 0 {
		m.consume(p[:n])
	}
	if err == io.EOF {
		_ = m.Close()
	}
	return n, err
}

// consume feeds newly read bytes into the bounded line scanner. Incomplete
// lines larger than maxLineBytes are discarded until the next '\n' so memory
// use stays strictly bounded.
func (m *MeteringReadCloser) consume(data []byte) {
	for len(data) > 0 {
		if m.discardUntilNewline {
			idx := bytes.IndexByte(data, '\n')
			if idx < 0 {
				return
			}
			data = data[idx+1:]
			m.discardUntilNewline = false
		}
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			if m.buf.Len()+len(data) > maxLineBytes {
				m.buf.Reset()
				m.discardUntilNewline = true
				return
			}
			m.buf.Write(data)
			return
		}
		part := data[:idx]
		data = data[idx+1:]
		if m.buf.Len()+len(part) > maxLineBytes {
			m.buf.Reset()
			continue
		}
		m.buf.Write(part)
		line := append([]byte(nil), m.buf.Bytes()...)
		m.buf.Reset()
		m.scanLine(bytes.TrimSpace(line))
	}
}

func (m *MeteringReadCloser) scanLine(line []byte) {
	if rest, ok := bytes.CutPrefix(line, []byte("data:")); ok {
		line = bytes.TrimSpace(rest)
	}
	if len(line) == 0 || line[0] != '{' {
		return
	}

	type usageFields struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
		InputTokens      int64 `json:"input_tokens"`
		OutputTokens     int64 `json:"output_tokens"`
	}
	var chunk struct {
		Type    string      `json:"type"`
		Usage   usageFields `json:"usage"`
		Message *struct {
			Usage usageFields `json:"usage"`
		} `json:"message"`
		Response *struct {
			Usage usageFields `json:"usage"`
		} `json:"response"`
	}
	if json.Unmarshal(line, &chunk) != nil {
		return
	}

	extract := func(u usageFields) (in, out int64) {
		in = u.PromptTokens
		if u.InputTokens > in {
			in = u.InputTokens
		}
		out = u.CompletionTokens
		if u.OutputTokens > out {
			out = u.OutputTokens
		}
		return in, out
	}

	changed := false
	update := func(in, out int64) {
		if in > m.tokensIn {
			m.tokensIn = in
			changed = true
		}
		if out > m.tokensOut {
			m.tokensOut = out
			changed = true
		}
	}

	// Anthropic message_start nested message.usage.
	if chunk.Type == "message_start" && chunk.Message != nil {
		in, out := extract(chunk.Message.Usage)
		update(in, out)
	}
	// OpenAI Responses API nested response.usage (JSON or SSE response.completed).
	if chunk.Response != nil {
		in, out := extract(chunk.Response.Usage)
		update(in, out)
	}
	// Top-level usage: OpenAI chat completions JSON/SSE, Anthropic non-streaming
	// JSON, and Anthropic SSE message_delta (where input_tokens=0 must never
	// overwrite a previously observed input_tokens).
	if chunk.Type != "message_start" {
		in, out := extract(chunk.Usage)
		update(in, out)
	} else if chunk.Message == nil {
		in, out := extract(chunk.Usage)
		update(in, out)
	}

	if changed {
		m.usage.TokensIn = m.tokensIn
		m.usage.TokensOut = m.tokensOut
		m.usage.CostMicroUSD = CostMicroUSD(m.model, m.tokensIn, m.tokensOut)
	}
}

// Close flushes any trailing JSON usage body (within maxLineBytes), reports
// usage once, and closes the underlying body at most once.
func (m *MeteringReadCloser) Close() error {
	m.closeOnce.Do(func() {
		if !m.discardUntilNewline && m.buf.Len() > 0 && m.buf.Len() <= maxLineBytes {
			m.scanLine(bytes.TrimSpace(m.buf.Bytes()))
		}
		m.buf.Reset()
		m.reportMu.Do(func() {
			if m.onUsage != nil {
				m.onUsage(m.usage)
			}
		})
		if m.rc != nil {
			m.closeErr = m.rc.Close()
		}
	})
	return m.closeErr
}

// BudgetTracker enforces per-sandbox token and cost ceilings with in-flight
// concurrency reservation and optional SQLite persistence.
type BudgetTracker struct {
	mu         sync.Mutex
	budgets    map[string]*Budget
	inFlight   map[string]int64
	stateStore *state.Store
}

// Budget is a per-run spend limit and accumulated usage.
type Budget struct {
	TokenLimit  int64
	CostMicro   int64
	TokensSpent int64
	CostSpent   int64
}

// NewBudgetTracker creates an empty tracker.
func NewBudgetTracker() *BudgetTracker {
	return &BudgetTracker{
		budgets:  map[string]*Budget{},
		inFlight: map[string]int64{},
	}
}

// SetStateStore attaches a durable SQLite state store and hydrates existing
// persisted budgets into memory.
func (t *BudgetTracker) SetStateStore(st *state.Store) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stateStore = st
	if st == nil {
		return
	}
	if t.budgets == nil {
		t.budgets = map[string]*Budget{}
	}
	if t.inFlight == nil {
		t.inFlight = map[string]int64{}
	}
	ctx := context.Background()
	grants, err := st.ListGrants(ctx)
	if err != nil {
		return
	}
	for _, g := range grants {
		rec, ok, err := st.GetBudget(ctx, g.SandboxID)
		if err == nil && ok {
			t.budgets[rec.SandboxID] = &Budget{
				TokenLimit:  rec.TokenLimit,
				CostMicro:   rec.CostMicro,
				TokensSpent: rec.TokensSpent,
				CostSpent:   rec.CostSpent,
			}
		}
	}
}

// SetBudget installs (or replaces) the budget for a sandbox and persists it
// when a stateStore is configured.
func (t *BudgetTracker) SetBudget(sandboxID string, b Budget) {
	if sandboxID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.budgets == nil {
		t.budgets = map[string]*Budget{}
	}
	if t.inFlight == nil {
		t.inFlight = map[string]int64{}
	}
	cp := b
	t.budgets[sandboxID] = &cp
	if t.stateStore != nil {
		_ = t.stateStore.SaveBudget(context.Background(), state.BudgetRecord{
			SandboxID:   sandboxID,
			TokenLimit:  cp.TokenLimit,
			CostMicro:   cp.CostMicro,
			TokensSpent: cp.TokensSpent,
			CostSpent:   cp.CostSpent,
		})
	}
}

// GetUsage returns the current budget and accumulated usage for sandboxID.
func (t *BudgetTracker) GetUsage(sandboxID string) (Budget, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b, ok := t.lookupBudgetLocked(sandboxID)
	if !ok {
		return Budget{}, false
	}
	return *b, true
}

// AllowRequest reports whether sandboxID may issue another LLM request,
// accounting for both accumulated usage and currently in-flight reservations.
func (t *BudgetTracker) AllowRequest(sandboxID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	b, ok := t.lookupBudgetLocked(sandboxID)
	if !ok {
		return true // unbudgeted sandboxes are unmetered
	}
	return t.withinBudgetLocked(sandboxID, b)
}

// ReserveRequest atomically checks the sandbox's token/cost budget accounting
// for in-flight requests and increments inFlight[sandboxID] so concurrent LLM
// requests cannot burst past the configured ceiling. Callers that receive true
// must call CommitReservation when the request completes or fails.
func (t *BudgetTracker) ReserveRequest(sandboxID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.inFlight == nil {
		t.inFlight = map[string]int64{}
	}
	b, ok := t.lookupBudgetLocked(sandboxID)
	if ok && !t.withinBudgetLocked(sandboxID, b) {
		return false
	}
	t.inFlight[sandboxID]++
	return true
}

// CommitReservation decrements the in-flight reservation count for sandboxID,
// accumulates the metered usage delta, and persists usage to stateStore if set.
func (t *BudgetTracker) CommitReservation(sandboxID string, d UsageDelta) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.inFlight == nil {
		t.inFlight = map[string]int64{}
	}
	if t.inFlight[sandboxID] > 0 {
		t.inFlight[sandboxID]--
		if t.inFlight[sandboxID] == 0 {
			delete(t.inFlight, sandboxID)
		}
	}
	t.addUsageLocked(sandboxID, d)
}

// AddUsage accumulates a metered delta for sandboxID and persists to stateStore.
func (t *BudgetTracker) AddUsage(sandboxID string, d UsageDelta) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.addUsageLocked(sandboxID, d)
}

// DeleteBudget removes the budget for sandboxID from memory and stateStore.
func (t *BudgetTracker) DeleteBudget(sandboxID string) {
	if sandboxID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.budgets, sandboxID)
	delete(t.inFlight, sandboxID)
	if t.stateStore != nil {
		_ = t.stateStore.DeleteBudget(context.Background(), sandboxID)
	}
}

func (t *BudgetTracker) lookupBudgetLocked(sandboxID string) (*Budget, bool) {
	if b, ok := t.budgets[sandboxID]; ok {
		return b, true
	}
	if t.stateStore != nil && sandboxID != "" {
		rec, ok, err := t.stateStore.GetBudget(context.Background(), sandboxID)
		if err == nil && ok {
			if t.budgets == nil {
				t.budgets = map[string]*Budget{}
			}
			b := &Budget{
				TokenLimit:  rec.TokenLimit,
				CostMicro:   rec.CostMicro,
				TokensSpent: rec.TokensSpent,
				CostSpent:   rec.CostSpent,
			}
			t.budgets[sandboxID] = b
			return b, true
		}
	}
	return nil, false
}

func (t *BudgetTracker) withinBudgetLocked(sandboxID string, b *Budget) bool {
	inFlight := t.inFlight[sandboxID]
	if inFlight < 0 {
		inFlight = 0
	}
	if b.TokenLimit > 0 {
		if b.TokensSpent >= b.TokenLimit {
			return false
		}
		tokRes := defaultInFlightTokenReserve
		if b.TokenLimit < tokRes {
			tokRes = b.TokenLimit
		}
		if b.TokensSpent+inFlight*tokRes >= b.TokenLimit {
			return false
		}
	}
	if b.CostMicro > 0 {
		if b.CostSpent >= b.CostMicro {
			return false
		}
		costRes := defaultInFlightCostReserve
		if b.CostMicro < costRes {
			costRes = b.CostMicro
		}
		if b.CostSpent+inFlight*costRes >= b.CostMicro {
			return false
		}
	}
	return true
}

func (t *BudgetTracker) addUsageLocked(sandboxID string, d UsageDelta) {
	if sandboxID == "" {
		return
	}
	if d.TokensIn < 0 {
		d.TokensIn = 0
	}
	if d.TokensOut < 0 {
		d.TokensOut = 0
	}
	if d.CostMicroUSD < 0 {
		d.CostMicroUSD = 0
	}
	totalTokens := d.TokensIn + d.TokensOut
	if totalTokens == 0 && d.CostMicroUSD == 0 {
		return
	}
	if t.budgets == nil {
		t.budgets = map[string]*Budget{}
	}
	b, ok := t.lookupBudgetLocked(sandboxID)
	if !ok {
		b = &Budget{}
		t.budgets[sandboxID] = b
	}
	b.TokensSpent += totalTokens
	b.CostSpent += d.CostMicroUSD

	if t.stateStore != nil {
		ctx := context.Background()
		if _, err := t.stateStore.AddBudgetUsage(ctx, sandboxID, totalTokens, d.CostMicroUSD); err != nil {
			if errors.Is(err, io.EOF) || strings.Contains(err.Error(), "not found") {
				_ = t.stateStore.SaveBudget(ctx, state.BudgetRecord{
					SandboxID:   sandboxID,
					TokenLimit:  b.TokenLimit,
					CostMicro:   b.CostMicro,
					TokensSpent: b.TokensSpent,
					CostSpent:   b.CostSpent,
				})
			}
		}
	}
}

// ScanUsageBody extracts metered token/cost usage from an SSE or JSON body
// (bounded by maxLineBytes per line).
func ScanUsageBody(r io.Reader, model string) UsageDelta {
	var usage UsageDelta
	mrc := NewMeteringReadCloser(io.NopCloser(r), model, func(d UsageDelta) {
		usage = d
	})
	_, _ = io.Copy(io.Discard, mrc)
	_ = mrc.Close()
	return usage
}
