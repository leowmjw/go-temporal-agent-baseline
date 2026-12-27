package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"
)

// UsageDelta carries metered token + cost deltas for one response.
type UsageDelta struct {
	TokensIn     int64
	TokensOut    int64
	CostMicroUSD int64
}

// microUSD per 1M tokens for known models (host-side metering table).
var modelPricingMicroUSD = map[string][2]int64{ // {input, output} per 1M tokens
	"gpt-4o":        {2_500_000, 10_000_000},
	"gpt-4o-mini":   {150_000, 600_000},
	"claude-sonnet": {3_000_000, 15_000_000},
	"default":       {3_000_000, 15_000_000},
}

// CostMicroUSD estimates the micro-USD cost for a model/usage pair.
func CostMicroUSD(model string, in, out int64) int64 {
	rates, ok := modelPricingMicroUSD[model]
	if !ok {
		for k, r := range modelPricingMicroUSD {
			if k != "default" && strings.HasPrefix(model, k) {
				rates = r
				ok = true
				break
			}
		}
		if !ok {
			rates = modelPricingMicroUSD["default"]
		}
	}
	return in*rates[0]/1_000_000 + out*rates[1]/1_000_000
}

// MeteringReadCloser wraps an upstream response body, scanning SSE `data:`
// frames and final JSON chunks for `usage` fields, then reports the total
// on Close.
type MeteringReadCloser struct {
	rc        io.ReadCloser
	model     string
	onUsage   func(UsageDelta)
	buf       bytes.Buffer
	usage     UsageDelta
	reportMu  sync.Once
	closeOnce sync.Once
	closeErr  error
}

// NewMeteringReadCloser wraps rc; onUsage fires once when the body closes.
func NewMeteringReadCloser(rc io.ReadCloser, model string, onUsage func(UsageDelta)) *MeteringReadCloser {
	return &MeteringReadCloser{rc: rc, model: model, onUsage: onUsage}
}

func (m *MeteringReadCloser) Read(p []byte) (int, error) {
	n, err := m.rc.Read(p)
	if n > 0 {
		m.buf.Write(p[:n])
		m.scan()
	}
	if err == io.EOF {
		m.Close()
	}
	return n, err
}

// scan extracts usage objects from SSE data: lines and trailing JSON.
func (m *MeteringReadCloser) scan() {
	for {
		b := m.buf.Bytes()
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			// no full line yet; also try whole-buffer JSON at EOF size
			return
		}
		line := b[:i]
		m.buf.Next(i + 1)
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
	var chunk struct {
		Usage struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			InputTokens      int64 `json:"input_tokens"`
			OutputTokens     int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(line, &chunk) != nil {
		return
	}
	in := chunk.Usage.PromptTokens + chunk.Usage.InputTokens
	out := chunk.Usage.CompletionTokens + chunk.Usage.OutputTokens
	if in == 0 && out == 0 {
		return
	}
	m.usage.TokensIn = in
	m.usage.TokensOut = out
	m.usage.CostMicroUSD = CostMicroUSD(m.model, in, out)
}

// Close flushes any trailing JSON usage body, reports once, and closes
// the underlying body at most once.
func (m *MeteringReadCloser) Close() error {
	m.closeOnce.Do(func() {
		m.scanLine(bytes.TrimSpace(m.buf.Bytes()))
		m.reportMu.Do(func() {
			if m.onUsage != nil {
				m.onUsage(m.usage)
			}
		})
		m.closeErr = m.rc.Close()
	})
	return m.closeErr
}

// BudgetTracker enforces per-sandbox token and cost ceilings.
type BudgetTracker struct {
	mu      sync.Mutex
	budgets map[string]*Budget
}

// Budget is a per-run spend limit.
type Budget struct {
	TokenLimit  int64
	CostMicro   int64
	TokensSpent int64
	CostSpent   int64
}

// NewBudgetTracker creates an empty tracker.
func NewBudgetTracker() *BudgetTracker {
	return &BudgetTracker{budgets: map[string]*Budget{}}
}

// SetBudget installs (or replaces) the budget for a sandbox.
func (t *BudgetTracker) SetBudget(sandboxID string, b Budget) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.budgets[sandboxID] = &b
}

// AllowRequest reports whether sandboxID may issue another LLM request.
func (t *BudgetTracker) AllowRequest(sandboxID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	b, ok := t.budgets[sandboxID]
	if !ok {
		return true // unbudgeted sandboxes are unmetered
	}
	if b.TokenLimit > 0 && b.TokensSpent >= b.TokenLimit {
		return false
	}
	if b.CostMicro > 0 && b.CostSpent >= b.CostMicro {
		return false
	}
	return true
}

// AddUsage accumulates a metered delta for sandboxID.
func (t *BudgetTracker) AddUsage(sandboxID string, d UsageDelta) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if b, ok := t.budgets[sandboxID]; ok {
		b.TokensSpent += d.TokensIn + d.TokensOut
		b.CostSpent += d.CostMicroUSD
	}
}

// Stream usage via a small helper used by tests.
func ScanUsageBody(r io.Reader, model string) UsageDelta {
	var m MeteringReadCloser
	m.model = model
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		m.scanLine(bytes.TrimSpace(line))
		if err != nil {
			break
		}
	}
	return m.usage
}
