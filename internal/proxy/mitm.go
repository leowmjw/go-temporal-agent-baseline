// Package proxy implements the host-side HTTP CONNECT MITM egress proxy:
// TLS termination with the ephemeral Root CA, Cedar policy enforcement,
// dummy->real credential swap, and token/cost metering.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/leow/agentbaseline/internal/telemetry"
)

// SecretBinding maps a (sandboxID, host) pair to the real credential.
type SecretBinding struct {
	// Header is the HTTP header to rewrite ("Authorization" or "x-api-key").
	Header string
	// DummyToken is the per-run placeholder the guest sends.
	DummyToken string
	// HeaderVal is the fully rendered header value ("Bearer <REAL_KEY>").
	HeaderVal string
}

// IdentityResolver derives the bound sandbox identity for a vsock
// connection. Implemented by the warm pool; never trust guest headers.
type IdentityResolver func(conn net.Conn) (sandboxID string, ok bool)

// MITMProxy terminates guest CONNECT tunnels and brokers egress.
type MITMProxy struct {
	CA       *CertAuthority
	Runtime  *PolicyRuntime
	Budgets  *BudgetTracker
	Resolve  IdentityResolver
	Log      *slog.Logger
	Upstream *http.Transport

	mu      sync.RWMutex
	secrets map[string]map[string]SecretBinding // sandboxID -> host -> binding
}

// NewMITMProxy wires the proxy components.
func NewMITMProxy(ca *CertAuthority, rt *PolicyRuntime, budgets *BudgetTracker, resolve IdentityResolver, log *slog.Logger) *MITMProxy {
	if log == nil {
		log = slog.Default()
	}
	if budgets == nil {
		budgets = NewBudgetTracker()
	}
	return &MITMProxy{
		CA:      ca,
		Runtime: rt,
		Budgets: budgets,
		Resolve: resolve,
		Log:     log,
		Upstream: &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		},
		secrets: map[string]map[string]SecretBinding{},
	}
}

// BindSecret registers a dummy->real credential binding for a sandbox.
func (p *MITMProxy) BindSecret(sandboxID, host string, b SecretBinding) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.secrets[sandboxID]
	if !ok {
		m = map[string]SecretBinding{}
		p.secrets[sandboxID] = m
	}
	m[host] = b
}

// Unbind removes all credential bindings for a sandbox (teardown).
func (p *MITMProxy) Unbind(sandboxID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.secrets, sandboxID)
}

// Serve accepts vsock/TCP connections from l forever (until l closes).
func (p *MITMProxy) Serve(ctx context.Context, l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return fmt.Errorf("proxy: accept: %w", err)
		}
		go p.serveConn(ctx, conn)
	}
}

// serveConn resolves the bound sandbox identity, then handles CONNECT.
func (p *MITMProxy) serveConn(ctx context.Context, conn net.Conn) {
	sandboxID, ok := p.Resolve(conn)
	if !ok || sandboxID == "" {
		conn.Close()
		return // unbound vsock: close immediately per spec
	}
	p.ServeConnWithID(ctx, conn, sandboxID)
}

// ServeConnWithID handles a CONNECT tunnel for a pre-bound sandbox. The
// sandboxID always comes from the hypervisor binding, never guest headers.
func (p *MITMProxy) ServeConnWithID(ctx context.Context, conn net.Conn, sandboxID string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	host, _, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = req.Host
	}
	if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	leaf, err := p.CA.LeafForHost(host)
	if err != nil {
		p.Log.WarnContext(ctx, "leaf mint failed", "host", host, "error", err)
		return
	}
	tconn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"}, // force HTTP/1.1 inside the tunnel
	})
	if err := tconn.HandshakeContext(ctx); err != nil {
		return
	}
	defer tconn.Close()
	p.serveTLSRequests(ctx, tconn, sandboxID, host)
}

// serveTLSRequests reads proxied requests until the guest closes the tunnel.
func (p *MITMProxy) serveTLSRequests(ctx context.Context, conn *tls.Conn, sandboxID, host string) {
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if err := p.handleRequest(ctx, conn, req, sandboxID, host); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

// extractModel pulls {"model": "..."} out of a JSON request body.
func extractModel(req *http.Request) (string, []byte, error) {
	if req.Body == nil || !strings.Contains(req.Header.Get("Content-Type"), "json") {
		return "", nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	if err != nil {
		return "", nil, err
	}
	req.Body.Close()
	var probe struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &probe)
	return probe.Model, body, nil
}

// packageName extracts the package name from a registry URL path.
func packageName(host, path string) string {
	switch {
	case strings.Contains(host, "pypi.org"):
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) >= 2 && parts[0] == "pypi" {
			return parts[1]
		}
	case strings.Contains(host, "registry.npmjs.org"):
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) >= 1 && parts[0] != "" {
			return parts[0]
		}
	case strings.Contains(host, "proxy.golang.org"):
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) >= 1 && parts[0] != "" {
			return parts[0]
		}
	}
	return ""
}

// handleRequest applies policy + budget, swaps credentials, proxies, meters.
func (p *MITMProxy) handleRequest(ctx context.Context, conn *tls.Conn, req *http.Request, sandboxID, host string) error {
	defer req.Body.Close()
	model, body, err := extractModel(req)
	if err != nil {
		return writeSimpleResponse(conn, http.StatusBadGateway, "read body")
	}
	if body != nil {
		req.Body = io.NopCloser(strings.NewReader(string(body)))
		req.ContentLength = int64(len(body))
	}

	er := EgressRequest{
		SandboxID:   sandboxID,
		Method:      req.Method,
		Host:        host,
		Path:        req.URL.Path,
		TLS:         true,
		Model:       model,
		PackageName: packageName(host, req.URL.Path),
	}

	isLLM := model != ""
	if isLLM && !p.Budgets.AllowRequest(sandboxID) {
		_ = p.Runtime.EvaluateAndRecord(ctx, er) // record attempt
		return writeSimpleResponse(conn, http.StatusForbidden, "token/cost budget exceeded")
	}

	dec := p.Runtime.EvaluateAndRecord(ctx, er)
	if !dec.Allowed {
		return writeSimpleResponse(conn, http.StatusForbidden, dec.Reason)
	}

	spanCtx := ctx
	var span trace.Span
	if isLLM {
		spanCtx, span = telemetry.StartGenAISpan(ctx, model, dec.RunID)
	}

	p.swapCredentials(req, sandboxID, host)

	upReq := req.Clone(spanCtx)
	upReq.RequestURI = ""
	upReq.URL.Scheme = "https"
	upReq.URL.Host = host
	upReq.Host = host
	resp, err := p.Upstream.RoundTrip(upReq)
	if err != nil {
		if isLLM {
			telemetry.FinishGenAISpan(span, 0, 0, 0, string(dec.Mode), err)
		}
		return writeSimpleResponse(conn, http.StatusBadGateway, err.Error())
	}
	defer resp.Body.Close()

	if isLLM {
		var usage UsageDelta
		resp.Body = NewMeteringReadCloser(resp.Body, model, func(d UsageDelta) {
			usage = d
			p.Budgets.AddUsage(sandboxID, d)
		})
		defer func() {
			telemetry.FinishGenAISpan(span, usage.TokensIn, usage.TokensOut,
				usage.CostMicroUSD, string(dec.Mode), nil)
		}()
	}
	return resp.Write(conn)
}

// swapCredentials verifies the dummy token and injects the real header.
func (p *MITMProxy) swapCredentials(req *http.Request, sandboxID, host string) {
	p.mu.RLock()
	binding, ok := p.secrets[sandboxID][host]
	p.mu.RUnlock()
	if !ok {
		return
	}
	got := req.Header.Get(binding.Header)
	if !strings.Contains(got, binding.DummyToken) {
		return // guest didn't present the bound dummy; leave header untouched
	}
	req.Header.Set(binding.Header, binding.HeaderVal)
}

func writeSimpleResponse(conn net.Conn, status int, msg string) error {
	body := fmt.Sprintf(`{"error":%q}`, msg)
	_, err := fmt.Fprintf(conn,
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	return err
}
