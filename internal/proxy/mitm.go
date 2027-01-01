// Package proxy implements the host-side HTTP CONNECT MITM egress proxy:
// TLS termination with the constrained MITM Root CA, SSRF & Temporal egress lockdown,
// Cedar policy enforcement, scoped fail-closed dummy->real credential swap,
// and token/cost metering with persistent budgets.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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

const (
	defaultMaxResponseBytes = 64 << 20 // 64 MiB
	defaultHandshakeTimeout = 10 * time.Second
)

var (
	errBodyTooLarge     = fmt.Errorf("request body exceeds %d bytes", maxProxyBody)
	errResponseTooLarge = errors.New("upstream response exceeds configured max bytes")
)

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

	mu               sync.RWMutex
	broker           *CredentialBroker
	allowedPorts     map[string]bool
	blockedAddrs     []string
	blockedNets      []*net.IPNet
	blockedHosts     map[string]struct{}
	maxResponseBytes int64
	handshakeTimeout time.Duration
	roundTripper     http.RoundTripper // optional test override
}

// NewMITMProxy wires the proxy components with hardened SSRF-safe upstream
// dialing, default port allowlist (443), and bounded response/handshake limits.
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
			DialContext:            NewSafeDialer(nil),
			DisableCompression:     true,
			ForceAttemptHTTP2:      true,
			MaxIdleConns:           32,
			IdleConnTimeout:        90 * time.Second,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  60 * time.Second,
			MaxResponseHeaderBytes: 1 << 20,
		},
		broker:           NewCredentialBroker(),
		allowedPorts:     copyAllowedPorts(DefaultAllowedPorts),
		maxResponseBytes: defaultMaxResponseBytes,
		handshakeTimeout: defaultHandshakeTimeout,
	}
}

// Broker returns the proxy's CredentialBroker (lazily initialized if nil).
func (p *MITMProxy) Broker() *CredentialBroker {
	p.mu.RLock()
	b := p.broker
	p.mu.RUnlock()
	if b != nil {
		return b
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.broker == nil {
		p.broker = NewCredentialBroker()
	}
	return p.broker
}

// BindSecret registers a dummy->real credential binding for a sandbox (any
// method/path for backward compatibility; use BindScopedSecret for tight scope).
func (p *MITMProxy) BindSecret(sandboxID, host string, b SecretBinding) {
	p.Broker().Bind(sandboxID, host, b)
}

// BindScopedSecret registers a dummy->real credential binding restricted to
// the given HTTP methods and URL path prefixes.
func (p *MITMProxy) BindScopedSecret(sandboxID, host string, methods []string, pathPrefixes []string, b SecretBinding) {
	p.Broker().BindScoped(sandboxID, host, methods, pathPrefixes, b)
}

// Unbind removes all credential bindings for a sandbox (teardown).
func (p *MITMProxy) Unbind(sandboxID string) {
	p.Broker().Unbind(sandboxID)
}

// SetAllowedPorts configures the HTTP CONNECT destination port allowlist.
// Passing nil resets to DefaultAllowedPorts ({"443": true}).
func (p *MITMProxy) SetAllowedPorts(ports map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ports == nil {
		p.allowedPorts = copyAllowedPorts(DefaultAllowedPorts)
		return
	}
	p.allowedPorts = copyAllowedPorts(ports)
}

// SetBlockedAddrs configures extra SSRF-blocked targets (e.g. Temporal
// "127.0.0.1:7233", CIDRs, or IP:port pairs) and updates the upstream safe
// dialer. Returns an error if any entry cannot be parsed.
func (p *MITMProxy) SetBlockedAddrs(addrs []string) error {
	var nets []*net.IPNet
	var clean []string
	for _, raw := range addrs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		parsed, err := ParseBlockedAddr(raw)
		if err != nil {
			return err
		}
		nets = append(nets, parsed...)
		clean = append(clean, raw)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.blockedAddrs = clean
	p.blockedNets = nets
	if p.Upstream == nil {
		p.Upstream = &http.Transport{
			DisableCompression:     true,
			ForceAttemptHTTP2:      true,
			MaxIdleConns:           32,
			IdleConnTimeout:        90 * time.Second,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  60 * time.Second,
			MaxResponseHeaderBytes: 1 << 20,
		}
	}
	p.Upstream.DialContext = NewSafeDialer(clean)
	return nil
}

// SetBlockedHosts configures hostnames that are unconditionally blocked by
// MITMProxy before TLS handshakes (e.g., configured Temporal server hostnames)
// and also registers them on PolicyRuntime when attached.
func (p *MITMProxy) SetBlockedHosts(hosts []string) {
	set := make(map[string]struct{}, len(hosts))
	clean := make([]string, 0, len(hosts))
	for _, h := range hosts {
		norm := normalizeBrokerHost(h)
		if norm == "" {
			continue
		}
		if _, exists := set[norm]; !exists {
			set[norm] = struct{}{}
			clean = append(clean, norm)
		}
	}
	p.mu.Lock()
	p.blockedHosts = set
	rt := p.Runtime
	p.mu.Unlock()
	if rt != nil {
		rt.SetBlockedHosts(clean)
	}
}

// SetMaxResponseBytes sets the maximum response body size allowed from an
// upstream server (default 64 MiB; <= 0 disables the cap).
func (p *MITMProxy) SetMaxResponseBytes(n int64) {
	if n < 0 {
		n = 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.maxResponseBytes = n
}

// SetHandshakeTimeout sets the maximum duration allowed for TLS handshakes.
func (p *MITMProxy) SetHandshakeTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handshakeTimeout = d
}

func (p *MITMProxy) getAllowedPorts() map[string]bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.allowedPorts == nil {
		return DefaultAllowedPorts
	}
	return copyAllowedPorts(p.allowedPorts)
}

func (p *MITMProxy) getHandshakeTimeout() time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.handshakeTimeout > 0 {
		return p.handshakeTimeout
	}
	return defaultHandshakeTimeout
}

func (p *MITMProxy) getMaxResponseBytes() int64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.maxResponseBytes
}

func (p *MITMProxy) isBlockedByExtra(host string) bool {
	norm := normalizeBrokerHost(host)
	p.mu.RLock()
	defer p.mu.RUnlock()
	if _, blocked := p.blockedHosts[norm]; blocked {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return IsBlockedIP(ip, p.blockedNets)
}

func (p *MITMProxy) roundTrip(req *http.Request) (*http.Response, error) {
	p.mu.RLock()
	rt := p.roundTripper
	tr := p.Upstream
	p.mu.RUnlock()
	if rt != nil {
		return rt.RoundTrip(req)
	}
	if tr == nil {
		tr = &http.Transport{
			DialContext:            NewSafeDialer(nil),
			DisableCompression:     true,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  60 * time.Second,
			MaxResponseHeaderBytes: 1 << 20,
		}
	}
	return tr.RoundTrip(req)
}

func copyAllowedPorts(src map[string]bool) map[string]bool {
	dst := make(map[string]bool, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (p *MITMProxy) logger() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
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
	if p.Resolve == nil {
		_ = conn.Close()
		return
	}
	sandboxID, ok := p.Resolve(conn)
	if !ok || strings.TrimSpace(sandboxID) == "" {
		_ = conn.Close()
		return // unbound vsock: close immediately per spec
	}
	p.ServeConnWithID(ctx, conn, sandboxID)
}

// ServeConnWithID handles a CONNECT tunnel for a pre-bound sandbox. The
// sandboxID always comes from the hypervisor binding, never guest headers.
// Empty sandboxID, non-CONNECT requests, and disallowed hosts/ports are
// rejected strictly BEFORE sending 200 Connection Established or minting any
// leaf certificate.
func (p *MITMProxy) ServeConnWithID(ctx context.Context, conn net.Conn, sandboxID string) {
	defer conn.Close()
	log := p.logger()

	// CHECK 1: Reject immediately if sandboxID is empty before writing 200 or minting leaf.
	if strings.TrimSpace(sandboxID) == "" {
		log.WarnContext(ctx, "rejected connection with empty sandbox_id")
		return
	}

	hsTimeout := p.getHandshakeTimeout()
	_ = conn.SetReadDeadline(time.Now().Add(hsTimeout))

	// CHECK 2: Read CONNECT request strictly and validate host and port before 200 or leaf mint.
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}

	connectTarget := strings.TrimSpace(req.RequestURI)
	if connectTarget == "" {
		connectTarget = strings.TrimSpace(req.Host)
	}
	allowedPorts := p.getAllowedPorts()
	host, port, err := ValidateConnectHostAndPort(connectTarget, allowedPorts)
	if err != nil {
		log.WarnContext(ctx, "invalid CONNECT target", "target", connectTarget, "sandbox_id", sandboxID, "error", err)
		return
	}
	// Reject if Host header disagrees with CONNECT target.
	if strings.TrimSpace(req.Host) != "" && strings.TrimSpace(req.RequestURI) != "" {
		hdrHost, _, herr := ValidateConnectHostAndPort(req.Host, allowedPorts)
		if herr != nil || hdrHost != host {
			log.WarnContext(ctx, "mismatched CONNECT Host header", "target", connectTarget, "host_header", req.Host, "sandbox_id", sandboxID)
			return
		}
	}
	if p.isBlockedByExtra(host) {
		log.WarnContext(ctx, "CONNECT target blocked by extra blocked addrs", "host", host, "sandbox_id", sandboxID)
		return
	}
	if p.CA == nil {
		log.WarnContext(ctx, "missing CA for MITM CONNECT", "host", host, "sandbox_id", sandboxID)
		return
	}

	// Clear CONNECT read deadline before writing 200 and performing TLS handshake.
	_ = conn.SetDeadline(time.Time{})
	if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	leaf, err := p.CA.LeafForHost(host)
	if err != nil {
		log.WarnContext(ctx, "leaf mint failed", "host", host, "error", err)
		return
	}

	// CHECK 3: Bounded TLS handshake with TLS 1.2+ and HTTP/1.1 ALPN.
	tconn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
	err = tconn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		log.WarnContext(ctx, "TLS handshake failed", "host", host, "sandbox_id", sandboxID, "error", err)
		return
	}
	_ = tconn.SetDeadline(time.Time{})
	defer tconn.Close()

	upHost := host
	if port != "443" {
		upHost = net.JoinHostPort(host, port)
	}
	p.serveTLSRequests(ctx, tconn, sandboxID, host, upHost)
}

// proxyIdleTimeout bounds each read/write cycle on the guest TLS tunnel.
const proxyIdleTimeout = 5 * time.Minute

// serveTLSRequests reads proxied requests until the guest closes the tunnel.
func (p *MITMProxy) serveTLSRequests(ctx context.Context, conn *tls.Conn, sandboxID, host, upHost string) {
	br := bufio.NewReader(conn)
	for {
		// Bound the tunnel so a wedged guest can't hold it open forever.
		_ = conn.SetDeadline(time.Now().Add(proxyIdleTimeout))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if err := p.handleRequest(ctx, conn, req, sandboxID, host, upHost); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

// maxProxyBody is the largest JSON request body we buffer for model
// extraction; larger payloads are rejected rather than silently truncated.
const maxProxyBody = 1 << 20

func isJSONContentType(ct string) bool {
	return strings.Contains(strings.ToLower(ct), "json")
}

func llmProviderForHost(host string) string {
	h := normalizeBrokerHost(host)
	switch {
	case hostIs(h, "api.openai.com"):
		return "openai"
	case hostIs(h, "api.anthropic.com"):
		return "anthropic"
	default:
		return ""
	}
}

// isLLMEndpoint reports whether (host, method, path) is a known LLM inference
// endpoint for OpenAI or Anthropic.
func isLLMEndpoint(host, method, reqPath string) bool {
	h := normalizeBrokerHost(host)
	p := strings.ToLower(reqPath)
	switch {
	case hostIs(h, "api.openai.com"), hostIs(h, "api.anthropic.com"):
		if strings.EqualFold(method, http.MethodGet) && (p == "/v1/models" || strings.HasPrefix(p, "/v1/models/")) {
			return false
		}
		return strings.HasPrefix(p, "/v1/") || p == "/v1" || strings.HasPrefix(p, "/chat/") || strings.HasPrefix(p, "/responses") || strings.HasPrefix(p, "/messages")
	default:
		return false
	}
}

// extractModel pulls {"model": "..."} out of a JSON request body. When llmHost
// is true (known OpenAI/Anthropic host), bounded model extraction is attempted
// even if Content-Type is not application/json.
func extractModel(req *http.Request, llmHost bool) (string, []byte, error) {
	if req.Body == nil {
		return "", nil, nil
	}
	ct := req.Header.Get("Content-Type")
	shouldExtract := isJSONContentType(ct) || llmHost || (strings.TrimSpace(ct) == "" && strings.EqualFold(req.Method, http.MethodPost))
	if !shouldExtract {
		return "", nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxProxyBody+1))
	if err != nil {
		_ = req.Body.Close()
		return "", nil, err
	}
	_ = req.Body.Close()
	if len(body) > maxProxyBody {
		return "", nil, errBodyTooLarge
	}
	var probe struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &probe)
	return strings.TrimSpace(probe.Model), body, nil
}

// hostIs reports whether host equals domain or is a subdomain of it.
func hostIs(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// packageName extracts the package name from a registry URL path.
func packageName(host, reqPath string) string {
	parts := strings.Split(strings.Trim(reqPath, "/"), "/")
	switch {
	case hostIs(host, "pypi.org"):
		if len(parts) >= 2 && parts[0] == "pypi" {
			return parts[1]
		}
	case hostIs(host, "registry.npmjs.org"):
		if parts[0] != "" {
			return parts[0]
		}
	case hostIs(host, "proxy.golang.org"):
		if parts[0] != "" {
			return parts[0]
		}
	}
	return ""
}

// sanitizeRequestHeaders strips hop-by-hop headers, forwarding-spoofing headers
// (X-Forwarded-*, Forwarded), and Accept-Encoding (so upstream responses cannot
// bypass metering via gzip compression).
func sanitizeRequestHeaders(h http.Header) {
	if h == nil {
		return
	}
	// Strip any hop-by-hop headers explicitly named in Connection.
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range []string{
		"Connection",
		"Proxy-Connection",
		"Proxy-Authorization",
		"Keep-Alive",
		"TE",
		"Transfer-Encoding",
		"Upgrade",
		"Forwarded",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Forwarded-Port",
		"X-Real-IP",
		"Accept-Encoding",
	} {
		h.Del(name)
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
			delete(h, k)
		}
	}
}

func sanitizeResponseHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"TE",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(name)
	}
}

type limitedReadCloser struct {
	rc        io.ReadCloser
	remaining int64
	exceeded  bool
}

func newLimitedReadCloser(rc io.ReadCloser, limit int64) io.ReadCloser {
	if limit <= 0 || rc == nil {
		return rc
	}
	return &limitedReadCloser{rc: rc, remaining: limit}
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, errResponseTooLarge
	}
	if l.remaining == 0 {
		var probe [1]byte
		n, err := l.rc.Read(probe[:])
		if n > 0 {
			l.exceeded = true
			return 0, errResponseTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.rc.Read(p)
	l.remaining -= int64(n)
	return n, err
}

func (l *limitedReadCloser) Close() error {
	return l.rc.Close()
}

// handleRequest enforces trace propagation, header sanitization, LLM budget
// reservation, Cedar policy, scoped fail-closed credential swapping, response
// size limiting, and token/cost metering.
func (p *MITMProxy) handleRequest(ctx context.Context, conn *tls.Conn, req *http.Request, sandboxID, host, upHost string) error {
	if req.Body != nil {
		defer req.Body.Close()
	}

	traceParent := strings.TrimSpace(req.Header.Get("Traceparent"))
	reqCtx := telemetry.ExtractTraceParent(ctx, traceParent)

	provider := llmProviderForHost(host)
	llmHost := provider != ""
	llmEndpoint := isLLMEndpoint(host, req.Method, req.URL.Path)

	model, body, err := extractModel(req, llmHost)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		return writeSimpleResponse(conn, status, "read body")
	}
	if body != nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}

	isLLM := llmEndpoint || model != ""
	if provider == "" {
		provider = "generic"
	}

	er := EgressRequest{
		SandboxID:   sandboxID,
		Method:      strings.ToUpper(req.Method),
		Host:        host,
		Path:        req.URL.Path,
		RawQuery:    req.URL.RawQuery,
		TLS:         true,
		Model:       model,
		PackageName: packageName(host, req.URL.Path),
		TraceParent: traceParent,
	}

	// Reserve LLM budget atomically BEFORE policy/upstream call; always commit on exit.
	var (
		reserved  bool
		committed bool
		usage     UsageDelta
	)
	if isLLM && p.Budgets != nil {
		reserved = p.Budgets.ReserveRequest(sandboxID)
		if !reserved {
			if p.Runtime != nil {
				_ = p.Runtime.EvaluateAndRecord(reqCtx, er) // record attempt
			}
			return writeSimpleResponse(conn, http.StatusForbidden, "token/cost budget exceeded")
		}
		defer func() {
			if !committed {
				p.Budgets.CommitReservation(sandboxID, usage)
			}
		}()
	}

	// Evaluate Cedar policy.
	var dec Decision
	if p.Runtime != nil {
		dec = p.Runtime.EvaluateAndRecord(reqCtx, er)
		if !dec.Allowed {
			return writeSimpleResponse(conn, http.StatusForbidden, dec.Reason)
		}
		er.RunID = dec.RunID
		er.Profile = dec.Profile
	} else {
		dec = Decision{Allowed: true, Mode: "permitted"}
	}

	// Fail-closed scoped credential verification & swap.
	if _, swapErr := p.Broker().VerifyAndSwap(req, sandboxID, host); swapErr != nil {
		if p.Runtime != nil {
			p.Runtime.RecordIdentityEvent(reqCtx, er, false, swapErr.Error())
		}
		return writeSimpleResponse(conn, http.StatusForbidden, swapErr.Error())
	}

	// Propagate trace context into GenAI span and sanitize outbound headers.
	spanCtx := reqCtx
	var (
		span         trace.Span
		spanFinished bool
	)
	runID := dec.RunID
	if runID == "" {
		runID = er.RunID
	}
	if isLLM {
		spanCtx, span = telemetry.StartGenAISpan(reqCtx, provider, host, model, runID)
		defer func() {
			if !spanFinished && span != nil {
				telemetry.FinishGenAISpan(span, usage.TokensIn, usage.TokensOut,
					usage.CostMicroUSD, string(dec.Mode), nil)
				spanFinished = true
			}
		}()
	}

	upReq := req.Clone(spanCtx)
	upReq.RequestURI = ""
	upReq.URL.Scheme = "https"
	upReq.URL.Host = upHost
	upReq.Host = upHost
	upReq.Header.Del("Host")
	sanitizeRequestHeaders(upReq.Header)

	resp, err := p.roundTrip(upReq)
	if err != nil {
		if isLLM && span != nil {
			telemetry.FinishGenAISpan(span, 0, 0, 0, string(dec.Mode), err)
			spanFinished = true
		}
		p.logger().WarnContext(reqCtx, "upstream request failed",
			"sandbox_id", sandboxID, "host", host, "error", err)
		return writeSimpleResponse(conn, http.StatusBadGateway, "upstream error")
	}
	defer resp.Body.Close()

	sanitizeResponseHeaders(resp.Header)

	maxRespBytes := p.getMaxResponseBytes()
	if maxRespBytes > 0 && resp.ContentLength > maxRespBytes {
		p.logger().WarnContext(reqCtx, "upstream response exceeds maxResponseBytes",
			"sandbox_id", sandboxID, "host", host, "content_length", resp.ContentLength, "max_bytes", maxRespBytes)
		return writeSimpleResponse(conn, http.StatusBadGateway, "upstream response too large")
	}
	resp.Body = newLimitedReadCloser(resp.Body, maxRespBytes)

	if isLLM {
		resp.Body = NewMeteringReadCloser(resp.Body, model, func(d UsageDelta) {
			usage = d
			committed = true
			if reserved && p.Budgets != nil {
				p.Budgets.CommitReservation(sandboxID, d)
			}
			if p.Runtime != nil && (d.TokensIn > 0 || d.TokensOut > 0 || d.CostMicroUSD > 0) {
				p.Runtime.RecordUsageEvent(spanCtx, er, d.TokensIn, d.TokensOut, d.CostMicroUSD)
			}
		})
	}
	return resp.Write(conn)
}

func writeSimpleResponse(conn net.Conn, status int, msg string) error {
	body := fmt.Sprintf(`{"error":%q}`, msg)
	_, err := fmt.Fprintf(conn,
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	return err
}
