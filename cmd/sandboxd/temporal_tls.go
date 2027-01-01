package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/interceptor"
	temporalLog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/workflow"

	"github.com/leow/agentbaseline/internal/proxy"
	"github.com/leow/agentbaseline/internal/telemetry"
)

const (
	defaultTemporalAddress         = "127.0.0.1:7233"
	defaultLocalTemporalNamespace  = "agent-baseline"
	defaultRemoteTemporalNamespace = "default"
)

// TemporalConfig holds Temporal connection and mTLS settings loaded from host env.
//
//   - Local dev mode (RequireMTLS=false and no TLS cert paths set): connects to
//     local standalone Temporal on 127.0.0.1:7233 (namespace default "agent-baseline")
//     while host MITM egress blocks all loopback/Temporal access from sandboxes.
//   - Staging/prod mode (RequireMTLS=true or any TLS cert path set): enforces
//     standard mTLS certificate-based authorization over TLS 1.3 and fails closed
//     on missing/invalid certificates or keys.
type TemporalConfig struct {
	Address       string // TEMPORAL_ADDRESS (default "127.0.0.1:7233")
	Namespace     string // TEMPORAL_NAMESPACE (default "agent-baseline" in local dev, "default" otherwise)
	APIKey        string // TEMPORAL_API_KEY (optional)
	TLSCAPath     string // TEMPORAL_TLS_CA_PATH
	TLSCertPath   string // TEMPORAL_TLS_CERT_PATH
	TLSKeyPath    string // TEMPORAL_TLS_KEY_PATH
	TLSServerName string // TEMPORAL_TLS_SERVER_NAME
	RequireMTLS   bool   // TEMPORAL_REQUIRE_MTLS (true in staging/prod)
}

// LoadTemporalConfigFromEnv reads Temporal connection and mTLS settings from
// host environment variables with fail-closed boolean parsing.
func LoadTemporalConfigFromEnv() TemporalConfig {
	return TemporalConfig{
		Address:       envOrDefault("TEMPORAL_ADDRESS", defaultTemporalAddress),
		Namespace:     strings.TrimSpace(os.Getenv("TEMPORAL_NAMESPACE")),
		APIKey:        strings.TrimSpace(os.Getenv("TEMPORAL_API_KEY")),
		TLSCAPath:     strings.TrimSpace(os.Getenv("TEMPORAL_TLS_CA_PATH")),
		TLSCertPath:   strings.TrimSpace(os.Getenv("TEMPORAL_TLS_CERT_PATH")),
		TLSKeyPath:    strings.TrimSpace(os.Getenv("TEMPORAL_TLS_KEY_PATH")),
		TLSServerName: strings.TrimSpace(os.Getenv("TEMPORAL_TLS_SERVER_NAME")),
		RequireMTLS:   parseBoolEnv("TEMPORAL_REQUIRE_MTLS", false),
	}
}

// BuildTemporalClientOptions validates cfg and constructs Temporal client.Options
// with W3C trace context propagation, tracing interceptors, and either local dev
// plaintext options or fail-closed TLS 1.3 mTLS certificate-based authorization.
func BuildTemporalClientOptions(cfg TemporalConfig, logger temporalLog.Logger) (client.Options, error) {
	addr := strings.TrimSpace(cfg.Address)
	if addr == "" {
		addr = defaultTemporalAddress
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" || strings.ContainsAny(addr, " \t\r\n") {
		return client.Options{}, fmt.Errorf("temporal: invalid TEMPORAL_ADDRESS %q (expected host:port)", cfg.Address)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return client.Options{}, fmt.Errorf("temporal: invalid port in TEMPORAL_ADDRESS %q", cfg.Address)
	}

	caPath := strings.TrimSpace(cfg.TLSCAPath)
	certPath := strings.TrimSpace(cfg.TLSCertPath)
	keyPath := strings.TrimSpace(cfg.TLSKeyPath)
	serverName := strings.TrimSpace(cfg.TLSServerName)
	apiKey := strings.TrimSpace(cfg.APIKey)

	hasAnyTLSPath := caPath != "" || certPath != "" || keyPath != ""
	ns := strings.TrimSpace(cfg.Namespace)
	if ns == "" {
		if !cfg.RequireMTLS && !hasAnyTLSPath && isLocalTemporalHost(host) {
			ns = defaultLocalTemporalNamespace
		} else {
			ns = defaultRemoteTemporalNamespace
		}
	}
	if strings.ContainsAny(ns, "\r\n\t\x00") {
		return client.Options{}, fmt.Errorf("temporal: invalid TEMPORAL_NAMESPACE %q", cfg.Namespace)
	}

	var tlsCfg *tls.Config
	if cfg.RequireMTLS || hasAnyTLSPath {
		if cfg.RequireMTLS && (certPath == "" || keyPath == "") {
			return client.Options{}, fmt.Errorf("temporal: TEMPORAL_REQUIRE_MTLS=true requires both TEMPORAL_TLS_CERT_PATH and TEMPORAL_TLS_KEY_PATH")
		}
		if (certPath == "") != (keyPath == "") {
			return client.Options{}, fmt.Errorf("temporal: both TEMPORAL_TLS_CERT_PATH and TEMPORAL_TLS_KEY_PATH must be set together")
		}

		var caPool *x509.CertPool
		if caPath != "" {
			caPEM, err := os.ReadFile(caPath)
			if err != nil {
				return client.Options{}, fmt.Errorf("temporal: read TLS CA file %s: %w", caPath, err)
			}
			caPool = x509.NewCertPool()
			if !caPool.AppendCertsFromPEM(caPEM) {
				return client.Options{}, fmt.Errorf("temporal: TLS CA file %s contains no valid PEM certificates", caPath)
			}
		} else if cfg.RequireMTLS {
			sysPool, err := x509.SystemCertPool()
			if err != nil {
				return client.Options{}, fmt.Errorf("temporal: load system root CA pool: %w", err)
			}
			if sysPool != nil {
				caPool = sysPool
			} else {
				caPool = x509.NewCertPool()
			}
		}

		var clientCerts []tls.Certificate
		if certPath != "" && keyPath != "" {
			pair, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return client.Options{}, fmt.Errorf("temporal: load TLS client certificate/key pair: %w", err)
			}
			if len(pair.Certificate) == 0 {
				return client.Options{}, fmt.Errorf("temporal: TLS client certificate %s contains no certificates", certPath)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				return client.Options{}, fmt.Errorf("temporal: parse TLS client leaf certificate: %w", err)
			}
			now := time.Now()
			if now.After(leaf.NotAfter) {
				return client.Options{}, fmt.Errorf("temporal: TLS client certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
			}
			if now.Add(5 * time.Minute).Before(leaf.NotBefore) {
				return client.Options{}, fmt.Errorf("temporal: TLS client certificate is not yet valid (NotBefore=%s)", leaf.NotBefore.UTC().Format(time.RFC3339))
			}
			clientCerts = []tls.Certificate{pair}
		}

		tlsCfg = &tls.Config{
			RootCAs:      caPool,
			Certificates: clientCerts,
			ServerName:   serverName,
			MinVersion:   tls.VersionTLS13,
		}
	} else if apiKey != "" && serverName != "" {
		tlsCfg = &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS13,
		}
	}

	if logger == nil {
		logger = temporalLog.NewStructuredLogger(slog.Default())
	}

	opts := client.Options{
		HostPort:  addr,
		Namespace: ns,
		Logger:    logger,
		ContextPropagators: []workflow.ContextPropagator{
			telemetry.NewTraceContextPropagator(),
		},
		Interceptors: []interceptor.ClientInterceptor{
			telemetry.NewTemporalTracingInterceptor(),
		},
	}
	if tlsCfg != nil {
		opts.ConnectionOptions.TLS = tlsCfg
	}
	if apiKey != "" {
		opts.Credentials = client.NewAPIKeyStaticCredentials(apiKey)
	}
	return opts, nil
}

// BlockedEgressAddrs (unexported helper) returns the list of host-side Temporal
// endpoints that must NEVER be reachable from any sandbox.
func blockedEgressAddrs(temporalAddr string) []string {
	seen := make(map[string]struct{}, 6)
	out := make([]string, 0, 6)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		key := strings.ToLower(s)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}

	// Always block default loopback standalone Temporal endpoints.
	add(defaultTemporalAddress)
	add("localhost:7233")
	add("[::1]:7233")

	trimmed := strings.TrimSpace(temporalAddr)
	if trimmed != "" {
		add(trimmed)
		if host, _, err := net.SplitHostPort(trimmed); err == nil {
			host = strings.TrimSpace(host)
			unwrapped := strings.Trim(host, "[]")
			if unwrapped != "" && net.ParseIP(unwrapped) != nil {
				add(unwrapped)
			}
		}
	}
	return out
}

// configureProxyTemporalBlock registers Temporal endpoints on px so sandboxes
// can never reach local standalone Temporal or the configured TEMPORAL_ADDRESS,
// even in discovery or baseline expansion mode.
func configureProxyTemporalBlock(px *proxy.MITMProxy, temporalAddr string) error {
	if px == nil {
		return fmt.Errorf("temporal: nil MITM proxy")
	}
	allAddrs := blockedEgressAddrs(temporalAddr)
	parseable := make([]string, 0, len(allAddrs))
	for _, entry := range allAddrs {
		if _, err := proxy.ParseBlockedAddr(entry); err == nil {
			parseable = append(parseable, entry)
		}
	}
	if err := px.SetBlockedAddrs(parseable); err != nil {
		return fmt.Errorf("temporal: configure proxy blocked addrs: %w", err)
	}

	// Also block the Temporal hostname directly in MITMProxy (pre-handshake),
	// PolicyRuntime (even during discovery / baseline windows), and Upstream.DialContext
	// when TEMPORAL_ADDRESS uses a DNS hostname (e.g. temporal.corp:7233).
	if host, _, err := net.SplitHostPort(strings.TrimSpace(temporalAddr)); err == nil {
		normHost := normalizeHostForBlock(host)
		if normHost != "" && net.ParseIP(strings.Trim(normHost, "[]")) == nil && !isLocalTemporalHost(normHost) {
			px.SetBlockedHosts([]string{normHost})
			origDial := px.Upstream.DialContext
			if origDial != nil {
				px.Upstream.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialHost, _, splitErr := net.SplitHostPort(addr)
					if splitErr != nil {
						dialHost = addr
					}
					if normalizeHostForBlock(dialHost) == normHost {
						return nil, fmt.Errorf("proxy: SSRF dial blocked: temporal host %q", normHost)
					}
					return origDial(ctx, network, addr)
				}
			}
		}
	}
	return nil
}

func normalizeHostForBlock(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return h
}

func isLocalTemporalHost(host string) bool {
	h := normalizeHostForBlock(host)
	if h == "" {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "ip6-localhost" || h == "ip6-loopback" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func envOrDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func parseBoolEnv(k string, def bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
	if raw == "" {
		return def
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}
