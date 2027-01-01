package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leow/agentbaseline/internal/proxy"
)

type testPKI struct {
	caCertPath   string
	caKey        *ecdsa.PrivateKey
	caCert       *x509.Certificate
	caCertPEM    []byte
	clientCert   *x509.Certificate
	clientCertP  string
	clientKeyP   string
	otherKeyPath string
}

func generateTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()

	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Temporal CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caCertPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caCertPath, caCertPEM, 0o600); err != nil {
		t.Fatalf("write CA cert: %v", err)
	}

	clientCert, clientCertPath, clientKeyPath := writeSignedClientCert(t, dir, "client", big.NewInt(2), caCert, caKey, now.Add(-time.Hour), now.Add(24*time.Hour))

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	otherKeyDER, err := x509.MarshalECPrivateKey(otherKey)
	if err != nil {
		t.Fatalf("marshal other key: %v", err)
	}
	otherKeyPath := filepath.Join(dir, "other.key")
	if err := os.WriteFile(otherKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: otherKeyDER}), 0o600); err != nil {
		t.Fatalf("write other key: %v", err)
	}

	return testPKI{
		caCertPath:   caCertPath,
		caKey:        caKey,
		caCert:       caCert,
		caCertPEM:    caCertPEM,
		clientCert:   clientCert,
		clientCertP:  clientCertPath,
		clientKeyP:   clientKeyPath,
		otherKeyPath: otherKeyPath,
	}
}

func writeSignedClientCert(
	t *testing.T,
	dir, name string,
	serial *big.Int,
	caCert *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	notBefore, notAfter time.Time,
) (*x509.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate %s key: %v", name, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create %s cert: %v", name, err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s cert: %v", name, err)
	}
	certPath := filepath.Join(dir, name+".pem")
	keyPath := filepath.Join(dir, name+".key")
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal %s key: %v", name, err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s cert: %v", name, err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write %s key: %v", name, err)
	}
	return parsed, certPath, keyPath
}

func TestBuildTemporalClientOptions_LocalDevDefaults(t *testing.T) {
	opts, err := BuildTemporalClientOptions(TemporalConfig{}, nil)
	if err != nil {
		t.Fatalf("unexpected error for default local dev config: %v", err)
	}
	if opts.HostPort != "127.0.0.1:7233" {
		t.Fatalf("HostPort = %q, want 127.0.0.1:7233", opts.HostPort)
	}
	if opts.Namespace != "agent-baseline" {
		t.Fatalf("Namespace = %q, want agent-baseline", opts.Namespace)
	}
	if opts.ConnectionOptions.TLS != nil {
		t.Fatalf("expected nil TLS in local dev mode, got %+v", opts.ConnectionOptions.TLS)
	}
	if opts.Credentials != nil {
		t.Fatalf("expected nil Credentials in local dev mode, got %+v", opts.Credentials)
	}
	if opts.Logger == nil {
		t.Fatal("expected non-nil Logger")
	}
	if len(opts.ContextPropagators) != 1 {
		t.Fatalf("expected 1 ContextPropagator, got %d", len(opts.ContextPropagators))
	}
	if len(opts.Interceptors) != 1 {
		t.Fatalf("expected 1 Interceptor, got %d", len(opts.Interceptors))
	}

	// Explicit namespace override is preserved.
	customOpts, err := BuildTemporalClientOptions(TemporalConfig{
		Address:   "127.0.0.1:7233",
		Namespace: "custom-local",
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if customOpts.Namespace != "custom-local" {
		t.Fatalf("Namespace = %q, want custom-local", customOpts.Namespace)
	}
}

func TestBuildTemporalClientOptions_RequireMTLSFailsClosed(t *testing.T) {
	pki := generateTestPKI(t)

	cases := []struct {
		name string
		cfg  TemporalConfig
	}{
		{
			name: "RequireMTLS with no certs",
			cfg:  TemporalConfig{Address: "temporal.prod.internal:7233", RequireMTLS: true},
		},
		{
			name: "RequireMTLS with only CA path",
			cfg:  TemporalConfig{Address: "temporal.prod.internal:7233", TLSCAPath: pki.caCertPath, RequireMTLS: true},
		},
		{
			name: "RequireMTLS with only cert path",
			cfg:  TemporalConfig{Address: "temporal.prod.internal:7233", TLSCertPath: pki.clientCertP, RequireMTLS: true},
		},
		{
			name: "RequireMTLS with only key path",
			cfg:  TemporalConfig{Address: "temporal.prod.internal:7233", TLSKeyPath: pki.clientKeyP, RequireMTLS: true},
		},
		{
			name: "non-RequireMTLS with only cert path",
			cfg:  TemporalConfig{Address: "127.0.0.1:7233", TLSCertPath: pki.clientCertP, RequireMTLS: false},
		},
		{
			name: "non-RequireMTLS with only key path",
			cfg:  TemporalConfig{Address: "127.0.0.1:7233", TLSKeyPath: pki.clientKeyP, RequireMTLS: false},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildTemporalClientOptions(tc.cfg, nil)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestBuildTemporalClientOptions_ValidMTLS(t *testing.T) {
	pki := generateTestPKI(t)

	opts, err := BuildTemporalClientOptions(TemporalConfig{
		Address:       "temporal.prod.internal:7233",
		TLSCAPath:     pki.caCertPath,
		TLSCertPath:   pki.clientCertP,
		TLSKeyPath:    pki.clientKeyP,
		TLSServerName: "temporal.prod.internal",
		RequireMTLS:   true,
	}, nil)
	if err != nil {
		t.Fatalf("expected valid mTLS options, got error: %v", err)
	}
	if opts.HostPort != "temporal.prod.internal:7233" {
		t.Fatalf("HostPort = %q, want temporal.prod.internal:7233", opts.HostPort)
	}
	if opts.Namespace != "default" {
		t.Fatalf("Namespace = %q, want default for remote RequireMTLS", opts.Namespace)
	}
	tlsCfg := opts.ConnectionOptions.TLS
	if tlsCfg == nil {
		t.Fatal("expected non-nil TLS config")
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = 0x%x, want TLS 1.3 (0x%x)", tlsCfg.MinVersion, tls.VersionTLS13)
	}
	if tlsCfg.ServerName != "temporal.prod.internal" {
		t.Fatalf("ServerName = %q, want temporal.prod.internal", tlsCfg.ServerName)
	}
	if tlsCfg.RootCAs == nil {
		t.Fatal("expected non-nil RootCAs when TLSCAPath provided")
	}
	if len(tlsCfg.Certificates) != 1 {
		t.Fatalf("expected 1 client certificate, got %d", len(tlsCfg.Certificates))
	}
	if opts.Logger == nil || len(opts.ContextPropagators) != 1 || len(opts.Interceptors) != 1 {
		t.Fatalf("expected logger + propagator + interceptor wired")
	}

	// RequireMTLS=true without custom CA path uses system root CAs + client keypair.
	sysOpts, err := BuildTemporalClientOptions(TemporalConfig{
		Address:     "temporal.prod.internal:7233",
		TLSCertPath: pki.clientCertP,
		TLSKeyPath:  pki.clientKeyP,
		RequireMTLS: true,
	}, nil)
	if err != nil {
		t.Fatalf("expected valid mTLS with system CA roots, got error: %v", err)
	}
	if sysOpts.ConnectionOptions.TLS == nil || sysOpts.ConnectionOptions.TLS.MinVersion != tls.VersionTLS13 || len(sysOpts.ConnectionOptions.TLS.Certificates) != 1 {
		t.Fatalf("unexpected TLS config with system CA roots: %+v", sysOpts.ConnectionOptions.TLS)
	}

	// Custom namespace override preserved in mTLS mode.
	nsOpts, err := BuildTemporalClientOptions(TemporalConfig{
		Address:       "temporal.staging.internal:7233",
		Namespace:     "agent-baseline-staging",
		TLSCAPath:     pki.caCertPath,
		TLSCertPath:   pki.clientCertP,
		TLSKeyPath:    pki.clientKeyP,
		TLSServerName: "temporal.staging.internal",
		RequireMTLS:   true,
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if nsOpts.Namespace != "agent-baseline-staging" {
		t.Fatalf("Namespace = %q, want agent-baseline-staging", nsOpts.Namespace)
	}
}

func TestBuildTemporalClientOptions_CorruptOrMissingCertsFailClosed(t *testing.T) {
	pki := generateTestPKI(t)
	dir := t.TempDir()

	corruptPath := filepath.Join(dir, "corrupt.pem")
	if err := os.WriteFile(corruptPath, []byte("not a valid pem certificate"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, expiredCertPath, expiredKeyPath := writeSignedClientCert(
		t, dir, "expired", big.NewInt(99), pki.caCert, pki.caKey,
		time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour),
	)

	cases := []struct {
		name string
		cfg  TemporalConfig
	}{
		{
			name: "missing CA file",
			cfg: TemporalConfig{
				Address: "temporal.prod.internal:7233", TLSCAPath: filepath.Join(dir, "does-not-exist.pem"),
				TLSCertPath: pki.clientCertP, TLSKeyPath: pki.clientKeyP, RequireMTLS: true,
			},
		},
		{
			name: "corrupt CA file",
			cfg: TemporalConfig{
				Address: "temporal.prod.internal:7233", TLSCAPath: corruptPath,
				TLSCertPath: pki.clientCertP, TLSKeyPath: pki.clientKeyP, RequireMTLS: true,
			},
		},
		{
			name: "missing client cert",
			cfg: TemporalConfig{
				Address: "temporal.prod.internal:7233", TLSCAPath: pki.caCertPath,
				TLSCertPath: filepath.Join(dir, "missing-cert.pem"), TLSKeyPath: pki.clientKeyP, RequireMTLS: true,
			},
		},
		{
			name: "missing client key",
			cfg: TemporalConfig{
				Address: "temporal.prod.internal:7233", TLSCAPath: pki.caCertPath,
				TLSCertPath: pki.clientCertP, TLSKeyPath: filepath.Join(dir, "missing-key.pem"), RequireMTLS: true,
			},
		},
		{
			name: "mismatched client cert and key",
			cfg: TemporalConfig{
				Address: "temporal.prod.internal:7233", TLSCAPath: pki.caCertPath,
				TLSCertPath: pki.clientCertP, TLSKeyPath: pki.otherKeyPath, RequireMTLS: true,
			},
		},
		{
			name: "expired client cert",
			cfg: TemporalConfig{
				Address: "temporal.prod.internal:7233", TLSCAPath: pki.caCertPath,
				TLSCertPath: expiredCertPath, TLSKeyPath: expiredKeyPath, RequireMTLS: true,
			},
		},
		{
			name: "invalid address without port",
			cfg: TemporalConfig{
				Address: "127.0.0.1", RequireMTLS: false,
			},
		},
		{
			name: "invalid address port out of range",
			cfg: TemporalConfig{
				Address: "127.0.0.1:70000", RequireMTLS: false,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildTemporalClientOptions(tc.cfg, nil)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestBuildTemporalClientOptions_APIKey(t *testing.T) {
	opts, err := BuildTemporalClientOptions(TemporalConfig{
		Address:       "my-ns.tmprl.cloud:7233",
		APIKey:        "secret-temporal-api-key",
		TLSServerName: "my-ns.tmprl.cloud",
		RequireMTLS:   false,
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.Credentials == nil {
		t.Fatal("expected Credentials set when APIKey configured")
	}
	if opts.ConnectionOptions.TLSDisabled {
		t.Fatal("TLSDisabled must never be true when APIKey is set")
	}
	if opts.ConnectionOptions.TLS == nil || opts.ConnectionOptions.TLS.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 config when ServerName + APIKey set, got %+v", opts.ConnectionOptions.TLS)
	}
}

func TestBlockedEgressAddrs_AndProxyLockdown(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want []string
	}{
		{"", []string{"127.0.0.1:7233"}},
		{"127.0.0.1:7233", []string{"127.0.0.1:7233"}},
		{"127.0.0.1:17233", []string{"127.0.0.1:7233", "127.0.0.1:17233"}},
		{"10.0.1.5:7233", []string{"127.0.0.1:7233", "10.0.1.5:7233"}},
		{"temporal.internal:7233", []string{"127.0.0.1:7233", "temporal.internal:7233"}},
	} {
		got := blockedEgressAddrs(tc.addr)
		for _, w := range tc.want {
			if !slices.Contains(got, w) {
				t.Fatalf("blockedEgressAddrs(%q) = %v, missing %q", tc.addr, got, w)
			}
		}
	}

	// Verify configureProxyTemporalBlock blocks both IP Temporal addrs and DNS Temporal hosts.
	ca, err := proxy.NewCertAuthority()
	if err != nil {
		t.Fatalf("NewCertAuthority: %v", err)
	}
	px := proxy.NewMITMProxy(ca, nil, nil, nil, nil)
	if err := configureProxyTemporalBlock(px, "temporal.internal:7233"); err != nil {
		t.Fatalf("configureProxyTemporalBlock failed for DNS host: %v", err)
	}
	if _, err := px.Upstream.DialContext(context.Background(), "tcp", "temporal.internal:443"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected DNS temporal host dial to be blocked, got %v", err)
	}
	if _, err := px.Upstream.DialContext(context.Background(), "tcp", "127.0.0.1:7233"); err == nil {
		t.Fatal("expected 127.0.0.1:7233 dial to be blocked")
	}

	// Verify custom IP:port Temporal address is also accepted and blocked.
	if err := configureProxyTemporalBlock(px, "10.9.8.7:7233"); err != nil {
		t.Fatalf("configureProxyTemporalBlock failed for IP host: %v", err)
	}
	if _, err := px.Upstream.DialContext(context.Background(), "tcp", "10.9.8.7:7233"); err == nil {
		t.Fatal("expected 10.9.8.7:7233 dial to be blocked")
	}
	_ = net.IPv4len
}
