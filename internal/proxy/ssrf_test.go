package proxy

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBlockedHostReason(t *testing.T) {
	blocked := []string{
		"",
		"localhost",
		"localhost.",
		"sub.localhost",
		"127.0.0.1",
		"127.0.0.1.",
		"::1",
		"[::1]",
		"0.0.0.0",
		"169.254.169.254",
		"169.254.169.254.",
		"::ffff:169.254.169.254",
		"[::ffff:169.254.169.254]",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"192.168.1.1",
		"172.16.0.1",
		"100.64.0.1",
		"100.100.100.200",
		"fd00:ec2::254",
		"metadata.google.internal",
		"metadata.google.internal.",
		"metadata.goog",
		"metadata.azure.internal",
		"2852039166",          // 169.254.169.254 decimal
		"2130706433",          // 127.0.0.1 decimal
		"0x7f000001",          // 127.0.0.1 hex
		"0177.0.0.1",          // 127.0.0.1 octal
		"0251.0376.0251.0376", // 169.254.169.254 octal
		"127.1",               // shortened IPv4 loopback
		"127.0.0.1..",
	}
	for _, h := range blocked {
		if reason := BlockedHostReason(h); reason == "" {
			t.Errorf("BlockedHostReason(%q) = \"\", expected blocked reason", h)
		}
	}

	allowed := []string{
		"pypi.org",
		"api.openai.com",
		"api.anthropic.com",
		"registry.npmjs.org",
		"proxy.golang.org",
		"93.184.216.34",
	}
	for _, h := range allowed {
		if reason := BlockedHostReason(h); reason != "" {
			t.Errorf("BlockedHostReason(%q) = %q, expected empty", h, reason)
		}
	}
}

func TestIsBlockedIP(t *testing.T) {
	blockedIPs := []string{
		"",
		"127.0.0.1",
		"127.10.20.30",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.1",
		"fc00::1",
		"fd12:3456::1",
		"169.254.169.254",
		"169.254.1.1",
		"fe80::1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"224.0.0.1",
		"ff02::1",
		"0.0.0.0",
		"0.1.2.3",
		"::",
		"100.64.0.1",
		"100.100.100.200",
		"192.0.0.1",
		"fd00:ec2::254",
	}
	for _, raw := range blockedIPs {
		if raw == "" {
			if !IsBlockedIP(nil, nil) {
				t.Error("nil IP must be blocked")
			}
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("bad test IP %q", raw)
		}
		if !IsBlockedIP(ip, nil) {
			t.Errorf("IsBlockedIP(%s) = false, want true", raw)
		}
	}

	pub := net.ParseIP("93.184.216.34")
	if IsBlockedIP(pub, nil) {
		t.Fatal("public IP 93.184.216.34 should not be blocked by default")
	}
	if IsBlockedIP(net.ParseIP("2606:2800:220:1:248:1893:25c8:1946"), nil) {
		t.Fatal("public IPv6 should not be blocked by default")
	}

	_, extraNet, err := net.ParseCIDR("93.184.216.34/32")
	if err != nil {
		t.Fatal(err)
	}
	if !IsBlockedIP(pub, []*net.IPNet{extraNet}) {
		t.Fatal("extraBlocked CIDR should block matching IPv4")
	}
	if !IsBlockedIP(net.ParseIP("::ffff:93.184.216.34"), []*net.IPNet{extraNet}) {
		t.Fatal("extraBlocked CIDR should block IPv4-mapped IPv6")
	}
	if IsBlockedIP(net.ParseIP("93.184.216.35"), []*net.IPNet{extraNet}) {
		t.Fatal("non-matching public IP should be allowed")
	}
}

func TestValidateConnectHostAndPort(t *testing.T) {
	// Valid targets.
	valid := []struct {
		raw      string
		wantHost string
		wantPort string
	}{
		{"pypi.org:443", "pypi.org", "443"},
		{"PYPI.ORG.:443", "pypi.org", "443"},
		{"  api.openai.com:443 ", "api.openai.com", "443"},
		{"api.anthropic.com", "api.anthropic.com", "443"},
		{"93.184.216.34:443", "93.184.216.34", "443"},
	}
	for _, tc := range valid {
		h, p, err := ValidateConnectHostAndPort(tc.raw, nil)
		if err != nil {
			t.Errorf("ValidateConnectHostAndPort(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if h != tc.wantHost || p != tc.wantPort {
			t.Errorf("ValidateConnectHostAndPort(%q) = (%q, %q), want (%q, %q)", tc.raw, h, p, tc.wantHost, tc.wantPort)
		}
	}

	// Disallowed ports must return "CONNECT port not allowed".
	badPorts := []string{
		"127.0.0.1:7233",
		"pypi.org:8443",
		"pypi.org:80",
		"pypi.org:22",
		"pypi.org:",
		"pypi.org:bad",
	}
	for _, raw := range badPorts {
		_, _, err := ValidateConnectHostAndPort(raw, nil)
		if err == nil || !strings.Contains(err.Error(), "CONNECT port not allowed") {
			t.Errorf("ValidateConnectHostAndPort(%q) err = %v, want error containing 'CONNECT port not allowed'", raw, err)
		}
	}

	// Explicit custom port allowlist.
	customPorts := map[string]bool{"443": true, "8443": true}
	if h, p, err := ValidateConnectHostAndPort("pypi.org:8443", customPorts); err != nil || h != "pypi.org" || p != "8443" {
		t.Fatalf("custom allowed port 8443 failed: h=%q p=%q err=%v", h, p, err)
	}
	if _, _, err := ValidateConnectHostAndPort("127.0.0.1:7233", customPorts); err == nil {
		t.Fatal("127.0.0.1:7233 must still be rejected even with custom allowed ports")
	}

	// Blocked hosts and IP encodings (even on port 443).
	badHosts := []string{
		"",
		"127.0.0.1:443",
		"127.0.0.1.:443",
		"[::1]:443",
		"::1:443",
		"localhost:443",
		"localhost.:443",
		"0.0.0.0:443",
		"169.254.169.254:443",
		"169.254.169.254.:443",
		"[::ffff:169.254.169.254]:443",
		"10.0.0.1:443",
		"192.168.1.1:443",
		"172.16.0.1:443",
		"100.64.0.1:443",
		"100.100.100.200:443",
		"[fd00:ec2::254]:443",
		"metadata.google.internal:443",
		"metadata.goog:443",
		"metadata.azure.internal:443",
		// Decimal/hex/octal/shortened IP tricks (both blocked and non-canonical public).
		"2852039166:443",
		"2130706433:443",
		"0x7f000001:443",
		"0177.0.0.1:443",
		"127.1:443",
		"134744072:443", // 8.8.8.8 as decimal int must be rejected outright
		"0x08080808:443",
		// Invalid DNS labels.
		"pypi..org:443",
		"pypi.org..:443",
		"-pypi.org:443",
		"pypi-.org:443",
		"foo.123:443",
		"bad host:443",
	}
	for _, raw := range badHosts {
		if h, p, err := ValidateConnectHostAndPort(raw, nil); err == nil {
			t.Errorf("ValidateConnectHostAndPort(%q) = (%q, %q, nil), want error", raw, h, p)
		}
	}
}

func TestParseBlockedAddr(t *testing.T) {
	valid := []struct {
		raw       string
		wantCount int
		wantIP    string
	}{
		{"127.0.0.1/32", 1, "127.0.0.1"},
		{"127.0.0.1:7233", 1, "127.0.0.1"},
		{"[::1]:7233", 1, "::1"},
		{"::1", 1, "::1"},
		{"10.1.2.3", 1, "10.1.2.3"},
		{"10.0.0.0/8", 1, "10.0.0.0"},
		{"localhost:7233", 2, "127.0.0.1"},
	}
	for _, tc := range valid {
		nets, err := ParseBlockedAddr(tc.raw)
		if err != nil {
			t.Errorf("ParseBlockedAddr(%q) unexpected err: %v", tc.raw, err)
			continue
		}
		if len(nets) != tc.wantCount {
			t.Errorf("ParseBlockedAddr(%q) len = %d, want %d", tc.raw, len(nets), tc.wantCount)
		}
		if len(nets) > 0 && !nets[0].IP.Equal(net.ParseIP(tc.wantIP)) {
			t.Errorf("ParseBlockedAddr(%q) first IP = %s, want %s", tc.raw, nets[0].IP, tc.wantIP)
		}
	}

	invalid := []string{"", "   ", "not-an-ip", "127.0.0.1:99999", ":7233", "127.0.0.1/bad"}
	for _, raw := range invalid {
		if nets, err := ParseBlockedAddr(raw); err == nil {
			t.Errorf("ParseBlockedAddr(%q) = %v, want error", raw, nets)
		}
	}
}

func TestNewSafeDialer_BlocksSSRFAndTemporal(t *testing.T) {
	// Start a real local TCP listener on loopback to verify SSRF dialer refuses to connect.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	dial := NewSafeDialer([]string{"127.0.0.1:7233"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	blockedTargets := []string{
		ln.Addr().String(),   // 127.0.0.1:<port>
		"127.0.0.1:7233",     // Temporal frontend
		"[::1]:" + port,      // IPv6 loopback
		"localhost:" + port,  // localhost DNS
		"localhost.:" + port, // trailing dot localhost
		"169.254.169.254:80", // AWS/GCP/Azure IMDS
		"[::ffff:169.254.169.254]:80",
		"metadata.google.internal:443",
		"2852039166:80",      // decimal IMDS
		"0x7f000001:" + port, // hex loopback
		"0177.0.0.1:" + port, // octal loopback
	}
	for _, target := range blockedTargets {
		conn, err := dial(ctx, "tcp", target)
		if err == nil {
			conn.Close()
			t.Errorf("NewSafeDialer succeeded connecting to blocked target %q", target)
		}
	}

	// Verify extraBlocked blocks a specific public IP without attempting a dial.
	dialExtra := NewSafeDialer([]string{"93.184.216.34:7233"})
	if conn, err := dialExtra(ctx, "tcp", "93.184.216.34:7233"); err == nil {
		conn.Close()
		t.Fatal("expected extraBlocked target 93.184.216.34:7233 to be blocked")
	} else if !strings.Contains(err.Error(), "SSRF dial blocked") {
		t.Fatalf("expected SSRF dial blocked error, got: %v", err)
	}

	// Invalid extraBlocked config must fail closed.
	dialBadCfg := NewSafeDialer([]string{"not-a-valid-addr"})
	if conn, err := dialBadCfg(ctx, "tcp", "93.184.216.34:443"); err == nil {
		conn.Close()
		t.Fatal("expected invalid blocked addr config to fail closed")
	}
}
