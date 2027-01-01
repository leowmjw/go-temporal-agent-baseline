package proxy

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// DefaultAllowedPorts restricts outbound HTTP CONNECT tunnels to HTTPS (443)
// unless explicitly overridden by configuration.
var DefaultAllowedPorts = map[string]bool{"443": true}

// Precomputed special/metadata IPv4 addresses and CIDRs for SSRF defense.
var (
	imdsIPv4        = net.ParseIP("169.254.169.254").To4()
	alibabaIMDSIPv4 = net.ParseIP("100.100.100.200").To4()
	imdsIPv6        = net.ParseIP("fd00:ec2::254")

	cgnatNet    = mustCIDR("100.64.0.0/10") // RFC 6598 CGNAT (also covers 100.100.100.200)
	zeroNet     = mustCIDR("0.0.0.0/8")     // "this network" / unspecified range
	protoAssign = mustCIDR("192.0.0.0/24")  // IETF protocol assignments
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("proxy: invalid built-in CIDR " + s + ": " + err.Error())
	}
	return n
}

// IsBlockedIP reports whether ip belongs to a private, loopback, link-local,
// multicast, unspecified, cloud-metadata, CGNAT, ULA, or caller-specified
// extraBlocked network. IPv4-mapped IPv6 addresses (::ffff:127.0.0.1) are
// checked via ip.To4() as well as their original representation.
func IsBlockedIP(ip net.IP, extraBlocked []*net.IPNet) bool {
	if ip == nil {
		return true
	}
	origIP := ip
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}

	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4.Equal(imdsIPv4) || v4.Equal(alibabaIMDSIPv4) {
			return true
		}
		if cgnatNet.Contains(v4) || zeroNet.Contains(v4) || protoAssign.Contains(v4) {
			return true
		}
	} else if ip.Equal(imdsIPv6) {
		return true
	}

	for _, n := range extraBlocked {
		if n == nil {
			continue
		}
		if n.Contains(origIP) || n.Contains(ip) {
			return true
		}
	}
	return false
}

// BlockedHostReason returns a non-empty reason string if host is a blocked
// loopback, cloud-metadata, private, link-local, CGNAT, ULA, IMDS, or
// non-canonical blocked IP literal. Returns "" if host is not obviously blocked.
func BlockedHostReason(host string) string {
	raw := strings.TrimSpace(host)
	if raw == "" {
		return "empty host"
	}
	h := strings.ToLower(raw)

	// Strip trailing dot and matching IPv6 brackets (e.g. "[::1]", "[::1].").
	if strings.HasSuffix(h, "..") {
		return "invalid host with trailing dots"
	}
	h = strings.TrimSuffix(h, ".")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSuffix(h[1:len(h)-1], ".")
	}
	if h == "" {
		return "empty host"
	}
	if strings.Contains(h, "..") {
		return "invalid host with empty label"
	}

	// Blocked loopback and cloud metadata hostnames.
	switch {
	case h == "localhost" || strings.HasSuffix(h, ".localhost"):
		return "loopback hostname blocked"
	case h == "ip6-localhost" || h == "ip6-loopback":
		return "loopback hostname blocked"
	case h == "metadata.google.internal" || strings.HasSuffix(h, ".metadata.google.internal"):
		return "cloud metadata host blocked"
	case h == "metadata.goog" || strings.HasSuffix(h, ".metadata.goog"):
		return "cloud metadata host blocked"
	case h == "metadata.azure.internal" || strings.HasSuffix(h, ".metadata.azure.internal"):
		return "cloud metadata host blocked"
	case h == "metadata.internal" || strings.HasSuffix(h, ".metadata.internal"):
		return "cloud metadata host blocked"
	case h == "host.docker.internal" || strings.HasSuffix(h, ".host.docker.internal"):
		return "internal docker host blocked"
	}

	// Strip optional IPv6 zone identifier (e.g. "fe80::1%en0", "::1%lo0").
	ipCandidate := h
	if pct := strings.IndexByte(ipCandidate, '%'); pct >= 0 {
		ipCandidate = ipCandidate[:pct]
	}

	// Standard IP literal check (IPv4, IPv6, IPv4-mapped IPv6).
	if ip := net.ParseIP(ipCandidate); ip != nil {
		if IsBlockedIP(ip, nil) {
			return fmt.Sprintf("blocked IP address %s", h)
		}
		return ""
	}

	// Non-canonical numeric / hex / octal / shortened IPv4 encodings
	// (e.g. decimal 2852039166 -> 169.254.169.254, hex 0x7f000001 -> 127.0.0.1,
	// octal 0177.0.0.1 -> 127.0.0.1, shortened 127.1 -> 127.0.0.1).
	if ip, ok := parseAmbiguousIPv4(h); ok {
		if IsBlockedIP(ip, nil) {
			return fmt.Sprintf("blocked non-canonical IP address %s", h)
		}
	}

	return ""
}

// ValidateConnectHostAndPort validates an HTTP CONNECT target (host:port or
// bare host defaulting to 443). It enforces the allowed port allowlist,
// blocks SSRF targets and non-canonical numeric/hex/octal IP encodings, and
// strictly validates DNS hostname labels or public IP literals.
func ValidateConnectHostAndPort(rawHost string, allowedPorts map[string]bool) (host, port string, err error) {
	raw := strings.TrimSpace(rawHost)
	if raw == "" {
		return "", "", fmt.Errorf("proxy: empty CONNECT host")
	}
	if allowedPorts == nil {
		allowedPorts = DefaultAllowedPorts
	}

	var h, p string
	splitHost, splitPort, splitErr := net.SplitHostPort(raw)
	if splitErr == nil {
		if splitHost != strings.TrimSpace(splitHost) || splitPort != strings.TrimSpace(splitPort) {
			return "", "", fmt.Errorf("proxy: malformed CONNECT host:port %q", rawHost)
		}
		h = splitHost
		p = splitPort
	} else {
		// Allow missing port (defaulting to "443") only when there is no colon
		// (e.g. "pypi.org") or raw is a bracketed IPv6 literal without port, or a
		// bare IPv6 literal that is explicitly blocked (e.g. "::1") so it gets
		// rejected with a clear SSRF blocked error. Unbracketed host:port forms
		// like "::1:443" are rejected as malformed CONNECT targets.
		if !strings.Contains(raw, ":") || (isBareOrBracketedIPv6(raw) && BlockedHostReason(raw) != "") {
			h = raw
			p = "443"
		} else {
			return "", "", fmt.Errorf("proxy: malformed CONNECT host:port %q", rawHost)
		}
	}

	if !allowedPorts[p] {
		return "", "", fmt.Errorf("proxy: CONNECT port not allowed: %q", p)
	}

	// Normalize host: trim whitespace, lowercase, strip matching IPv6 brackets,
	// reject double trailing dots or empty labels, strip single trailing dot.
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return "", "", fmt.Errorf("proxy: empty CONNECT host")
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	} else if strings.ContainsAny(h, "[]") {
		return "", "", fmt.Errorf("proxy: malformed CONNECT host %q", h)
	}
	if strings.HasSuffix(h, "..") {
		return "", "", fmt.Errorf("proxy: invalid CONNECT host with trailing dots %q", h)
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.Contains(h, "..") {
		return "", "", fmt.Errorf("proxy: invalid CONNECT host %q", h)
	}

	// Reject non-canonical numeric/hex/octal/shortened IP encodings outright,
	// reporting blocked hosts explicitly if they map to a blocked IP.
	if isNonCanonicalIPEncoding(h) {
		if reason := BlockedHostReason(h); reason != "" {
			return "", "", fmt.Errorf("proxy: blocked CONNECT host %q: %s", h, reason)
		}
		return "", "", fmt.Errorf("proxy: non-canonical numeric IP host %q not allowed", h)
	}

	// Validate canonical IP literal (must be public and non-blocked).
	if ip := net.ParseIP(h); ip != nil {
		if reason := BlockedHostReason(h); reason != "" || IsBlockedIP(ip, nil) {
			if reason == "" {
				reason = "blocked IP address"
			}
			return "", "", fmt.Errorf("proxy: blocked CONNECT host %q: %s", h, reason)
		}
		return h, p, nil
	}

	// Validate DNS hostname strictly.
	if reason := BlockedHostReason(h); reason != "" {
		return "", "", fmt.Errorf("proxy: blocked CONNECT host %q: %s", h, reason)
	}
	if !isValidDNSHostname(h) {
		return "", "", fmt.Errorf("proxy: invalid CONNECT hostname %q", h)
	}
	return h, p, nil
}

// ParseBlockedAddr parses a blocked target specification into one or more
// *net.IPNet blocks. Accepted forms include CIDRs ("127.0.0.1/32", "10.0.0.0/8"),
// host:port ("127.0.0.1:7233", "[::1]:7233"), bare IPs ("127.0.0.1", "::1"),
// and localhost ("localhost", "localhost:7233").
func ParseBlockedAddr(raw string) ([]*net.IPNet, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("proxy: empty blocked addr")
	}

	// CIDR notation.
	if strings.Contains(s, "/") {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid blocked CIDR %q: %w", raw, err)
		}
		return []*net.IPNet{ipNet}, nil
	}

	// host:port notation (e.g. "127.0.0.1:7233", "[::1]:7233", "localhost:7233").
	if h, p, err := net.SplitHostPort(s); err == nil {
		portNum, perr := strconv.Atoi(p)
		if perr != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("proxy: invalid port in blocked addr %q", raw)
		}
		return ipNetsForHost(strings.ToLower(strings.TrimSpace(h)))
	}

	// Bracketed IPv6 without port (e.g. "[::1]").
	if isBareOrBracketedIPv6(s) {
		h := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		if nets, err := ipNetsForHost(strings.ToLower(h)); err == nil {
			return nets, nil
		}
	}

	// Bare IP literal or localhost.
	return ipNetsForHost(strings.ToLower(strings.TrimSuffix(s, ".")))
}

func ipNetsForHost(host string) ([]*net.IPNet, error) {
	if host == "" {
		return nil, fmt.Errorf("proxy: empty host in blocked addr")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return []*net.IPNet{
			{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.CIDRMask(32, 32)},
			{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
		}, nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if parsed, ok := parseAmbiguousIPv4(host); ok {
			ip = parsed
		}
	}
	if ip == nil {
		return nil, fmt.Errorf("proxy: blocked addr %q is not a valid IP, host:port, or CIDR", host)
	}
	if v4 := ip.To4(); v4 != nil {
		return []*net.IPNet{{IP: v4, Mask: net.CIDRMask(32, 32)}}, nil
	}
	if v6 := ip.To16(); v6 != nil {
		return []*net.IPNet{{IP: v6, Mask: net.CIDRMask(128, 128)}}, nil
	}
	return nil, fmt.Errorf("proxy: unsupported IP address %q", host)
}

// NewSafeDialer returns a DialContext function that prevents SSRF and DNS
// rebinding attacks. Every target hostname is checked against SSRF blocklists,
// resolved to IP addresses (with a 5s timeout), every resolved IP is verified
// against IsBlockedIP(ip, extraNets), and the connection dials the validated
// IP:port directly to prevent TOCTOU DNS rebinding.
func NewSafeDialer(extraBlocked []string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	var extraNets []*net.IPNet
	var parseErr error
	for _, raw := range extraBlocked {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		nets, err := ParseBlockedAddr(raw)
		if err != nil {
			parseErr = err
			break
		}
		extraNets = append(extraNets, nets...)
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if parseErr != nil {
			return nil, fmt.Errorf("proxy: invalid blocked addr configuration: %w", parseErr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid dial address %q: %w", addr, err)
		}
		host = strings.TrimSpace(host)
		if reason := BlockedHostReason(host); reason != "" {
			return nil, fmt.Errorf("proxy: SSRF dial blocked for %q: %s", host, reason)
		}

		normalizedHost := strings.ToLower(host)
		if strings.HasPrefix(normalizedHost, "[") && strings.HasSuffix(normalizedHost, "]") {
			normalizedHost = normalizedHost[1 : len(normalizedHost)-1]
		}
		if isNonCanonicalIPEncoding(normalizedHost) {
			return nil, fmt.Errorf("proxy: SSRF dial blocked non-canonical IP %q", host)
		}

		var ips []net.IP
		if literalIP := net.ParseIP(normalizedHost); literalIP != nil {
			if IsBlockedIP(literalIP, extraNets) {
				return nil, fmt.Errorf("proxy: SSRF dial blocked IP %s", literalIP.String())
			}
			ips = []net.IP{literalIP}
		} else {
			lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			resolved, err := net.DefaultResolver.LookupIPAddr(lookupCtx, normalizedHost)
			if err != nil {
				return nil, fmt.Errorf("proxy: DNS lookup failed for %q: %w", normalizedHost, err)
			}
			if len(resolved) == 0 {
				return nil, fmt.Errorf("proxy: DNS lookup returned no addresses for %q", normalizedHost)
			}
			// Check EVERY resolved IP — if ANY is blocked, reject immediately!
			for _, r := range resolved {
				if IsBlockedIP(r.IP, extraNets) {
					return nil, fmt.Errorf("proxy: SSRF dial blocked %q resolved to blocked IP %s", normalizedHost, r.IP.String())
				}
				ips = append(ips, r.IP)
			}
		}

		dialer := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		var lastErr error
		for _, ip := range ips {
			ipStr := ip.String()
			if v4 := ip.To4(); v4 != nil {
				ipStr = v4.String()
			}
			target := net.JoinHostPort(ipStr, port)
			conn, err := dialer.DialContext(ctx, network, target)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, fmt.Errorf("proxy: safe dial failed for %q: %w", addr, lastErr)
	}
}

// --- internal host/IP validation helpers -----------------------------------

func isBareOrBracketedIPv6(raw string) bool {
	s := raw
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	return net.ParseIP(s) != nil && strings.Contains(s, ":")
}

// isNonCanonicalIPEncoding returns true if h is a non-canonical IPv4/integer
// representation (decimal integer, hex, octal, shortened dotted numeric like
// 127.1, or leading-zero dotted decimal like 0177.0.0.1).
func isNonCanonicalIPEncoding(h string) bool {
	if h == "" || isBareOrBracketedIPv6(h) {
		return false
	}
	// Canonical IPv4 dotted-quad (no leading zeros on multi-digit octets).
	if isCanonicalIPv4(h) {
		return false
	}
	if strings.HasPrefix(h, "0x") || strings.HasPrefix(h, "0X") {
		return true
	}
	_, ok := parseAmbiguousIPv4(h)
	return ok
}

func isCanonicalIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 || len(part) > 3 {
			return false
		}
		if len(part) > 1 && part[0] == '0' {
			return false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 || v > 255 {
			return false
		}
	}
	return true
}

// parseAmbiguousIPv4 parses C-style inet_aton IPv4 representations used in SSRF
// bypasses: decimal integers (2852039166, 2130706433), hex (0x7f000001,
// 0x7f.0.0.1), octal (0177.0.0.1, 0251.0376.0251.0376), and shortened dotted
// forms (127.1, 127.0.1, 0x7f.1).
func parseAmbiguousIPv4(s string) (net.IP, bool) {
	if s == "" || strings.Contains(s, ":") {
		return nil, false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return nil, false
		}
		v, ok := parseIPv4Part(p)
		if !ok {
			return nil, false
		}
		vals[i] = v
	}

	var ip uint32
	switch len(vals) {
	case 1:
		if vals[0] > 0xffffffff {
			return nil, false
		}
		ip = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return nil, false
		}
		ip = uint32(vals[0]<<24 | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xffff || vals[2] > 0xff {
			return nil, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<8 | vals[2])
	case 4:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return nil, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}

	return net.IPv4(byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip)).To4(), true
}

func parseIPv4Part(p string) (uint64, bool) {
	if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
		if len(p) <= 2 {
			return 0, false
		}
		v, err := strconv.ParseUint(p[2:], 16, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	if len(p) > 1 && p[0] == '0' {
		// Octal (must consist solely of octal digits 0-7).
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '7' {
				return 0, false
			}
		}
		v, err := strconv.ParseUint(p, 8, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(p, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// isValidDNSHostname validates strict DNS hostname labels: [a-z0-9-], 1..63
// chars per label, total <= 253, no leading/trailing hyphens, and an alphabetic
// or hyphen-containing TLD (never all-numeric).
func isValidDNSHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' {
				return false
			}
		}
	}
	// Top-level label must not be all-numeric (RFC 3696).
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return false
	}
	return true
}
