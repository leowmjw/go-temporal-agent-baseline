package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// maxLeafCacheEntries bounds the in-memory leaf certificate cache so
	// arbitrary guest CONNECT targets cannot leak memory indefinitely.
	maxLeafCacheEntries = 256

	// leafTTL caps minted leaf certificate validity to 20 hours (well under
	// 24 hours) so expired certificates are never served from cache.
	leafTTL = 20 * time.Hour
)

type cachedLeaf struct {
	cert      *tls.Certificate
	createdAt time.Time
	expiresAt time.Time
}

// CertAuthority is an ephemeral ECDSA Root CA minted at sandboxd startup.
// The PEM block is baked into the guest rootfs trust store at build time
// (scripts/build_rootfs.sh reads var/sandboxes/sandbox-root-ca.pem).
type CertAuthority struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pemDER []byte

	mu       sync.Mutex
	leafs    map[string]*cachedLeaf
	maxLeafs int
	ttl      time.Duration
	nowFn    func() time.Time
}

// NewCertAuthority generates a fresh ephemeral root CA.
func NewCertAuthority() (*CertAuthority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return newCAFromKey(key)
}

// LoadOrCreateCertAuthority persists the root CA (cert + key) under dir so
// the PEM baked into the guest rootfs keeps matching the daemon across
// restarts. Files are written atomically via same-directory temp files + Sync
// + Chmod + Rename; certPath is mode 0644 and keyPath is mode 0600.
func LoadOrCreateCertAuthority(certPath, keyPath string) (*CertAuthority, error) {
	if certPEM, keyPEM, err := readPair(certPath, keyPath); err == nil {
		if ca, err := parseCA(certPEM, keyPEM); err == nil {
			return ca, nil
		}
	}
	ca, err := NewCertAuthority()
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(ca.key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := atomicWriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(certPath, ca.pemDER, 0o644); err != nil {
		return nil, err
	}
	return ca, nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".ca-tmp-*")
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

	if err := tmp.Chmod(perm); err != nil {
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
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readPair(certPath, keyPath string) ([]byte, []byte, error) {
	c, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	k, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	return c, k, nil
}

func parseCA(certPEM, keyPEM []byte) (*CertAuthority, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, fmt.Errorf("proxy: malformed persisted CA")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	if time.Now().After(cert.NotAfter) {
		return nil, fmt.Errorf("proxy: persisted CA expired")
	}
	return &CertAuthority{
		cert:     cert,
		key:      key,
		pemDER:   certPEM,
		leafs:    map[string]*cachedLeaf{},
		maxLeafs: maxLeafCacheEntries,
		ttl:      leafTTL,
		nowFn:    time.Now,
	}, nil
}

func newCAFromKey(key *ecdsa.PrivateKey) (*CertAuthority, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "AgentBaseline Ephemeral Sandbox Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true, // forbid minting intermediate CAs
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CertAuthority{
		cert:     cert,
		key:      key,
		pemDER:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		leafs:    map[string]*cachedLeaf{},
		maxLeafs: maxLeafCacheEntries,
		ttl:      leafTTL,
		nowFn:    time.Now,
	}, nil
}

// RootCAPEM returns the PEM-encoded root certificate for the guest rootfs.
func (ca *CertAuthority) RootCAPEM() []byte { return ca.pemDER }

// RootCert returns the parsed x509 root certificate.
func (ca *CertAuthority) RootCert() *x509.Certificate { return ca.cert }

// LeafCacheLen returns the number of non-expired leaf certificates currently
// cached (purging any expired entries first).
func (ca *CertAuthority) LeafCacheLen() int {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.evictExpiredLocked(ca.now())
	return len(ca.leafs)
}

func (ca *CertAuthority) now() time.Time {
	if ca.nowFn != nil {
		return ca.nowFn()
	}
	return time.Now()
}

func (ca *CertAuthority) getMaxLeafs() int {
	if ca.maxLeafs > 0 {
		return ca.maxLeafs
	}
	return maxLeafCacheEntries
}

func (ca *CertAuthority) getLeafTTL() time.Duration {
	if ca.ttl > 0 {
		return ca.ttl
	}
	return leafTTL
}

func (ca *CertAuthority) evictExpiredLocked(now time.Time) {
	for host, entry := range ca.leafs {
		if entry == nil || !now.Before(entry.expiresAt) {
			delete(ca.leafs, host)
		}
	}
}

func (ca *CertAuthority) evictOldestLocked() {
	var (
		oldestHost string
		oldestTime time.Time
		found      bool
	)
	for host, entry := range ca.leafs {
		if entry == nil {
			oldestHost = host
			found = true
			break
		}
		if !found || entry.createdAt.Before(oldestTime) {
			oldestHost = host
			oldestTime = entry.createdAt
			found = true
		}
	}
	if found {
		delete(ca.leafs, oldestHost)
	}
}

// LeafForHost returns a cached, non-expired leaf certificate for host, minting
// one if missing or expired, and enforcing bounded cache size.
func (ca *CertAuthority) LeafForHost(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	now := ca.now()
	if ca.leafs == nil {
		ca.leafs = map[string]*cachedLeaf{}
	}

	if entry, ok := ca.leafs[host]; ok {
		if entry != nil && now.Before(entry.expiresAt) {
			return entry.cert, nil
		}
		delete(ca.leafs, host)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}

	notAfter := now.Add(ca.getLeafTTL())
	if ca.cert != nil && notAfter.After(ca.cert.NotAfter) {
		notAfter = ca.cert.NotAfter
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
		tmpl.DNSNames = nil
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("proxy: leaf for %s: %w", host, err)
	}
	leaf, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECDER(key)}),
	)
	if err != nil {
		return nil, err
	}

	ca.evictExpiredLocked(now)
	for len(ca.leafs) >= ca.getMaxLeafs() {
		ca.evictOldestLocked()
	}
	ca.leafs[host] = &cachedLeaf{
		cert:      &leaf,
		createdAt: now,
		expiresAt: notAfter,
	}
	return &leaf, nil
}

func mustECDER(k *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		panic(err)
	}
	return der
}
