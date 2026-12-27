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
	"sync"
	"time"
)

// CertAuthority is an ephemeral ECDSA Root CA minted at sandboxd startup.
// The PEM block is baked into the guest rootfs trust store at build time
// (scripts/build_rootfs.sh reads var/sandboxes/sandbox-root-ca.pem).
type CertAuthority struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pemDER []byte

	mu    sync.Mutex
	leafs map[string]*tls.Certificate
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
// restarts. certPath is written world-readable; keyPath is mode 0600.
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
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, ca.pemDER, 0o644); err != nil {
		return nil, err
	}
	return ca, nil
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
	return &CertAuthority{cert: cert, key: key, pemDER: certPEM, leafs: map[string]*tls.Certificate{}}, nil
}

func newCAFromKey(key *ecdsa.PrivateKey) (*CertAuthority, error) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "AgentBaseline Ephemeral Sandbox Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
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
		cert:   cert,
		key:    key,
		pemDER: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		leafs:  map[string]*tls.Certificate{},
	}, nil
}

// RootCAPEM returns the PEM-encoded root certificate for the guest rootfs.
func (ca *CertAuthority) RootCAPEM() []byte { return ca.pemDER }

// LeafForHost returns a cached leaf certificate for host, minting one if
// needed.
func (ca *CertAuthority) LeafForHost(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.leafs[host]; ok {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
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
	ca.leafs[host] = &leaf
	return &leaf, nil
}

func mustECDER(k *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		panic(err)
	}
	return der
}
