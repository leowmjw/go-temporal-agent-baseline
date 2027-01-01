package proxy

import (
	"errors"
	"net/http"
	"path"
	"strings"
	"sync"
)

var (
	// ErrCredentialScopeDenied is returned when a request to a host with a bound
	// credential attempts an HTTP method or URL path outside its allowed scope.
	ErrCredentialScopeDenied = errors.New("proxy: credential scope denied")

	// ErrDummyTokenMismatch is returned (fail-closed) when a host has a bound
	// credential but the guest did not present the expected dummy token in the
	// bound header.
	ErrDummyTokenMismatch = errors.New("proxy: dummy token missing or mismatched")
)

// SecretBinding maps a (sandboxID, host) pair to the real host-side credential
// and optional HTTP method / URL path scope restrictions.
type SecretBinding struct {
	// Header is the HTTP header to rewrite ("Authorization" or "x-api-key").
	Header string
	// DummyToken is the per-run placeholder the guest must present.
	DummyToken string
	// HeaderVal is the fully rendered real header value ("Bearer <REAL_KEY>").
	HeaderVal string
	// Methods optionally restricts allowed HTTP methods (e.g. "GET", "POST").
	// Empty allows any HTTP method for backward compatibility with BindSecret.
	Methods []string
	// PathPrefixes optionally restricts allowed URL path prefixes (e.g. "/v1/chat/").
	// Empty allows any URL path for backward compatibility with BindSecret.
	PathPrefixes []string
}

// CredentialBroker manages isolated, per-sandbox, host-scoped dummy->real
// credential bindings and enforces fail-closed dummy token verification plus
// method/path scoping.
type CredentialBroker struct {
	mu       sync.RWMutex
	bindings map[string]map[string]SecretBinding // sandboxID -> normalized host -> binding
}

// NewCredentialBroker constructs an empty, thread-safe CredentialBroker.
func NewCredentialBroker() *CredentialBroker {
	return &CredentialBroker{
		bindings: map[string]map[string]SecretBinding{},
	}
}

// Bind registers a credential binding for (sandboxID, host).
func (b *CredentialBroker) Bind(sandboxID, host string, binding SecretBinding) {
	if b == nil || sandboxID == "" {
		return
	}
	normHost := normalizeBrokerHost(host)
	if normHost == "" {
		return
	}
	copied := normalizeBinding(binding)

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.bindings[sandboxID] == nil {
		b.bindings[sandboxID] = map[string]SecretBinding{}
	}
	b.bindings[sandboxID][normHost] = copied
}

// BindScoped registers a credential binding restricted to the given HTTP
// methods and URL path prefixes.
func (b *CredentialBroker) BindScoped(sandboxID, host string, methods []string, pathPrefixes []string, binding SecretBinding) {
	binding.Methods = append([]string(nil), methods...)
	binding.PathPrefixes = append([]string(nil), pathPrefixes...)
	b.Bind(sandboxID, host, binding)
}

// Unbind removes all credential bindings for sandboxID (used on teardown).
func (b *CredentialBroker) Unbind(sandboxID string) {
	if b == nil || sandboxID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.bindings, sandboxID)
}

// UnbindHost removes the credential binding for a single (sandboxID, host) pair.
func (b *CredentialBroker) UnbindHost(sandboxID, host string) {
	if b == nil || sandboxID == "" {
		return
	}
	normHost := normalizeBrokerHost(host)
	if normHost == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if hosts, ok := b.bindings[sandboxID]; ok {
		delete(hosts, normHost)
		if len(hosts) == 0 {
			delete(b.bindings, sandboxID)
		}
	}
}

// HasBinding reports whether a credential binding exists for (sandboxID, host).
func (b *CredentialBroker) HasBinding(sandboxID, host string) bool {
	if b == nil || sandboxID == "" {
		return false
	}
	normHost := normalizeBrokerHost(host)
	if normHost == "" {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.bindings[sandboxID][normHost]
	return ok
}

// VerifyAndSwap enforces scope and dummy-token verification for (sandboxID, host)
// and swaps the dummy credential header for the real value.
//
//   - If no binding exists for (sandboxID, host), returns (false, nil).
//   - If a binding exists and the request method or path is out of scope,
//     returns (false, ErrCredentialScopeDenied).
//   - If a binding exists and the expected dummy token is missing or mismatched,
//     fails closed and returns (false, ErrDummyTokenMismatch).
//   - Otherwise rewrites req.Header and returns (true, nil).
func (b *CredentialBroker) VerifyAndSwap(req *http.Request, sandboxID, host string) (swapped bool, err error) {
	if b == nil || req == nil || sandboxID == "" {
		return false, nil
	}
	normHost := normalizeBrokerHost(host)
	if normHost == "" {
		return false, nil
	}

	b.mu.RLock()
	binding, ok := b.bindings[sandboxID][normHost]
	b.mu.RUnlock()
	if !ok {
		return false, nil
	}

	// Enforce method and path scope if configured.
	if !methodAllowed(req.Method, binding.Methods) {
		return false, ErrCredentialScopeDenied
	}
	reqPath := ""
	if req.URL != nil {
		reqPath = req.URL.Path
	}
	if !pathAllowed(reqPath, binding.PathPrefixes) {
		return false, ErrCredentialScopeDenied
	}

	// Fail closed: binding exists, so the guest MUST present the bound dummy token.
	if binding.Header == "" || binding.DummyToken == "" {
		return false, ErrDummyTokenMismatch
	}
	got := req.Header.Get(binding.Header)
	if got == "" || !strings.Contains(got, binding.DummyToken) {
		return false, ErrDummyTokenMismatch
	}

	// Replace the entire header value with the real credential, removing any
	// non-canonical duplicate keys to prevent header smuggling.
	for k := range req.Header {
		if strings.EqualFold(k, binding.Header) {
			delete(req.Header, k)
		}
	}
	req.Header.Set(binding.Header, binding.HeaderVal)
	return true, nil
}

func normalizeBrokerHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func normalizeBinding(b SecretBinding) SecretBinding {
	out := SecretBinding{
		Header:     strings.TrimSpace(b.Header),
		DummyToken: b.DummyToken,
		HeaderVal:  b.HeaderVal,
	}
	if len(b.Methods) > 0 {
		out.Methods = make([]string, 0, len(b.Methods))
		for _, m := range b.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m != "" {
				out.Methods = append(out.Methods, m)
			}
		}
	}
	if len(b.PathPrefixes) > 0 {
		out.PathPrefixes = make([]string, 0, len(b.PathPrefixes))
		for _, p := range b.PathPrefixes {
			p = strings.TrimSpace(p)
			if p != "" {
				out.PathPrefixes = append(out.PathPrefixes, p)
			}
		}
	}
	return out
}

func methodAllowed(method string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	for _, a := range allowed {
		if m == a {
			return true
		}
	}
	return false
}

func pathAllowed(reqPath string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	if reqPath == "" {
		reqPath = "/"
	}
	if !strings.HasPrefix(reqPath, "/") {
		return false
	}
	// Reject dot-segment traversal (e.g. "/v1/chat/completions/../admin").
	for _, seg := range strings.Split(reqPath, "/") {
		if seg == ".." {
			return false
		}
	}
	cleaned := path.Clean(reqPath)
	for _, rawPfx := range prefixes {
		pfx := strings.TrimSpace(rawPfx)
		if pfx == "" {
			continue
		}
		if pfx == "/" {
			if strings.HasPrefix(cleaned, "/") {
				return true
			}
			continue
		}
		if !strings.HasPrefix(pfx, "/") {
			continue
		}
		pfxClean := path.Clean(pfx)
		if cleaned == pfxClean || strings.HasPrefix(cleaned, pfxClean+"/") {
			return true
		}
	}
	return false
}
