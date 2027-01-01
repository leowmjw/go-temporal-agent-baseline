package exec

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ExecRequest is the newline-delimited JSON command sent to the guest
// agent on vsock port 9000 (TECHSPEC §2.1). The caller injects a W3C
// `TRACEPARENT` key into Env (via telemetry.InjectTraceEnv) so the guest
// can correlate spans; no Honeycomb credentials ever enter Env.
type ExecRequest struct {
	RunID          string            `json:"run_id"`
	Command        []string          `json:"command"`
	Env            map[string]string `json:"env"`
	Workdir        string            `json:"workdir"`
	Nonce          string            `json:"nonce,omitempty"`
	MaxOutputBytes int64             `json:"max_output_bytes,omitempty"`
	TimeoutSec     int               `json:"timeout_sec,omitempty"`
}

const (
	// FrameMagic is the 4-byte binary magic prefixing every SBX2 wire frame.
	FrameMagic = "SBX2"

	// FrameHeaderSize is the binary frame header size:
	// 4-byte magic ("SBX2") + 1-byte frame type + 4-byte big-endian uint32 length.
	FrameHeaderSize = 9

	// MaxFramePayload bounds a single frame payload to 64 KiB.
	MaxFramePayload = 64 * 1024

	// FrameStdout carries a chunk of child process stdout bytes.
	FrameStdout byte = 1
	// FrameStderr carries a chunk of child process stderr bytes.
	FrameStderr byte = 2
	// FrameExit carries the authenticated exit status JSON payload.
	FrameExit byte = 3
	// FrameError carries a structured execution/policy error JSON payload.
	FrameError byte = 4
	// FrameReady carries the readiness probe confirmation JSON payload.
	FrameReady byte = 5

	// PingCommand is the sentinel command used for guest-agent readiness probes.
	PingCommand = "__sbx_ping__"

	// DefaultHTTPProxyURL is the guest loopback MITM egress proxy endpoint.
	DefaultHTTPProxyURL = "http://127.0.0.1:8080"
)

// Protocol and validation sentinel errors.
var (
	ErrInvalidFrame     = errors.New("exec: invalid wire frame")
	ErrFrameTooLarge    = errors.New("exec: frame payload exceeds limit")
	ErrUnknownFrameType = errors.New("exec: unknown frame type")
	ErrInvalidExitFrame = errors.New("exec: invalid exit frame")
	ErrMissingExitFrame = errors.New("exec: missing exit frame")
	ErrNonceMismatch    = errors.New("exec: nonce mismatch")
	ErrExecErrorFrame   = errors.New("exec: guest returned error frame")
	ErrInvalidEnvKey    = errors.New("exec: invalid environment variable")
	ErrInvalidWorkdir   = errors.New("exec: invalid workdir")
)

// ExitPayload is the JSON payload carried inside a FrameExit frame.
type ExitPayload struct {
	Nonce     string `json:"nonce"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ErrorPayload is the JSON payload carried inside a FrameError frame.
type ErrorPayload struct {
	Nonce string `json:"nonce"`
	Error string `json:"error"`
}

// ReadyPayload is the JSON payload carried inside a FrameReady frame.
type ReadyPayload struct {
	Ready bool   `json:"ready"`
	PID   int    `json:"pid"`
	Nonce string `json:"nonce,omitempty"`
}

// DangerousEnvKeys lists dynamic-loader and interpreter startup environment
// variables that untrusted callers must never inject into a guest process.
var DangerousEnvKeys = []string{
	"LD_PRELOAD",
	"LD_LIBRARY_PATH",
	"LD_AUDIT",
	"DYLD_INSERT_LIBRARIES",
	"DYLD_LIBRARY_PATH",
	"NODE_OPTIONS",
	"BASH_ENV",
	"ENV",
	"PYTHONSTARTUP",
	"PERL5OPT",
}

// ProtectedProxyKeys lists proxy environment variables managed exclusively by
// guest-agent that callers must never override.
var ProtectedProxyKeys = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"http_proxy",
	"https_proxy",
	"ALL_PROXY",
	"all_proxy",
}

var dangerousEnvSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(DangerousEnvKeys))
	for _, k := range DangerousEnvKeys {
		m[strings.ToUpper(k)] = struct{}{}
	}
	return m
}()

var protectedProxySet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(ProtectedProxyKeys))
	for _, k := range ProtectedProxyKeys {
		m[strings.ToUpper(k)] = struct{}{}
	}
	return m
}()

// GenerateNonce returns 16 cryptographically random bytes hex-encoded (32 chars).
func GenerateNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("exec: generate nonce: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func isValidFrameType(ft byte) bool {
	switch ft {
	case FrameStdout, FrameStderr, FrameExit, FrameError, FrameReady:
		return true
	default:
		return false
	}
}

// WriteFrame writes a single SBX2 binary frame to w.
func WriteFrame(w io.Writer, frameType byte, payload []byte) error {
	if w == nil {
		return fmt.Errorf("exec: nil writer")
	}
	if !isValidFrameType(frameType) {
		return fmt.Errorf("%w: %d", ErrUnknownFrameType, frameType)
	}
	if len(payload) > MaxFramePayload {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), MaxFramePayload)
	}

	var hdr [FrameHeaderSize]byte
	copy(hdr[0:4], FrameMagic)
	hdr[4] = frameType
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))

	if len(payload) == 0 {
		return writeFull(w, hdr[:])
	}
	if len(payload) <= 4096 {
		buf := make([]byte, FrameHeaderSize+len(payload))
		copy(buf[:FrameHeaderSize], hdr[:])
		copy(buf[FrameHeaderSize:], payload)
		return writeFull(w, buf)
	}
	if err := writeFull(w, hdr[:]); err != nil {
		return err
	}
	return writeFull(w, payload)
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// ReadFrame reads and validates a single SBX2 binary frame from r.
// Returns io.EOF if the stream closes cleanly at a frame boundary.
func ReadFrame(r io.Reader) (frameType byte, payload []byte, err error) {
	if r == nil {
		return 0, nil, fmt.Errorf("exec: nil reader")
	}
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, nil, io.EOF
		}
		return 0, nil, fmt.Errorf("%w: read header: %w", ErrInvalidFrame, err)
	}
	if string(hdr[0:4]) != FrameMagic {
		return 0, nil, fmt.Errorf("%w: bad magic %q", ErrInvalidFrame, hdr[0:4])
	}
	ft := hdr[4]
	if !isValidFrameType(ft) {
		return 0, nil, fmt.Errorf("%w: %d", ErrUnknownFrameType, ft)
	}
	length := binary.BigEndian.Uint32(hdr[5:9])
	if length > MaxFramePayload {
		return 0, nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, length, MaxFramePayload)
	}
	if length == 0 {
		return ft, []byte{}, nil
	}
	payload = make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, nil, fmt.Errorf("%w: unexpected EOF in frame payload", ErrInvalidFrame)
		}
		return 0, nil, fmt.Errorf("%w: read payload: %w", ErrInvalidFrame, err)
	}
	return ft, payload, nil
}

// IsDangerousEnvKey reports whether key is a blocked dynamic-loader or
// interpreter startup injection variable.
func IsDangerousEnvKey(key string) bool {
	_, ok := dangerousEnvSet[strings.ToUpper(key)]
	return ok
}

// IsProtectedProxyKey reports whether key is a proxy environment variable
// protected from caller overrides.
func IsProtectedProxyKey(key string) bool {
	_, ok := protectedProxySet[strings.ToUpper(key)]
	return ok
}

// ValidateAndSanitizeEnv validates env keys/values and returns a sanitized copy
// with all dangerous injection keys, default protected proxy keys, and any
// caller-specified protectedKeys stripped. Returns ErrInvalidEnvKey if any key
// is empty, contains '=' or NUL, or if any value contains NUL.
func ValidateAndSanitizeEnv(env map[string]string, protectedKeys []string) (map[string]string, error) {
	extraProtected := make(map[string]struct{}, len(protectedKeys))
	for _, k := range protectedKeys {
		if k != "" {
			extraProtected[strings.ToUpper(k)] = struct{}{}
		}
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, '\x00') {
			return nil, fmt.Errorf("%w: %q", ErrInvalidEnvKey, k)
		}
		if IsDangerousEnvKey(k) || IsProtectedProxyKey(k) {
			continue
		}
		if _, blocked := extraProtected[strings.ToUpper(k)]; blocked {
			continue
		}
		out[k] = v
	}
	return out, nil
}

// ValidateWorkdir verifies that workdir is safe and confined under
// allowedPrefix. Empty workdir or empty allowedPrefix returns nil. When
// allowedPrefix is non-empty, workdir must be absolute (if allowedPrefix is
// absolute), clean to a path equal to or strictly inside allowedPrefix, and
// not escape via '..' traversal or symlinks.
func ValidateWorkdir(workdir, allowedPrefix string) error {
	if workdir == "" || allowedPrefix == "" {
		return nil
	}
	if strings.ContainsRune(workdir, '\x00') || strings.ContainsRune(allowedPrefix, '\x00') {
		return fmt.Errorf("%w: contains NUL byte", ErrInvalidWorkdir)
	}

	cleanPrefix := filepath.Clean(allowedPrefix)
	cleanDir := filepath.Clean(workdir)

	if filepath.IsAbs(cleanPrefix) && !filepath.IsAbs(cleanDir) {
		return fmt.Errorf("%w: relative path %q not allowed under %q", ErrInvalidWorkdir, workdir, allowedPrefix)
	}

	// First check lexical containment on cleaned paths.
	if err := checkContained(cleanDir, cleanPrefix, workdir, allowedPrefix); err != nil {
		return err
	}

	// Also check symlink-resolved paths when any existing component is a symlink
	// (e.g. /tmp/allowed/link -> /etc).
	resolvedPrefix := resolvePathBestEffort(cleanPrefix)
	resolvedDir := resolvePathBestEffort(cleanDir)
	if err := checkContained(resolvedDir, resolvedPrefix, workdir, allowedPrefix); err != nil {
		return err
	}
	return nil
}

func checkContained(candidate, prefix, origDir, origPrefix string) error {
	rel, err := filepath.Rel(prefix, candidate)
	if err != nil {
		return fmt.Errorf("%w: %q not under %q: %v", ErrInvalidWorkdir, origDir, origPrefix, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: %q escapes allowed prefix %q", ErrInvalidWorkdir, origDir, origPrefix)
	}
	return nil
}

// resolvePathBestEffort resolves symlinks along the longest existing prefix of p
// (including dangling symlinks) so confinement checks work both on existing
// directories and on macOS where /var is a symlink to /private/var.
func resolvePathBestEffort(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	var tail []string
	cur := filepath.Clean(p)
	for {
		// Check for a dangling symlink at cur itself.
		if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			if target, rerr := os.Readlink(cur); rerr == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(cur), target)
				}
				joined := filepath.Clean(target)
				for i := len(tail) - 1; i >= 0; i-- {
					joined = filepath.Join(joined, tail[i])
				}
				return filepath.Clean(joined)
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved)
		}
	}
}
