//go:build darwin

// Package storage allocates ephemeral per-VM disks via APFS copy-on-write
// clonefile on macOS (and safe file copy on other platforms) so each microVM
// boots from a disposable clone of rootfs.img.
package storage

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const defaultCloneFileMode os.FileMode = 0o600

// Sentinel errors returned by Allocator operations.
var (
	ErrNilAllocator      = errors.New("storage: nil allocator")
	ErrEmptyPath         = errors.New("storage: empty path")
	ErrInvalidPath       = errors.New("storage: invalid path")
	ErrInvalidName       = errors.New("storage: invalid clone name")
	ErrDestinationExists = errors.New("storage: clone destination already exists")
)

// Allocator carves CoW clones of a golden image under a work dir.
type Allocator struct {
	GoldenPath string
	WorkDir    string
}

// NewAllocator validates paths, creates the work dir safely if needed, and
// returns the disk allocator.
func NewAllocator(goldenPath, workDir string) (*Allocator, error) {
	if strings.TrimSpace(goldenPath) == "" || strings.ContainsRune(goldenPath, '\x00') {
		return nil, fmt.Errorf("storage: empty golden path: %w", ErrEmptyPath)
	}
	if strings.TrimSpace(workDir) == "" || strings.ContainsRune(workDir, '\x00') {
		return nil, fmt.Errorf("storage: empty work dir: %w", ErrEmptyPath)
	}
	if err := ensureWorkDir(workDir); err != nil {
		return nil, err
	}
	return &Allocator{GoldenPath: goldenPath, WorkDir: workDir}, nil
}

// Clone creates a CoW clone named <name>.img under WorkDir with secure
// permissions (0600), safely recreating parent directories if needed and
// refusing to overwrite any existing file or symlink at the destination.
func (a *Allocator) Clone(name string) (string, error) {
	if a == nil {
		return "", ErrNilAllocator
	}
	if strings.TrimSpace(a.GoldenPath) == "" || strings.ContainsRune(a.GoldenPath, '\x00') {
		return "", fmt.Errorf("storage: empty golden path: %w", ErrEmptyPath)
	}
	if strings.TrimSpace(a.WorkDir) == "" || strings.ContainsRune(a.WorkDir, '\x00') {
		return "", fmt.Errorf("storage: empty work dir: %w", ErrEmptyPath)
	}
	if err := validateCloneName(name); err != nil {
		return "", err
	}
	if err := ensureWorkDir(a.WorkDir); err != nil {
		return "", err
	}

	info, err := os.Stat(a.GoldenPath)
	if err != nil {
		return "", fmt.Errorf("storage: stat golden image %s: %w", a.GoldenPath, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("storage: golden image %s is a directory: %w", a.GoldenPath, ErrInvalidPath)
	}

	dst := filepath.Join(a.WorkDir, name+".img")
	if err := ensureWithinDir(a.WorkDir, dst); err != nil {
		return "", err
	}

	// Overwrite safety: never clobber an existing file, dir, or symlink.
	if _, lerr := os.Lstat(dst); lerr == nil {
		return "", fmt.Errorf("storage: clone %s: %w", name, ErrDestinationExists)
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("storage: stat destination %s: %w", dst, lerr)
	}

	if err := cloneFilePlatform(a.GoldenPath, dst); err != nil {
		if errors.Is(err, os.ErrExist) || errors.Is(err, ErrDestinationExists) {
			return "", fmt.Errorf("storage: clone %s: %w", name, ErrDestinationExists)
		}
		// Fall back to a safe, non-overwriting copy on non-APFS volumes.
		if copyErr := copyFileNoOverwrite(a.GoldenPath, dst, defaultCloneFileMode); copyErr != nil {
			return "", fmt.Errorf("storage: clone %s: %w", name, copyErr)
		}
	} else {
		if err := os.Chmod(dst, defaultCloneFileMode); err != nil {
			_ = os.Remove(dst)
			return "", fmt.Errorf("storage: chmod clone %s: %w", name, err)
		}
	}
	syncDir(a.WorkDir)
	return dst, nil
}

// cloneFilePlatform uses macOS APFS clonefile(2) for instant copy-on-write clones.
func cloneFilePlatform(src, dst string) error {
	if err := unix.Clonefile(src, dst, 0); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return ErrDestinationExists
		}
		return err
	}
	return nil
}

// Destroy removes a cloned disk image under WorkDir. Missing files are treated
// as already removed (idempotent). Refuses to remove the golden image, WorkDir
// itself, or any path outside WorkDir.
func (a *Allocator) Destroy(path string) error {
	if a == nil {
		return ErrNilAllocator
	}
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, '\x00') {
		return fmt.Errorf("storage: invalid destroy path: %w", ErrInvalidPath)
	}
	if strings.TrimSpace(a.WorkDir) == "" {
		return fmt.Errorf("storage: empty work dir: %w", ErrEmptyPath)
	}
	cleanPath := filepath.Clean(path)
	if a.GoldenPath != "" && pathsMatch(cleanPath, a.GoldenPath) {
		return fmt.Errorf("storage: refusing to destroy golden image %s: %w", path, ErrInvalidPath)
	}
	if err := ensureWithinDir(a.WorkDir, cleanPath); err != nil {
		return err
	}
	if err := os.Remove(cleanPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	syncDir(a.WorkDir)
	return nil
}

// CleanupOrphanDisks scans a.WorkDir for *.img files whose path is not marked
// true in keep, removes those orphaned disk images (never removing a.GoldenPath
// or non-.img files or subdirectories), and returns the sorted list of removed
// file paths.
func (a *Allocator) CleanupOrphanDisks(keep map[string]bool) ([]string, error) {
	if a == nil {
		return nil, ErrNilAllocator
	}
	if strings.TrimSpace(a.WorkDir) == "" {
		return nil, fmt.Errorf("storage: empty work dir: %w", ErrEmptyPath)
	}

	entries, err := os.ReadDir(a.WorkDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("storage: read work dir %s: %w", a.WorkDir, err)
	}

	keepSet := make(map[string]struct{})
	for k, v := range keep {
		if !v || strings.TrimSpace(k) == "" {
			continue
		}
		addPathVariants(keepSet, k)
		if !filepath.IsAbs(k) && !strings.ContainsRune(k, '\x00') {
			addPathVariants(keepSet, filepath.Join(a.WorkDir, k))
		}
	}

	goldenSet := make(map[string]struct{})
	if strings.TrimSpace(a.GoldenPath) != "" {
		addPathVariants(goldenSet, a.GoldenPath)
	}

	var (
		removed []string
		errs    []error
	)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".img") {
			continue
		}
		fullPath := filepath.Join(a.WorkDir, entry.Name())
		if matchesPathSet(fullPath, goldenSet) {
			continue
		}
		if matchesPathSet(fullPath, keepSet) {
			continue
		}
		if err := os.Remove(fullPath); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("storage: remove orphan %s: %w", fullPath, err))
			continue
		}
		removed = append(removed, fullPath)
	}
	if len(removed) > 0 {
		syncDir(a.WorkDir)
	}
	return removed, errors.Join(errs...)
}

func validateCloneName(name string) error {
	if strings.TrimSpace(name) == "" || strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("storage: invalid clone name %q: %w", name, ErrInvalidName)
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("storage: invalid clone name %q: %w", name, ErrInvalidName)
	}
	return nil
}

func ensureWorkDir(workDir string) error {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return fmt.Errorf("storage: create work dir %s: %w", workDir, err)
	}
	info, err := os.Stat(workDir)
	if err != nil {
		return fmt.Errorf("storage: stat work dir %s: %w", workDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("storage: work dir %s is not a directory: %w", workDir, ErrInvalidPath)
	}
	return nil
}

func ensureWithinDir(dir, candidate string) error {
	cleanDir := filepath.Clean(dir)
	cleanCand := filepath.Clean(candidate)
	if isStrictlyWithin(cleanDir, cleanCand) {
		return nil
	}
	resolvedDir := resolvePathBestEffort(cleanDir)
	resolvedCand := resolvePathBestEffort(cleanCand)
	if isStrictlyWithin(resolvedDir, resolvedCand) {
		return nil
	}
	return fmt.Errorf("storage: path %s outside work dir %s: %w", candidate, dir, ErrInvalidPath)
}

func isStrictlyWithin(dir, candidate string) bool {
	rel, err := filepath.Rel(dir, candidate)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func pathsMatch(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	ra := resolvePathBestEffort(ca)
	rb := resolvePathBestEffort(cb)
	if ra == rb {
		return true
	}
	if aa, err := filepath.Abs(ca); err == nil {
		if ab, err := filepath.Abs(cb); err == nil && filepath.Clean(aa) == filepath.Clean(ab) {
			return true
		}
	}
	return false
}

func addPathVariants(set map[string]struct{}, p string) {
	if p == "" {
		return
	}
	clean := filepath.Clean(p)
	set[clean] = struct{}{}
	if abs, err := filepath.Abs(clean); err == nil {
		set[filepath.Clean(abs)] = struct{}{}
	}
	resolved := resolvePathBestEffort(clean)
	set[resolved] = struct{}{}
	if abs, err := filepath.Abs(resolved); err == nil {
		set[filepath.Clean(abs)] = struct{}{}
	}
}

func matchesPathSet(path string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	clean := filepath.Clean(path)
	if _, ok := set[clean]; ok {
		return true
	}
	if abs, err := filepath.Abs(clean); err == nil {
		if _, ok := set[filepath.Clean(abs)]; ok {
			return true
		}
	}
	resolved := resolvePathBestEffort(clean)
	if _, ok := set[resolved]; ok {
		return true
	}
	if abs, err := filepath.Abs(resolved); err == nil {
		if _, ok := set[filepath.Clean(abs)]; ok {
			return true
		}
	}
	return false
}

// resolvePathBestEffort resolves symlinks along the longest existing prefix of p
// so comparisons work consistently on macOS where /var symlinks to /private/var.
func resolvePathBestEffort(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	var tail []string
	cur := filepath.Clean(p)
	for {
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

// syncDir fsyncs a directory so a just-created or removed entry survives a crash.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}

// copyFileNoOverwrite copies src to dst with the specified permissions without
// ever overwriting an existing file or symlink at dst. Writes to a temp file
// in the destination directory, syncs it, and links atomically into place
// (falling back to O_CREATE|O_EXCL on filesystems without hard links).
func copyFileNoOverwrite(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	inInfo, err := in.Stat()
	if err != nil {
		return err
	}
	if inInfo.IsDir() {
		return fmt.Errorf("source %s is a directory: %w", src, ErrInvalidPath)
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".clone-*.tmp")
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
	if _, err := io.Copy(tmp, in); err != nil {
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

	if err := os.Link(tmpPath, dst); err == nil {
		_ = os.Remove(tmpPath)
		cleanup = false
		return nil
	} else if errors.Is(err, os.ErrExist) {
		return ErrDestinationExists
	}

	// Fallback for filesystems that do not support hard links: exclusive create.
	return copyExclusive(src, dst, perm)
}

func copyExclusive(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrDestinationExists
		}
		return err
	}
	success := false
	defer func() {
		if !success {
			_ = os.Remove(dst)
		}
	}()

	if err := out.Chmod(perm); err != nil {
		_ = out.Close()
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	success = true
	return nil
}
