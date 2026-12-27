//go:build darwin

// Package storage allocates ephemeral per-VM disks via APFS copy-on-write
// clonefile so each microVM boots from a disposable clone of rootfs.img.
package storage

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Allocator carves CoW clones of a golden image under a work dir.
type Allocator struct {
	GoldenPath string
	WorkDir    string
}

// NewAllocator creates the work dir and returns the allocator.
func NewAllocator(goldenPath, workDir string) (*Allocator, error) {
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return nil, err
	}
	return &Allocator{GoldenPath: goldenPath, WorkDir: workDir}, nil
}

// Clone creates a CoW clone named <name>.img under WorkDir.
func (a *Allocator) Clone(name string) (string, error) {
	dst := filepath.Join(a.WorkDir, name+".img")
	if err := unix.Clonefile(a.GoldenPath, dst, 0); err != nil {
		// Fall back to a plain copy on non-APFS volumes.
		if err := copyFile(a.GoldenPath, dst); err != nil {
			return "", fmt.Errorf("storage: clone %s: %w", name, err)
		}
	}
	syncDir(a.WorkDir)
	return dst, nil
}

// syncDir fsyncs a directory so a just-created entry survives a crash.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}

// Destroy removes the clone.
func (a *Allocator) Destroy(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
