package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

func writeGoldenImage(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write golden image %s: %v", path, err)
	}
	// Ensure explicit 0644/0666 perms so Clone permission enforcement is exercised.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod golden image %s: %v", path, err)
	}
}

func TestNewAllocatorValidation(t *testing.T) {
	tmp := t.TempDir()
	golden := filepath.Join(tmp, "rootfs.img")
	writeGoldenImage(t, golden, []byte("golden-bytes"))

	existingFile := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(existingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		golden string
		work   string
	}{
		{"empty golden", "", filepath.Join(tmp, "w1")},
		{"whitespace golden", "   ", filepath.Join(tmp, "w2")},
		{"nul golden", golden + "\x00", filepath.Join(tmp, "w3")},
		{"empty work", golden, ""},
		{"whitespace work", golden, "  \t "},
		{"nul work", golden, filepath.Join(tmp, "w4") + "\x00"},
		{"work is regular file", golden, existingFile},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alloc, err := NewAllocator(tc.golden, tc.work)
			if err == nil || alloc != nil {
				t.Fatalf("NewAllocator(%q, %q) = (%v, %v), want error", tc.golden, tc.work, alloc, err)
			}
		})
	}

	// Valid nested work dir should be created safely.
	nestedWork := filepath.Join(tmp, "deep", "nested", "workdir")
	alloc, err := NewAllocator(golden, nestedWork)
	if err != nil {
		t.Fatalf("NewAllocator valid nested dir failed: %v", err)
	}
	if alloc.GoldenPath != golden || alloc.WorkDir != nestedWork {
		t.Fatalf("unexpected allocator fields: %+v", alloc)
	}
	info, err := os.Stat(nestedWork)
	if err != nil || !info.IsDir() {
		t.Fatalf("expected work dir created, got info=%v err=%v", info, err)
	}
}

func TestClonePermissionsIsolationAndParentDirCreation(t *testing.T) {
	tmp := t.TempDir()
	golden := filepath.Join(tmp, "rootfs.img")
	goldenContent := bytes.Repeat([]byte("GOLDEN-ROOTFS-DATA-"), 256)
	writeGoldenImage(t, golden, goldenContent)

	workDir := filepath.Join(tmp, "clones")
	alloc, err := NewAllocator(golden, workDir)
	if err != nil {
		t.Fatalf("NewAllocator: %v", err)
	}

	// Remove workDir after NewAllocator to verify Clone safely creates parent dir.
	if err := os.RemoveAll(workDir); err != nil {
		t.Fatalf("RemoveAll workDir: %v", err)
	}

	c1, err := alloc.Clone("sbx-1")
	if err != nil {
		t.Fatalf("Clone sbx-1: %v", err)
	}
	if c1 != filepath.Join(workDir, "sbx-1.img") {
		t.Fatalf("clone path = %q, want %q", c1, filepath.Join(workDir, "sbx-1.img"))
	}

	// Verify permissions are 0600 (strictly inside 0600/0644, no group/other write).
	info, err := os.Stat(c1)
	if err != nil {
		t.Fatalf("stat clone: %v", err)
	}
	perm := info.Mode().Perm()
	if perm != 0o600 && perm != 0o644 {
		t.Fatalf("clone permissions = %o, want 0600 or 0644", perm)
	}
	if perm&0o022 != 0 {
		t.Fatalf("clone permissions %o allow group/other write", perm)
	}

	gotBytes, err := os.ReadFile(c1)
	if err != nil {
		t.Fatalf("read clone: %v", err)
	}
	if !bytes.Equal(gotBytes, goldenContent) {
		t.Fatalf("clone bytes mismatch: got len=%d want len=%d", len(gotBytes), len(goldenContent))
	}

	// Clone a second disk and verify isolation between clones and golden image.
	c2, err := alloc.Clone("sbx-2")
	if err != nil {
		t.Fatalf("Clone sbx-2: %v", err)
	}
	if err := os.WriteFile(c1, []byte("mutated-sbx-1"), 0o600); err != nil {
		t.Fatalf("mutate c1: %v", err)
	}
	gotGolden, err := os.ReadFile(golden)
	if err != nil || !bytes.Equal(gotGolden, goldenContent) {
		t.Fatalf("golden image was mutated: err=%v", err)
	}
	gotC2, err := os.ReadFile(c2)
	if err != nil || !bytes.Equal(gotC2, goldenContent) {
		t.Fatalf("second clone was mutated: err=%v", err)
	}
}

func TestCloneInvalidPathsAndOverwriteSafety(t *testing.T) {
	tmp := t.TempDir()
	golden := filepath.Join(tmp, "rootfs.img")
	writeGoldenImage(t, golden, []byte("fresh-golden-image"))
	workDir := filepath.Join(tmp, "work")
	alloc, err := NewAllocator(golden, workDir)
	if err != nil {
		t.Fatalf("NewAllocator: %v", err)
	}

	// Invalid clone names (path traversal, separators, empty, dot, NUL).
	badNames := []string{"", "   ", ".", "..", "../escape", "sub/name", `sub\name`, "bad\x00name"}
	for _, bad := range badNames {
		if dst, err := alloc.Clone(bad); err == nil || dst != "" {
			t.Fatalf("Clone(%q) = (%q, %v), want ErrInvalidName", bad, dst, err)
		} else if !errors.Is(err, ErrInvalidName) {
			t.Fatalf("Clone(%q) err = %v, want errors.Is(_, ErrInvalidName)", bad, err)
		}
	}

	// Missing golden image must fail.
	missingGoldenAlloc, err := NewAllocator(filepath.Join(tmp, "missing.img"), filepath.Join(tmp, "w-missing"))
	if err != nil {
		t.Fatalf("NewAllocator missing golden: %v", err)
	}
	if dst, err := missingGoldenAlloc.Clone("sbx-1"); err == nil || dst != "" {
		t.Fatalf("Clone with missing golden = (%q, %v), want error", dst, err)
	}

	// Golden image that is a directory must fail.
	goldenDirAlloc, err := NewAllocator(tmp, filepath.Join(tmp, "w-dirgolden"))
	if err != nil {
		t.Fatalf("NewAllocator dir golden: %v", err)
	}
	if dst, err := goldenDirAlloc.Clone("sbx-1"); err == nil || dst != "" {
		t.Fatalf("Clone with directory golden = (%q, %v), want error", dst, err)
	}

	// Overwrite safety against existing file.
	existingClone := filepath.Join(workDir, "dup.img")
	sentinel := []byte("do-not-overwrite-me")
	if err := os.WriteFile(existingClone, sentinel, 0o600); err != nil {
		t.Fatalf("write existing clone: %v", err)
	}
	if dst, err := alloc.Clone("dup"); err == nil || dst != "" {
		t.Fatalf("Clone over existing file = (%q, %v), want error", dst, err)
	} else if !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("Clone over existing file err = %v, want ErrDestinationExists", err)
	}
	gotSentinel, err := os.ReadFile(existingClone)
	if err != nil || !bytes.Equal(gotSentinel, sentinel) {
		t.Fatalf("existing clone was modified: got=%q err=%v", gotSentinel, err)
	}

	// Overwrite safety against existing symlink.
	outsideTarget := filepath.Join(tmp, "outside-target.txt")
	if err := os.WriteFile(outsideTarget, []byte("outside-intact"), 0o600); err != nil {
		t.Fatal(err)
	}
	symClone := filepath.Join(workDir, "sym.img")
	if err := os.Symlink(outsideTarget, symClone); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if dst, err := alloc.Clone("sym"); err == nil || dst != "" {
		t.Fatalf("Clone over existing symlink = (%q, %v), want error", dst, err)
	} else if !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("Clone over existing symlink err = %v, want ErrDestinationExists", err)
	}
	gotOutside, err := os.ReadFile(outsideTarget)
	if err != nil || string(gotOutside) != "outside-intact" {
		t.Fatalf("symlink target was modified: got=%q err=%v", gotOutside, err)
	}

	// Concurrent overwrite safety: exactly one winner, all others get ErrDestinationExists.
	const racers = 10
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		successes int
		dupErrs   int
	)
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, cerr := alloc.Clone("concurrent")
			mu.Lock()
			defer mu.Unlock()
			if cerr == nil {
				successes++
			} else if errors.Is(cerr, ErrDestinationExists) {
				dupErrs++
			}
		}()
	}
	wg.Wait()
	if successes != 1 || dupErrs != racers-1 {
		t.Fatalf("concurrent Clone: successes=%d dupErrs=%d, want 1 and %d", successes, dupErrs, racers-1)
	}
	gotConc, err := os.ReadFile(filepath.Join(workDir, "concurrent.img"))
	if err != nil || string(gotConc) != "fresh-golden-image" {
		t.Fatalf("concurrent clone content mismatch: got=%q err=%v", gotConc, err)
	}
}

func TestDestroy(t *testing.T) {
	tmp := t.TempDir()
	golden := filepath.Join(tmp, "rootfs.img")
	writeGoldenImage(t, golden, []byte("golden-intact"))
	workDir := filepath.Join(tmp, "work")
	alloc, err := NewAllocator(golden, workDir)
	if err != nil {
		t.Fatalf("NewAllocator: %v", err)
	}

	disk, err := alloc.Clone("sbx-del")
	if err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if err := alloc.Destroy(disk); err != nil {
		t.Fatalf("Destroy existing clone: %v", err)
	}
	if _, err := os.Stat(disk); !os.IsNotExist(err) {
		t.Fatalf("expected clone removed, stat err=%v", err)
	}
	// Idempotent destroy on missing path inside WorkDir.
	if err := alloc.Destroy(disk); err != nil {
		t.Fatalf("Destroy already removed clone: %v", err)
	}

	// Destroy via symlink-resolved WorkDir path should succeed.
	disk2, err := alloc.Clone("sbx-del-real")
	if err != nil {
		t.Fatalf("Clone sbx-del-real: %v", err)
	}
	resolvedWork, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	if err := alloc.Destroy(filepath.Join(resolvedWork, "sbx-del-real.img")); err != nil {
		t.Fatalf("Destroy via resolved path %s: %v (orig=%s)", resolvedWork, disk2, err)
	}

	// Invalid paths: empty path, golden image, work dir itself, outside path.
	outsideFile := filepath.Join(tmp, "outside.img")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := alloc.Destroy(""); err == nil {
		t.Fatal("Destroy(\"\") expected error")
	}
	if err := alloc.Destroy("   "); err == nil {
		t.Fatal("Destroy(\"   \") expected error")
	}
	if err := alloc.Destroy(golden); err == nil {
		t.Fatal("Destroy(golden) expected error")
	}
	if _, err := os.Stat(golden); err != nil {
		t.Fatalf("golden image was removed: %v", err)
	}
	if err := alloc.Destroy(workDir); err == nil {
		t.Fatal("Destroy(workDir) expected error")
	}
	if err := alloc.Destroy(outsideFile); err == nil {
		t.Fatal("Destroy(outsideFile) expected error")
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("outside file was removed: %v", err)
	}
}

func TestCleanupOrphanDisks(t *testing.T) {
	tmp := t.TempDir()
	golden := filepath.Join(tmp, "rootfs.img")
	writeGoldenImage(t, golden, []byte("golden"))
	workDir := filepath.Join(tmp, "work")
	alloc, err := NewAllocator(golden, workDir)
	if err != nil {
		t.Fatalf("NewAllocator: %v", err)
	}

	p1, err := alloc.Clone("sbx-keep")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := alloc.Clone("sbx-orphan-1")
	if err != nil {
		t.Fatal(err)
	}
	p3, err := alloc.Clone("sbx-orphan-2")
	if err != nil {
		t.Fatal(err)
	}

	// Non-.img file and directory ending in .img must never be removed.
	nonImg := filepath.Join(workDir, "sandbox-root-ca.pem")
	if err := os.WriteFile(nonImg, []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirNamedImg := filepath.Join(workDir, "subdir.img")
	if err := os.Mkdir(dirNamedImg, 0o700); err != nil {
		t.Fatal(err)
	}

	// Resolve p1 through EvalSymlinks to verify symlink-normalized matching (e.g. macOS /var -> /private/var).
	resolvedP1, err := filepath.EvalSymlinks(p1)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}

	removed, err := alloc.CleanupOrphanDisks(map[string]bool{
		resolvedP1: true,
		p3:         false, // explicit false => treat as orphan
	})
	if err != nil {
		t.Fatalf("CleanupOrphanDisks: %v", err)
	}
	wantRemoved := []string{p2, p3}
	if !reflect.DeepEqual(removed, wantRemoved) {
		t.Fatalf("removed = %v, want %v", removed, wantRemoved)
	}

	// Kept .img, non-.img file, directory, and golden image must still exist.
	for _, mustExist := range []string{p1, nonImg, dirNamedImg, golden} {
		if _, err := os.Stat(mustExist); err != nil {
			t.Fatalf("expected %s to remain, stat err=%v", mustExist, err)
		}
	}

	// CleanupOrphanDisks(nil) removes all remaining .img clones.
	removedAll, err := alloc.CleanupOrphanDisks(nil)
	if err != nil {
		t.Fatalf("CleanupOrphanDisks(nil): %v", err)
	}
	if !reflect.DeepEqual(removedAll, []string{p1}) {
		t.Fatalf("removedAll = %v, want [%s]", removedAll, p1)
	}
	if _, err := os.Stat(p1); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed, stat err=%v", p1, err)
	}
	if _, err := os.Stat(nonImg); err != nil {
		t.Fatalf("non-img file removed unexpectedly: %v", err)
	}
	if _, err := os.Stat(dirNamedImg); err != nil {
		t.Fatalf("directory removed unexpectedly: %v", err)
	}

	// If golden image itself lives inside WorkDir, CleanupOrphanDisks(nil) must preserve it!
	inDirGolden := filepath.Join(workDir, "in-place-golden.img")
	writeGoldenImage(t, inDirGolden, []byte("in-place-golden"))
	inDirAlloc, err := NewAllocator(inDirGolden, workDir)
	if err != nil {
		t.Fatalf("NewAllocator in-dir golden: %v", err)
	}
	otherClone, err := inDirAlloc.Clone("sbx-temp")
	if err != nil {
		t.Fatalf("Clone sbx-temp: %v", err)
	}
	removedInDir, err := inDirAlloc.CleanupOrphanDisks(nil)
	if err != nil {
		t.Fatalf("CleanupOrphanDisks in-dir golden: %v", err)
	}
	if !reflect.DeepEqual(removedInDir, []string{otherClone}) {
		t.Fatalf("removedInDir = %v, want [%s]", removedInDir, otherClone)
	}
	if _, err := os.Stat(inDirGolden); err != nil {
		t.Fatalf("in-place golden image was removed: %v", err)
	}

	// Missing WorkDir should return nil, nil without error.
	missingAlloc := &Allocator{GoldenPath: golden, WorkDir: filepath.Join(tmp, "does-not-exist")}
	if rem, err := missingAlloc.CleanupOrphanDisks(nil); err != nil || len(rem) != 0 {
		t.Fatalf("CleanupOrphanDisks on missing dir = (%v, %v), want (nil, nil)", rem, err)
	}
}

func TestNilAllocatorSafety(t *testing.T) {
	var a *Allocator
	if _, err := a.Clone("sbx-1"); !errors.Is(err, ErrNilAllocator) {
		t.Fatalf("nil Clone err = %v, want ErrNilAllocator", err)
	}
	if err := a.Destroy("/tmp/x.img"); !errors.Is(err, ErrNilAllocator) {
		t.Fatalf("nil Destroy err = %v, want ErrNilAllocator", err)
	}
	if _, err := a.CleanupOrphanDisks(nil); !errors.Is(err, ErrNilAllocator) {
		t.Fatalf("nil CleanupOrphanDisks err = %v, want ErrNilAllocator", err)
	}
}
