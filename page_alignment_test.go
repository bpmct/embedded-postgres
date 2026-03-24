package embeddedpostgres

import (
	"debug/elf"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckELFFile_NonELFFile(t *testing.T) {
	tmpDir := t.TempDir()
	nonELF := filepath.Join(tmpDir, "not_elf")

	if err := os.WriteFile(nonELF, []byte("this is not an ELF file"), 0o644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	needsFix, err := checkELFFile(nonELF, os.Getpagesize())
	if err != nil {
		t.Fatalf("expected no error for non-ELF file, got: %v", err)
	}
	if needsFix {
		t.Fatal("expected needsFix=false for non-ELF file")
	}
}

func TestCheckELFFile_ValidELF(t *testing.T) {
	elfPath, err := os.Executable()
	if err != nil {
		t.Fatalf("failed to get test executable path: %v", err)
	}

	needsFix, err := checkELFFile(elfPath, os.Getpagesize())
	if err != nil {
		t.Fatalf("unexpected error checking %s: %v", elfPath, err)
	}
	if needsFix {
		t.Fatalf("expected needsFix=false for Go-built test binary %s", elfPath)
	}
}

func TestCheckAndFixELFPageAlignment_NoProblems(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")

	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("failed to create bin dir: %v", err)
	}

	nonELF := filepath.Join(binDir, "fake_binary")
	if err := os.WriteFile(nonELF, []byte("not an ELF"), 0o755); err != nil {
		t.Fatalf("failed to write fake binary: %v", err)
	}

	if err := checkAndFixELFPageAlignment(tmpDir); err != nil {
		t.Fatalf("expected nil error, got: %v", err)
	}
}

func TestCheckAndFixELFPageAlignment_EmptyDir(t *testing.T) {
	tmpDir := t.TempDir()

	if err := checkAndFixELFPageAlignment(tmpDir); err != nil {
		t.Fatalf("expected nil error for empty directory, got: %v", err)
	}
}

func TestCheckELFFile_SmallFile(t *testing.T) {
	tmpDir := t.TempDir()
	small := filepath.Join(tmpDir, "tiny")

	// File with fewer than 4 bytes — must not panic.
	if err := os.WriteFile(small, []byte("ab"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	needsFix, err := checkELFFile(small, 4096)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if needsFix {
		t.Fatal("expected needsFix=false for tiny file")
	}
}

func TestCheckELFFile_EmptyFile(t *testing.T) {
	tmpDir := t.TempDir()
	empty := filepath.Join(tmpDir, "empty")

	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	needsFix, err := checkELFFile(empty, 4096)
	if err != nil {
		// An error on a zero-length file is acceptable.
		return
	}
	if needsFix {
		t.Fatal("expected needsFix=false for empty file")
	}
}

// TestPatchARM64Binaries exercises the full detection + patching
// pipeline against real ARM64 PostgreSQL binaries downloaded from
// Maven Central. The test is skipped if the binaries are not present
// (they are placed by the reproduce step at /tmp/pg-arm64-test/extracted).
func TestPatchARM64Binaries(t *testing.T) {
	const srcDir = "/tmp/pg-arm64-test/extracted"

	if _, err := os.Stat(filepath.Join(srcDir, "bin", "initdb")); err != nil {
		t.Skipf("ARM64 test binaries not found at %s — skipping", srcDir)
	}

	// Work on a copy so the originals are preserved.
	tmpDir := t.TempDir()
	if err := copyDir(srcDir, tmpDir); err != nil {
		t.Fatalf("copying test binaries: %v", err)
	}

	pageSize := os.Getpagesize()

	// --- Before: confirm misalignment is present ---
	misalignedBefore := countMisaligned(t, tmpDir, pageSize)
	if misalignedBefore == 0 {
		t.Skip("no misaligned LOAD segments found — nothing to test")
	}
	t.Logf("before patching: %d misaligned LOAD segment(s)", misalignedBefore)

	// --- Run the fix ---
	if err := checkAndFixELFPageAlignment(tmpDir); err != nil {
		t.Fatalf("checkAndFixELFPageAlignment failed: %v", err)
	}

	// --- After: all segments should be aligned ---
	misalignedAfter := countMisaligned(t, tmpDir, pageSize)
	if misalignedAfter != 0 {
		t.Fatalf("after patching: still have %d misaligned LOAD segment(s)", misalignedAfter)
	}
	t.Logf("after patching: 0 misaligned LOAD segments — all fixed")

	// --- Verify ELF files are still parseable ---
	for _, sub := range []string{"bin", "lib"} {
		dir := filepath.Join(tmpDir, sub)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			path := filepath.Join(dir, e.Name())
			ef, err := elf.Open(path)
			if err != nil {
				continue // not ELF
			}
			// Verify congruence condition for all LOAD segments.
			for j, p := range ef.Progs {
				if p.Type != elf.PT_LOAD {
					continue
				}
				if p.Align == 0 {
					continue
				}
				if (p.Vaddr-p.Off)%p.Align != 0 {
					t.Errorf("%s LOAD[%d]: congruence violated after patching "+
						"(vaddr=0x%x off=0x%x align=0x%x)",
						filepath.Join(sub, e.Name()), j, p.Vaddr, p.Off, p.Align)
				}
			}
			ef.Close()
		}
	}
}

// --- helpers ---

func countMisaligned(t *testing.T, base string, pageSize int) int {
	t.Helper()
	count := 0
	for _, sub := range []string{"bin", "lib"} {
		dir := filepath.Join(base, sub)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			path := filepath.Join(dir, e.Name())
			needsFix, err := checkELFFile(path, pageSize)
			if err != nil {
				continue
			}
			if needsFix {
				count++
			}
		}
	}
	return count
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)

		if info.IsDir() {
			return os.MkdirAll(target, info.Mode())
		}

		// Handle symlinks.
		if info.Mode()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode())
	})
}
