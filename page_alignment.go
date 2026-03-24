package embeddedpostgres

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// checkAndFixELFPageAlignment walks the bin/ and lib/ directories
// under binariesPath, finds ELF files whose PT_LOAD segments declare
// an alignment larger than the running system's page size, and patches
// the p_align field to match the system page size. This is needed on
// ARM64 systems where the bundled PostgreSQL binaries were built for
// 64KB-page systems but the host kernel uses 4KB (or 16KB) pages.
//
// The patch is safe because the ELF congruence condition
// (p_vaddr − p_offset) mod new_align == 0 is verified before writing.
func checkAndFixELFPageAlignment(binariesPath string) error {
	if runtime.GOOS != "linux" {
		return nil
	}

	systemPageSize := os.Getpagesize()

	dirs := []string{
		filepath.Join(binariesPath, "bin"),
		filepath.Join(binariesPath, "lib"),
	}

	var needFix []string

	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}

		err = filepath.Walk(dir, func(path string, fi os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if !fi.Mode().IsRegular() {
				return nil
			}

			fix, checkErr := checkELFFile(path, systemPageSize)
			if checkErr != nil {
				return nil
			}
			if fix {
				needFix = append(needFix, path)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("walking %s: %w", dir, err)
		}
	}

	if len(needFix) == 0 {
		return nil
	}

	return fixELFPageAlignment(needFix, systemPageSize)
}

// checkELFFile reports whether the file at path is an ELF binary with
// at least one PT_LOAD segment whose declared p_align is strictly
// larger than systemPageSize. Such binaries may be rejected by the
// dynamic linker on systems with a smaller page size.
// Non-ELF files return (false, nil).
func checkELFFile(path string, systemPageSize int) (needsFix bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	var magic [4]byte
	if _, err := f.Read(magic[:]); err != nil {
		return false, err
	}
	if magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F' {
		return false, nil
	}

	ef, err := elf.Open(path)
	if err != nil {
		return false, err
	}
	defer ef.Close()

	pageSize := uint64(systemPageSize)
	for _, prog := range ef.Progs {
		if prog.Type != elf.PT_LOAD {
			continue
		}
		if prog.Align > pageSize {
			return true, nil
		}
	}

	return false, nil
}

// fixELFPageAlignment patches the p_align field of PT_LOAD segments
// in the listed ELF files so they are compatible with systemPageSize.
//
// For each PT_LOAD segment whose p_align exceeds the system page size,
// the p_align value is overwritten directly in the ELF program header
// table on disk. This is safe because:
//   - The congruence condition (p_vaddr − p_offset) mod p_align == 0
//     is verified for the new alignment before any write.
//   - Reducing p_align does not move data in the file; the kernel and
//     dynamic linker compute mmap offsets from p_offset and the system
//     page size, both of which remain unchanged.
func fixELFPageAlignment(files []string, systemPageSize int) error {
	var failed []string

	for _, path := range files {
		if err := patchELFAlignment(path, uint64(systemPageSize)); err != nil {
			failed = append(failed, fmt.Sprintf("  - %s: %v", path, err))
		}
	}

	if len(failed) > 0 {
		return fmt.Errorf(
			"embedded-postgres: failed to fix ELF page alignment for %d file(s):\n%s\n\n"+
				"This commonly occurs on ARM64 systems with 4KB pages when the "+
				"pre-built PostgreSQL binaries were compiled for 64KB-page systems.\n"+
				"Consider using a system-installed PostgreSQL instead of the embedded one.",
			len(failed), strings.Join(failed, "\n"))
	}

	return nil
}

// patchELFAlignment opens an ELF file for writing and overwrites the
// p_align field of every PT_LOAD program header whose alignment
// exceeds targetAlign with targetAlign.
func patchELFAlignment(path string, targetAlign uint64) error {
	ef, err := elf.Open(path)
	if err != nil {
		return err
	}

	class := ef.Class
	data := ef.Data
	progs := make([]elf.Prog, len(ef.Progs))
	for i, p := range ef.Progs {
		progs[i] = *p
	}
	ef.Close()

	var bo binary.ByteOrder
	switch data {
	case elf.ELFDATA2LSB:
		bo = binary.LittleEndian
	case elf.ELFDATA2MSB:
		bo = binary.BigEndian
	default:
		return fmt.Errorf("unknown ELF data encoding: %v", data)
	}

	// Read raw ELF header to get e_phoff and e_phentsize.
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var ePhoff uint64
	var ePhentsize uint16

	switch class {
	case elf.ELFCLASS64:
		ePhoff = bo.Uint64(raw[32:40])
		ePhentsize = bo.Uint16(raw[54:56])
	case elf.ELFCLASS32:
		ePhoff = uint64(bo.Uint32(raw[28:32]))
		ePhentsize = bo.Uint16(raw[42:44])
	default:
		return fmt.Errorf("unknown ELF class: %v", class)
	}

	modified := false

	for i, prog := range progs {
		if prog.Type != elf.PT_LOAD {
			continue
		}
		if prog.Align <= targetAlign {
			continue
		}

		// Safety: verify congruence condition holds for the new alignment.
		if targetAlign > 0 && (prog.Vaddr-prog.Off)%targetAlign != 0 {
			return fmt.Errorf(
				"cannot safely change p_align for LOAD segment %d: "+
					"congruence (vaddr 0x%x - offset 0x%x) %% 0x%x != 0",
				i, prog.Vaddr, prog.Off, targetAlign)
		}

		entryOff := int64(ePhoff) + int64(i)*int64(ePhentsize)

		switch class {
		case elf.ELFCLASS64:
			// Elf64_Phdr layout: p_align is at byte 48 within the entry.
			bo.PutUint64(raw[entryOff+48:entryOff+56], targetAlign)
		case elf.ELFCLASS32:
			// Elf32_Phdr layout: p_align is at byte 28 within the entry.
			bo.PutUint32(raw[entryOff+28:entryOff+32], uint32(targetAlign))
		}

		modified = true
	}

	if !modified {
		return nil
	}

	// Preserve original file permissions.
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}

	return os.WriteFile(path, raw, fi.Mode())
}
