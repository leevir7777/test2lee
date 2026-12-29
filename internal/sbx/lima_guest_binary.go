package sbx

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"runtime"
)

const limaARMGuest = usesLima && runtime.GOARCH == "arm64"

var errLimaARMGuest = errors.New("虚拟机服务文件不完整或架构不符，请使用 Linux arm64 版本的 guestd")

// An override or a copy from an Intel Mac can have the expected name and
// ELF magic. Check the executable image before replacing a working service.
// This checks architecture and bounds, not provenance or a digital signature.
func checkLimaARMGuest(r io.ReaderAt, size int64) error {
	var h elf.Header64
	if size < 64 || binary.Read(io.NewSectionReader(r, 0, 64), binary.LittleEndian, &h) != nil ||
		string(h.Ident[:4]) != elf.ELFMAG || h.Ident[elf.EI_CLASS] != byte(elf.ELFCLASS64) ||
		h.Ident[elf.EI_DATA] != byte(elf.ELFDATA2LSB) || h.Ident[elf.EI_VERSION] != byte(elf.EV_CURRENT) ||
		(h.Ident[elf.EI_OSABI] != byte(elf.ELFOSABI_NONE) && h.Ident[elf.EI_OSABI] != byte(elf.ELFOSABI_LINUX)) ||
		h.Version != uint32(elf.EV_CURRENT) || h.Machine != uint16(elf.EM_AARCH64) ||
		(h.Type != uint16(elf.ET_EXEC) && h.Type != uint16(elf.ET_DYN)) ||
		h.Ehsize != 64 || h.Phentsize != 56 || h.Phoff < 64 || h.Phoff > uint64(size) ||
		uint64(h.Phnum) > (uint64(size)-h.Phoff)/56 {
		return errLimaARMGuest
	}
	// Read only fixed-size program headers. Stripped binaries need no
	// section or symbol table. The entry point must be backed by file data.
	ph := io.NewSectionReader(r, int64(h.Phoff), int64(h.Phnum)*56)
	executable := false
	for range h.Phnum {
		var p elf.Prog64
		if binary.Read(ph, binary.LittleEndian, &p) != nil || p.Off > uint64(size) || p.Filesz > uint64(size)-p.Off {
			return errLimaARMGuest
		}
		if p.Type == uint32(elf.PT_LOAD) {
			if p.Memsz < p.Filesz {
				return errLimaARMGuest
			}
			if p.Flags&uint32(elf.PF_X) != 0 && h.Entry >= p.Vaddr && h.Entry-p.Vaddr < p.Filesz {
				executable = true
			}
		}
	}
	if !executable {
		return errLimaARMGuest
	}
	return nil
}

func checkLimaARMGuestFile(path string) error {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errLimaARMGuest
	}
	f, err := os.Open(path)
	if err != nil {
		return errLimaARMGuest
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return errLimaARMGuest
	}
	return checkLimaARMGuest(f, current.Size())
}
