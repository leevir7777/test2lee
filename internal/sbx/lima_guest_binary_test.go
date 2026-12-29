package sbx

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func limaGuestELF(t *testing.T, machine elf.Machine) []byte {
	t.Helper()
	h := elf.Header64{Type: uint16(elf.ET_EXEC), Machine: uint16(machine), Version: 1,
		Entry: 0x4000, Phoff: 64, Ehsize: 64, Phentsize: 56, Phnum: 1}
	copy(h.Ident[:], "\x7fELF\x02\x01\x01")
	p := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_X), Off: 120, Vaddr: h.Entry, Filesz: 4, Memsz: 4}
	var buf bytes.Buffer
	for _, value := range []any{h, p, uint32(0)} {
		if err := binary.Write(&buf, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestLimaARMGuestBinary(t *testing.T) {
	good := limaGuestELF(t, elf.EM_AARCH64)
	path := filepath.Join(t.TempDir(), "guestd-linux-arm64")
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkLimaARMGuestFile(path); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func([]byte) []byte{
		"intel":           func([]byte) []byte { return limaGuestELF(t, elf.EM_X86_64) },
		"header-only":     func(b []byte) []byte { return b[:64] },
		"truncated-load":  func(b []byte) []byte { return b[:len(b)-1] },
		"wrong-abi":       func(b []byte) []byte { b[7] = byte(elf.ELFOSABI_FREEBSD); return b },
		"wrong-endian":    func(b []byte) []byte { b[5] = 2; return b },
		"not-executable":  func(b []byte) []byte { b[68] = 0; return b },
		"wrong-entry":     func(b []byte) []byte { b[24] = 4; return b },
		"offset-overflow": func(b []byte) []byte { binary.LittleEndian.PutUint64(b[32:], ^uint64(0)); return b },
		"size-overflow":   func(b []byte) []byte { binary.LittleEndian.PutUint64(b[96:], ^uint64(0)); return b },
	} {
		bad := change(bytes.Clone(good))
		if err := checkLimaARMGuest(bytes.NewReader(bad), int64(len(bad))); !errors.Is(err, errLimaARMGuest) {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLimaARMGuestRejectIntelBeforeInstall(t *testing.T) {
	if !limaARMGuest {
		t.Skip("Apple Silicon installation path")
	}
	p := Paths{Local: t.TempDir()}
	path := filepath.Join(t.TempDir(), "guestd-linux-arm64")
	if err := os.WriteFile(path, limaGuestELF(t, elf.EM_X86_64), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySetup(p, SetupRequest{GuestAgent: path}); !errors.Is(err, errLimaARMGuest) {
		t.Fatal("manual installer accepted an Intel guest agent", err)
	}
	if _, err := os.Stat(p.GuestAgentPath()); !os.IsNotExist(err) {
		t.Fatal("invalid guest agent was installed")
	}
	t.Setenv("LEE_SANDBOX_GUESTD", path)
	r := &Runtime{Paths: p, limaService: &Service{}}
	r.guestContextFn = func(context.Context, *Sandbox, string, string) (string, error) {
		t.Fatal("invalid binary was sent to the guest")
		return "", nil
	}
	if err := r.InstallGuestAgent(NewSandbox("guest")); !errors.Is(err, errLimaARMGuest) {
		t.Fatal("wrong-architecture override reached guest installation", err)
	}
}
