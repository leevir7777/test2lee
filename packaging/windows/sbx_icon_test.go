package windows

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLeeInstallerBrand(t *testing.T) {
	read := func(p string) []byte {
		t.Helper()
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	script := string(read("Sbx.nsi"))
	for _, token := range []string{`!define LEE_ICON "LeeSandbox.ico"`, `!define MUI_ICON "${LEE_ICON}"`, `!define MUI_UNICON "${LEE_ICON}"`, "LeeWizardIcon Welcome", "LeeWizardIcon Finish"} {
		if !strings.Contains(script, token) {
			t.Fatal("missing Lee artwork", token)
		}
	}
	ico := read("LeeSandbox.ico")
	frames := int(binary.LittleEndian.Uint16(ico[4:6]))
	targets := [][]byte{read("../../cmd/leesandbox/lee_windows_amd64.syso")}
	if compiler := os.Getenv("LEE_TEST_NSIS_COMPILER"); compiler != "" {
		// Optional compile-only verification using inert files. Never run setup.
		base := t.TempDir()
		if err := os.Mkdir(filepath.Join(base, "runtime-assets"), 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"LeeSandbox.exe", "sandbox.exe", "sandbox.cmd", "claude-sandbox.cmd", "LICENSE.txt", "build-info.json", "update-manifest.json", "runtime-assets/guestd-linux-amd64", "runtime-assets/manifest.json", "runtime-assets/sbx-guestd.service", "runtime-assets/sing-box-windows-amd64.exe", "runtime-assets/mihomo-windows-amd64.exe", "runtime-assets/xray-windows-amd64.exe"} {
			if err := os.WriteFile(filepath.Join(base, name), []byte("inert fixture "+name), 0600); err != nil {
				t.Fatal(err)
			}
		}
		out := filepath.Join(base, "wizard-test.exe")
		cmd := exec.Command(compiler, "/WX", "/V2", "/DAPP_DIR="+base, "/DVERSION=0.5.0", "/DVERSION_NUMERIC=0.5.0.0", "/DOUTPUT_FILE="+out, "Sbx.nsi")
		if raw, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
		targets = append(targets, read(out))
	}
	if frames < 2 {
		t.Fatal("missing multi-size icon")
	}
	for i := 0; i < frames; i++ {
		item := ico[6+i*16:]
		length, off := binary.LittleEndian.Uint32(item[8:]), binary.LittleEndian.Uint32(item[12:])
		for _, target := range targets {
			if !bytes.Contains(target, ico[off:off+length]) {
				t.Fatal("icon frame absent", i)
			}
		}
	}
}
