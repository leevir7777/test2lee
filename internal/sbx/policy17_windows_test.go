//go:build windows

package sbx

import (
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestUpdate17RespectsWindowsPolicy(t *testing.T) {
	shell, err := systemWindowsPowerShell()
	if err != nil || !filepath.IsAbs(shell) {
		t.Fatal("missing system directory", err)
	}
	for _, name := range []string{"apply-update.ps1", "rollback.ps1"} {
		file := filepath.Join(t.TempDir(), "Lee sandbox 中文", name)
		cmd, e := updateScriptCommand(file)
		if e != nil {
			t.Fatal(e)
		}
		if cmd.SysProcAttr != nil || cmd.Dir != filepath.Dir(file) || !slices.Equal(cmd.Args, []string{shell, "-NoProfile", "-File", file}) {
			t.Fatal("unexpected installer invocation")
		}
	}
	if _, e := updateScriptCommand("other.ps1"); e == nil {
		t.Fatal("unexpected script allowed")
	}
	if wslInstallArgs != "--install --no-distribution" {
		t.Fatal("unexpected WSL arguments")
	}
}

func TestGuest17TransportFrame(t *testing.T) {
	raw := "line 1\n@@WRONG@@\n RC=0 ERR=timeout\n__LEE_BODY_END__"
	data := "@@AUTH@@\n405 BODY_HEX=" + hex.EncodeToString([]byte(raw)) + " RC=0 ERR= LEE_ATTEMPTS=2\n"
	sections := parseSectionOutput(data)
	code, rc, diagnostic, body := parseCurlProbeBody(sections["AUTH"])
	n, msg := guestProbeAttempts(diagnostic)
	if n != 2 || msg != "" || body != raw || code != "405" || rc != "0" || sections["WRONG"] != "" {
		t.Fatal("malformed transport metadata")
	}
	for _, frame := range []string{"200 BODY_HEX=ab", "200 BODY_HEX=xyz RC=0", "200 BODY_HEX=aa RC=", "200 BODY_HEX=" + strings.Repeat("00", 8193) + " RC=0"} {
		_, rc, _, _ := parseCurlProbeBody(frame)
		if rc != "125" {
			t.Fatalf("accepted invalid transport metadata %q", rc)
		}
	}
}
