//go:build windows

package sbx

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestDesktopGateWorkerParent(t *testing.T) {
	if os.Getenv("LEE_GATE_CHILD") == "1" {
		// An empty ticket must get as far as the one-shot ticket check only.
		if err := RunTaskWorker(strings.NewReader("{}")); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
		return
	}
	if err := RunTaskWorker(strings.NewReader("{}")); !errors.Is(err, ErrDesktopRequired) {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestDesktopGateWorkerParent$")
	cmd.Env = append(os.Environ(), "LEE_GATE_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("same binary task child: %v %s", err, out)
	}
}

func TestDesktopGateCommand(t *testing.T) {
	const profile = "C:\\Test User\\workbench"
	const clean = "msedgewebview2.exe --user-data-dir=\"" + profile + "\\EBWebView\""
	if !safeWorkbenchCommand(clean, profile) {
		t.Fatal("normal profile refused")
	}
	if safeWorkbenchCommand(clean, profile+"-other") {
		t.Fatal("wrong profile")
	}
	for _, arg := range []string{"--remote-debugging-port=0", "--remote-debugging-pipe", "/remote-debugging-port=9433", "--auto-open-devtools-for-tabs", "--disable-web-security", "--load-extension=foo", "--type=renderer"} {
		if safeWorkbenchCommand(clean+" "+arg, profile) {
			t.Errorf("accepted %q", arg)
		}
	}
}
