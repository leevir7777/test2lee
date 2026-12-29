//go:build windows

package sbx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"golang.org/x/sys/windows"
)

// A self-contained child proves the actual Windows startup flags without
// opening a shell, calling ssh, or starting any WSL distribution.
func TestBackground40NativeConsole(t *testing.T) {
	if os.Getenv("LEE_TEST_CONSOLE40_CHILD") == "1" {
		w := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow")
		if err := w.Find(); err != nil {
			os.Exit(9)
		}
		h, _, _ := w.Call()
		if h != 0 {
			os.Exit(10)
		}
		fmt.Fprint(os.Stdout, "stdout-ok")
		fmt.Fprint(os.Stderr, "stderr-ok")
		os.Exit(17)
	}
	probe := loginProbeCommand(t.Context(), "ssh.exe", []string{"-o", "BatchMode=yes"}, "fixture")
	if !slices.Equal(probe.Args, []string{"ssh.exe", "-o", "BatchMode=yes", "-T", "fixture", "id -un"}) {
		t.Fatal("probe no longer non-interactive")
	}
	if probe.SysProcAttr == nil || probe.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Fatal("SSH check would allocate a console")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestBackground40NativeConsole$")
	cmd.Dir = t.TempDir()
	cmd.SysProcAttr = probe.SysProcAttr
	cmd.Env = append(os.Environ(), "LEE_TEST_CONSOLE40_CHILD=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 17 || stdout.String() != "stdout-ok" || stderr.String() != "stderr-ok" {
		t.Fatalf("child console or pipe failure: %v", err)
	}
	t.Log("GetConsoleWindow=0, stdout and stderr independent, exit code 17 propagated")
}

func TestBackground40WSLCommands(t *testing.T) {
	root := t.TempDir()
	t.Setenv("SystemRoot", root)
	fake := filepath.Join(root, "System32", "wsl.exe")
	if err := os.Mkdir(filepath.Dir(fake), 0700); err != nil {
		t.Fatal(err)
	}
	// Only construct these commands. Never execute a placeholder.
	if err := os.WriteFile(fake, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, arg := range []string{"--version", "--status", "--list"} {
		cmd, err := wsl2.NewCommandContext(t.Context(), arg)
		if err != nil || cmd.Path != fake || cmd.SysProcAttr == nil || cmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
			t.Fatalf("%s must use trusted path and no console", arg)
		}
	}
	interactive, err := wsl2.StdioCommand("--help")
	if err != nil || interactive.SysProcAttr != nil {
		t.Fatal("interactive console was modified")
	}
}

func TestBackground40ReadOnlyHost(t *testing.T) {
	if os.Getenv("LEE_TEST_PROBES40") != "1" {
		t.Skip("explicit Windows observation only")
	}
	// Limit execution to version, status and read-only probes. A distribution
	// name must never be provided and no guest command is issued.
	sys, err := windows.GetSystemDirectory()
	if err != nil || !strings.EqualFold(filepath.Join(os.Getenv("SystemRoot"), "System32"), sys) {
		t.Fatal("unexpected system directory")
	}
	if !machineKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion`) {
		t.Fatal("cannot read system key")
	}
	_ = systemRebootPending()
	if _, err := readStartupEntry(); err != nil {
		t.Fatal("unable to read startup state")
	}
	d := DetectWSL()
	if !d.Installed || d.Unknown || d.Version == "" || !wslStatusOK() {
		t.Fatal("version/status not ready")
	}
	t.Logf("trusted WSL %s version and status passed, native read checks passed, no registry writes", d.Version)
}
