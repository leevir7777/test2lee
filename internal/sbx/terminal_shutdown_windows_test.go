//go:build windows

package sbx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestTerminalShutdownLegacy64(t *testing.T) {
	p := Paths{Roaming: t.TempDir()}
	sb := NewSandbox("terminal")
	_, claude := claudeTerminalLaunch(sb, "/workspace")
	shell := []string{"-d", sb.DistroName(), "-u", WorkspaceUser, "--cd", "/workspace", "--exec", "/usr/bin/env", "LEE_LOCAL_TERMINAL=1", "/bin/bash", "-il"}
	ssh := append(terminalAuthArgs(SSHAccessConfig{Config: filepath.Join(p.SSHAccessDir(), sb.ID, "config")}), "-tt", sb.SSHAlias(), "exec \"$SHELL\" -il")
	for _, a := range [][]string{shell, terminalHostArgs("cmd", "wsl.exe", shell), slices.Insert(shell, 9, "LEE_PROXY_UNVERIFIED=1"), claude, ssh} {
		exe := "wsl.exe"
		if a[0] == "-F" {
			exe = "ssh.exe"
		}
		if !legacyTerminalArgs(p, sb.ID, exe, a) || legacyTerminalArgs(p, sb.ID+"x", exe, a) || legacyTerminalArgs(p, sb.ID, exe, append(slices.Clone(a), "extra")) {
			t.Fatal("incorrect terminal owner", exe, len(a))
		}
	}
}

func TestTerminalShutdownRegistration64(t *testing.T) {
	p := Paths{Local: t.TempDir(), Roaming: t.TempDir()}
	scope := terminalScope(p, "a")
	r, err := registerTerminal(scope)
	if err != nil {
		t.Fatal(err)
	}
	status := &exec.ExitError{}
	if r.result(status) == nil {
		t.Fatal("unexpected exit was suppressed")
	}
	for _, foreign := range []string{terminalScope(p, "b"), terminalScope(Paths{Local: p.Local, Roaming: t.TempDir()}, "a")} {
		if h, e := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, terminalEvent(foreign, os.Getpid())); e == nil {
			windows.CloseHandle(h)
			t.Fatal("shared event")
		}
	}
	if err := windows.SetEvent(r.stop); err != nil || r.result(status) != nil || r.result(context.Canceled) == nil {
		t.Fatal("unexpected shutdown status")
	}
	r.close()
	r, err = registerTerminal(scope)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if r.result(status) == nil {
		t.Fatal("stale stop leaked into reopen")
	}
}

// Opt-in process fixture. Both images are private copies of this test binary.
// The "client" blocks until the test emulates guest disconnect, then exits
// nonzero. It never runs WSL, launches a distribution or connects to SSH.
func init() {
	scope := os.Getenv("LEE_TEST_TERMINAL64_SCOPE")
	if !validTerminalTicket(scope) || len(os.Args) != 3 || !validTerminalTicket(os.Args[2]) {
		return
	}
	self, _ := os.Executable()
	dir := filepath.Dir(self)
	file := filepath.Join(dir, os.Args[2])
	if filepath.Base(self) == "wsl.exe" && os.Args[1] == "fixture-client" {
		if os.WriteFile(file+".ready", nil, 0600) != nil {
			os.Exit(3)
		}
		for i := 0; i < 600; i++ {
			if _, err := os.Stat(file + ".disconnect"); err == nil {
				os.Exit(17)
			}
			time.Sleep(50 * time.Millisecond)
		}
		os.Exit(4)
	}
	if filepath.Base(self) != "sandbox.exe" || os.Args[1] != "__lee-terminal" {
		return
	}
	r, err := registerTerminal(scope)
	if err != nil {
		os.Exit(5)
	}
	cmd := exec.Command(filepath.Join(dir, "wsl.exe"), "fixture-client", os.Args[2])
	if r.result(cmd.Run()) != nil {
		os.Exit(6)
	}
	r.close()
	if os.WriteFile(file+".ok", nil, 0600) != nil {
		os.Exit(7)
	}
	os.Exit(0)
}

func TestTerminalShutdownLive64(t *testing.T) {
	if os.Getenv("LEE_QA_TERMINAL64_LIVE") != "1" {
		t.Skip("opens disposable visible console windows")
	}
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sandbox.exe", "wsl.exe"} {
		if err = os.WriteFile(filepath.Join(dir, name), data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := &Service{Paths: Paths{Local: dir, Roaming: t.TempDir()}}
	hosts := []string{"cmd", "powershell"}
	if windowsTerminalPath() != "" {
		hosts = append(hosts, "wt")
	}
	for _, mode := range hosts {
		t.Run(mode, func(t *testing.T) {
			id := NewID()
			ticket := randomHex(32)
			file := filepath.Join(dir, ticket)
			t.Setenv("LEE_TEST_TERMINAL64_SCOPE", terminalScope(s.Paths, id))
			if err := startTerminalHost(mode, "Lee disposable terminal QA", filepath.Join(dir, "sandbox.exe"), ticket, startVisibleProcess); err != nil {
				t.Fatal(err)
			}
			defer os.WriteFile(file+".disconnect", nil, 0600)
			deadline := time.Now().Add(12 * time.Second)
			for !pathExists(file + ".ready") {
				if time.Now().After(deadline) {
					t.Fatal("client not ready")
				}
				time.Sleep(60 * time.Millisecond)
			}
			if err := s.closeSandboxTerminals(t.Context(), "other"); err != nil {
				t.Fatal(err)
			}
			if err := s.verifySandboxTerminalsClosed(t.Context(), "other"); err != nil {
				t.Fatal(err)
			}
			if err := s.closeSandboxTerminals(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			v, ok := pendingTerminalGroups.Load(terminalScope(s.Paths, id))
			want := 3
			if mode == "wt" {
				want = 2
			}
			if !ok || len(v.(terminalGroup)) != want {
				t.Fatal("worker, host and client tracking mismatch", v)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 140*time.Millisecond)
			defer cancel()
			if err := s.verifySandboxTerminalsClosed(ctx, id); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("reported completion before client exited", err)
			}
			if err := os.WriteFile(file+".disconnect", nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := s.verifySandboxTerminalsClosed(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			if !pathExists(file + ".ok") {
				t.Fatal("disconnect returned failure to console host")
			}
		})
	}
}
