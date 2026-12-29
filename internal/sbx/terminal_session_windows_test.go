//go:build windows

package sbx

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func TestTerminalSessionMode61(t *testing.T) {
	s := newFeatureService(t)
	first := newFeatureSandbox(t, s, "")
	next := *first
	next.ID, next.Name = NewID(), "另一个沙箱"
	if err := s.Store.CreateSandbox(&next); err != nil {
		t.Fatal(err)
	}
	a, b := first.ID, next.ID
	check := func(a, want string) {
		t.Helper()
		if mode, err := s.terminalHost(a); err != nil || mode != want {
			t.Fatal(mode, want, err)
		}
	}
	check(a, "auto")
	if err := s.setTerminalHost(a, "cmd"); err != nil {
		t.Fatal(err)
	}
	if err := s.setTerminalHost(b, "powershell"); err != nil {
		t.Fatal(err)
	}
	if s.setTerminalHost(a, "cmd /c echo untrusted") == nil {
		t.Fatal("accepted command")
	}
	check(a, "cmd")
	check(b, "powershell")
	if !slices.Equal(terminalHostOrder("auto", true), []string{"wt", "powershell", "cmd"}) || !slices.Equal(terminalHostOrder("auto", false), []string{"powershell", "cmd"}) || terminalHostOrder("powershell", true)[0] != "powershell" || terminalHostOrder("cmd", true)[0] != "cmd" {
		t.Fatal("fallback selection")
	}
}

func TestTerminalSessionNoUserShellSource61(t *testing.T) {
	worker := "C:\\tools\\%test% & O'Brien; new-tab\\sandbox.exe"
	title := "Lee Sandbox · 甲 & 乙"
	ticket := randomHex(32)
	for _, host := range []string{"powershell", "cmd"} {
		called := false
		err := startTerminalHost(host, title, worker, ticket, func(p visibleProcess) error {
			called = true
			if p.dir != filepath.Dir(worker) || p.flags != windows.CREATE_NEW_CONSOLE || p.startup.Flags != 0 || windows.UTF16PtrToString(p.startup.Title) != title || strings.ContainsAny(p.command, "&%") && host == "cmd" || strings.Contains(p.command, "O'Brien") || strings.Contains(p.command, title) || strings.Contains(strings.ToLower(p.command), "hidden") || !strings.Contains(p.command, "__lee-terminal "+ticket) {
				t.Fatal(p)
			}
			return nil
		})
		if !called || err != nil {
			t.Fatal(host, err)
		}
	}
	for _, bad := range []string{"", "../", strings.Repeat("x", 64), "cmd & echo"} {
		if err := RunTerminalSession(bad); err == nil {
			t.Fatal("accepted invalid ticket")
		}
	}
}

func TestTerminalSessionPipe61(t *testing.T) {
	ticket := randomHex(32)
	listener, err := listenTerminal(ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	self, _ := os.Executable()
	done := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			defer c.Close()
			if terminalPeer(c, true, self) == nil {
				t.Error("accepted test executable as packaged sandbox.exe")
			}
			e = terminalPeer(c, false, self)
		}
		done <- e
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := winio.DialPipeContext(ctx, terminalPipe(ticket))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := terminalPeer(conn, false, self); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestClassicConsolePrompt(t *testing.T) {
	login := []string{"-d", "sandbox", "-u", WorkspaceUser, "--cd", "/workspace/a&b", "--exec", "/usr/bin/env", "LEE_LOCAL_TERMINAL=1", "/bin/bash", "-il"}
	want := slices.Clone(login)
	want[8] = "LEE_LOCAL_TERMINAL=classic"
	tool, claude := claudeTerminalLaunch(NewSandbox("test"), "/workspace")
	for _, host := range []string{"cmd", "powershell"} {
		if got := terminalHostArgs(host, "wsl.exe", login); !slices.Equal(got, want) || login[8] != "LEE_LOCAL_TERMINAL=1" {
			t.Fatal(host, got)
		}
		repair := slices.Insert(slices.Clone(login), 9, "LEE_PROXY_UNVERIFIED=1")
		if got := terminalHostArgs(host, "wsl.exe", repair); !slices.Equal(got, slices.Insert(slices.Clone(want), 9, "LEE_PROXY_UNVERIFIED=1")) {
			t.Fatal("classic prompt lost during network repair")
		}
		if !slices.Equal(terminalHostArgs(host, "ssh.exe", login), login) || !slices.Equal(terminalHostArgs(host, tool, slices.Clone(claude)), claude) {
			t.Fatal("modified SSH or Claude Code launch")
		}
	}
	if !slices.Equal(terminalHostArgs("wt", "wsl.exe", slices.Clone(login)), login) {
		t.Fatal("modified WT login")
	}
	script := terminalPromptScript(NewSandbox("test"))
	if !strings.Contains(script, "lee_arrow='➜'") || !strings.Contains(script, "= classic ]; then lee_arrow='>'") || strings.Count(script, "$lee_arrow") != 2 {
		t.Fatal("both guest shells must support classic and Unicode prompts")
	}
}
