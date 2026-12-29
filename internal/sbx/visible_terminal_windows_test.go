//go:build windows

package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

const (
	fakeWT  = "C:\\App Tools\\wt.exe"
	fakeSSH = "C:\\Program Files\\OpenSSH\\ssh.exe"
	fakeWSL = "C:\\Windows\\System32\\wsl.exe"
	fakePS  = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
)

func checkVisibleProcess(t *testing.T, p visibleProcess, title string, argv []string, flags uint32) {
	t.Helper()
	got, err := windows.DecomposeCommandLine(p.command)
	if err != nil || !slices.Equal(got, argv) || p.file != argv[0] {
		t.Fatalf("process %q argv=%q want=%q err=%v", p.file, got, argv, err)
	}
	s := p.startup
	if p.flags != flags || s.Cb == 0 || s.Flags != 0 || s.StdInput != 0 || s.StdOutput != 0 || s.StdErr != 0 {
		t.Fatalf("console handles or flags overridden: flags=%x startup=%+v", p.flags, s)
	}
	if flags == windows.CREATE_NEW_CONSOLE && (s.Title == nil || windows.UTF16PtrToString(s.Title) != title) {
		t.Fatal("missing visible console title")
	}
}

func TestVisibleTerminalSystemSSHOnly(t *testing.T) {
	for _, s := range []string{"C:\\test\\ssh.exe", "\\\\network\\share\\ssh.exe", "ssh.cmd"} {
		if _, err := visibleTerminalTool(s); err == nil {
			t.Fatalf("accepted unexpected SSH program %q", s)
		}
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(system, "OpenSSH", "ssh.exe")
	got, err := visibleTerminalTool(want)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Stat(want); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal(err)
		}
		return
	}
	if err != nil || got != want {
		t.Fatalf("absolute system SSH path rejected: %q %v", got, err)
	}
}

func TestVisibleTerminalWTAndConsoleFallback(t *testing.T) {
	title := "SSH lee-测试-root"
	args := []string{"-F", "C:\\example dir\\test.conf", "-o", "BatchMode=yes", "lee-test-root"}
	for _, failWT := range []bool{false, true} {
		calls := 0
		err := openVisibleTerminal(title, fakeSSH, args, fakeWT, func(p visibleProcess) error {
			calls++
			if calls == 1 {
				checkVisibleProcess(t, p, title, append([]string{fakeWT, "new-tab", "--title", title, "--suppressApplicationTitle", "--", fakeSSH}, args...), 0)
				if failWT {
					return errors.New("test: WT unavailable")
				}
			} else {
				checkVisibleProcess(t, p, title, append([]string{fakeSSH}, args...), windows.CREATE_NEW_CONSOLE)
			}
			return nil
		})
		if err != nil || (!failWT && calls != 1) || (failWT && calls != 2) {
			t.Fatalf("incorrect fallback sequence: calls=%d err=%v", calls, err)
		}
	}
}

func TestVisibleTerminalLiteralArguments(t *testing.T) {
	_, claude := claudeTerminalLaunch(&Sandbox{ID: "lee-test", Locale: "zh-CN"}, "/workspace/O'Brien 文档; 进度 50%")
	for _, tc := range []struct {
		title, tool, wt string
		args            []string
	}{
		{"SSH test", fakeSSH, "", []string{"-F", "config path\\", "test"}},
		{"SSH test", fakeSSH, fakeWT, []string{"-F", "C:\\test;new-tab\\example config", "test"}},
		{"WSL; new-tab", fakeWSL, fakeWT, []string{"-d", "lee-test", "--cd", "/workspace/test dir"}},
		{"WSL", fakeWSL, fakeWT, []string{"--cd", "/workspace/100% complete"}},
		{"WSL", fakeWSL, fakeWT, []string{"--cd", "/workspace/it's $a; \"title\"", ""}},
		{"Claude", fakeWSL, fakeWT, claude},
	} {
		calls := 0
		err := openVisibleTerminal(tc.title, tc.tool, tc.args, tc.wt, func(p visibleProcess) error {
			calls++
			checkVisibleProcess(t, p, tc.title, append([]string{tc.tool}, tc.args...), windows.CREATE_NEW_CONSOLE)
			return nil
		})
		if err != nil || calls != 1 {
			t.Fatalf("%q: calls=%d err=%v", tc.title, calls, err)
		}
	}
}

func TestVisibleTerminalRejectsInvalidInput(t *testing.T) {
	if _, err := visibleTerminalTool("powershell.exe"); err == nil {
		t.Fatal("PowerShell must not be a CLI launch target")
	}
	for _, tc := range []struct {
		title, tool string
		args        []string
	}{
		{"SSH", "ssh.exe", nil},
		{"SSH", "C:\\test\\ssh.cmd", nil},
		{"SSH", "C:\\test\\cmd.exe", nil},
		{"SSH", "\\\\server\\share\\ssh.exe", nil},
		{"SSH\x00", fakeSSH, nil},
		{"WSL", fakeWSL, []string{"--cd", "/workspace/\nnew"}},
		{"WSL", fakeWSL, []string{"--cd", "/workspace/\x00test"}},
		{"Claude", fakePS, []string{"-Command", "test"}},
		{"Claude", fakePS, []string{"-NoExit", "-NoProfile", "-Command", "wsl.exe"}},
	} {
		err := openVisibleTerminal(tc.title, tc.tool, tc.args, fakeWT, func(visibleProcess) error {
			t.Fatalf("unsafe input reached launcher: %q %q", tc.title, tc.tool)
			return nil
		})
		if err == nil {
			t.Fatal("expected validation error")
		}
	}
	sentinel := errors.New("test: console unavailable")
	err := openVisibleTerminal("SSH", fakeSSH, []string{"test"}, "", func(visibleProcess) error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatalf("startup failure suppressed: %v", err)
	}
}
