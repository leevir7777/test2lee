//go:build windows

package sbx

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// Validate the actual Windows argument vector. No terminal or shell is started.
func TestClaudeTerminal57WindowsCommand(t *testing.T) {
	for _, tc := range []struct {
		cwd string
		wt  bool
	}{
		{"/workspace/Claude 工作区 O'Brien", true},
		{"/workspace/’emoji 🌎", true},
		{"/workspace/路径; new-tab", false},
		{"/workspace/100% \"quoted\" $name", false},
	} {
		sb := &Sandbox{ID: "sbx_cli57", Locale: "en-US"}
		exe, args := claudeTerminalLaunch(sb, tc.cwd)
		if exe != "wsl.exe" {
			t.Fatal("unexpected program", exe)
		}
		called := false
		err := openVisibleTerminal("Claude", fakeWSL, args, fakeWT, func(p visibleProcess) error {
			called = true
			if tc.wt {
				checkVisibleProcess(t, p, "Claude", append([]string{fakeWT, "new-tab", "--title", "Claude", "--suppressApplicationTitle", "--", fakeWSL}, args...), 0)
			} else {
				checkVisibleProcess(t, p, "Claude", append([]string{fakeWSL}, args...), windows.CREATE_NEW_CONSOLE)
			}
			return nil
		})
		if !called || err != nil {
			t.Fatal("expected exactly one visible launcher", err)
		}
	}
}

func TestClaudeTerminal57Refusal(t *testing.T) {
	s, sb, _ := restartFixture52(t, StatusRunning)
	restartMust52(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox))
	guestCalls := 0
	s.runtime = &Runtime{Paths: s.Paths,
		runningContextFn: func(context.Context, string) (bool, error) { guestCalls++; return true, nil },
		scriptFn:         func(*Sandbox, string) (string, error) { guestCalls++; return "", nil },
		guestContextFn: func(context.Context, *Sandbox, string, string) (string, error) {
			t.Fatal("must not enter the guest to publish credentials")
			return "", ErrInvalid
		},
	}
	release, err := s.acquireSandboxOpLock(sb.ID, "held-fixture", "")
	restartMust52(t, err)
	const cwd = "/workspace/测试 '目录'"
	err = s.OpenClaudeCodeTerminalAt(t.Context(), sb.Name, cwd, nil)
	restartMust52(t, release())
	if !errors.Is(err, ErrSandboxOpBusy) || guestCalls != 0 || s.ClaudeLaunchStatus(sb.ID) != nil {
		t.Fatal("busy sandbox changed during launch", err)
	}
	err = s.OpenClaudeCodeTerminalAt(t.Context(), sb.ID, cwd, nil)
	rec := s.ClaudeLaunchStatus(sb.ID)
	if !errors.Is(err, ErrProxyIdentityUnknown) || rec == nil || rec.TerminalOpened || rec.ProjectCwd != cwd || rec.ProxyState != "proxy_unverified" {
		t.Fatal("unowned proxy did not fail before launch", err)
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "after-refusal", "")
	restartMust52(t, err)
	restartMust52(t, unlock())
}

// Synthetic PID records never grant ownership. Every mismatch below must
// reject locally, before calling the controller or opening a terminal.
func TestClaudeTerminal57ChangedRoute(t *testing.T) {
	s, sb, ports := restartFixture52(t, StatusRunning)
	restartMust52(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox))
	dir := s.Paths.BrowserDir(sb.ID)
	write := func(path, role string, stamp int64) {
		t.Helper()
		restartMust52(t, writeProxyPIDRecordAtomic(path, &ProxyPIDRecord{PID: 92345, SandboxID: sb.ID, Generation: proxyGeneration(sb), Role: role, ProcessCreatedAtMS: stamp}))
	}
	relay := filepath.Join(dir, "host-xray-1.pid")
	write(proxyPIDPath(dir), proxyRoleSingbox, 51)
	write(relay, proxyRoleXray, 52)
	route, err := s.readClaudeTerminalRoute(t.Context(), sb, ports)
	restartMust52(t, err)
	check := func(name string) {
		t.Helper()
		if e := s.confirmClaudeTerminalRoute(t.Context(), sb, ports, route); !errors.Is(e, ErrLineRevisionConflict) {
			t.Fatal(name, e)
		}
	}
	write(relay, proxyRoleXray, 53)
	check("relay replaced")
	write(relay, proxyRoleXray, 52)
	write(proxyPIDPath(dir), proxyRoleSingbox, 54)
	check("controller replaced")
	write(proxyPIDPath(dir), proxyRoleSingbox, 51)
	restartMust52(t, s.Store.SetLineMode(sb.ID, LineModeManual))
	check("route revision changed")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e := s.confirmClaudeTerminalRoute(ctx, sb, ports, route); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
