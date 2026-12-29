package sbx

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestRC7WSLTerminalLaunchSetsUTF8OutputEncoding(t *testing.T) {
	for _, tc := range []struct{ locale, full, list string }{
		{"zh-CN", "zh_CN.UTF-8", "zh_CN:zh"},
		{"en_US.UTF-8", "en_US.UTF-8", "en_US:en"},
		{"C", "C.UTF-8", "C"},
	} {
		sb := &Sandbox{ID: "sbx_terminal57", Locale: tc.locale, Timezone: "Asia/Tokyo"}
		exe, args := claudeTerminalLaunch(sb, ClaudeWorkDir)
		want := []string{"-d", sb.DistroName(), "-u", "workspace", "--cd", ClaudeWorkDir, "--exec", "/usr/bin/env", "LANG=" + tc.full, "LC_ALL=" + tc.full, "LANGUAGE=" + tc.list, "TZ=Asia/Tokyo", "/bin/bash", "-lc", "set +x && . /etc/lee-sandbox/proxy.env && exec '/workspace/.local/bin/claude' --strict-mcp-config"}
		if exe != "wsl.exe" || !slices.Equal(args, want) {
			t.Fatalf("expected direct WSL argv, got %s %q", exe, args)
		}
	}
}

func TestRC7ClaudeTerminalPreservesDirectory(t *testing.T) {
	sb := &Sandbox{ID: "sbx_terminal57", Locale: "ja-JP"}
	for _, cwd := range []string{"/workspace", "/workspace/O'Brien 开发 (old)", "/workspace/’test; %USERPROFILE% $(date) & 文档"} {
		_, args := claudeTerminalLaunch(sb, cwd)
		if args[5] != cwd || args[len(args)-1] != isolatedClaudeCommand() {
			t.Fatal("project must be a literal directory argument, never part of the login shell command")
		}
	}
}

func TestClaudeTerminal57ComponentStatus(t *testing.T) {
	for _, state := range []string{"unknown", "", "missing", "broken"} {
		reason := "版本检查超时"
		if state == "missing" || state == "broken" {
			reason = "依赖不可用"
		}
		msg := claudeTerminalComponentError(AIComponentStatus{State: state, Error: reason}).Error()
		if !strings.Contains(msg, reason) || strings.Contains(msg, "安装或修复") != (state == "missing" || state == "broken") {
			t.Fatalf("misleading %q status: %s", state, msg)
		}
	}
}

func TestClaudeTerminal57Executable(t *testing.T) {
	for _, tc := range []struct {
		out          string
		runtimeError error
	}{
		{"CLI_READY", nil},
		{"CLI_UNAVAILABLE", nil},
		{"CLI_UNAVAILABLE", context.DeadlineExceeded},
		{"CLI_READY", context.Canceled},
		{"partial", nil},
	} {
		s := &Service{runtime: &Runtime{guestContextFn: func(_ context.Context, _ *Sandbox, user, script string) (string, error) {
			if user != "workspace" || !strings.Contains(script, shQuote(ClaudeBinary)) || !strings.Contains(script, "test -x") {
				t.Fatal("unexpected binary check")
			}
			return tc.out, tc.runtimeError
		}}}
		err := s.requireClaudeTerminalBinary(t.Context(), &Sandbox{ID: "sbx_cli57"})
		if (err == nil) != (tc.runtimeError == nil && tc.out == "CLI_READY") ||
			(err != nil && strings.Contains(err.Error(), "安装或修复")) != (tc.runtimeError == nil && tc.out == "CLI_UNAVAILABLE") {
			t.Fatalf("unexpected result for %s: %v", tc.out, err)
		}
	}
}
