package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestClaudeEntry52Routing(t *testing.T) {
	for _, args := range [][]string{
		{"envs"}, {"envs", "--json"}, {"status"}, {"doctor", "--json"},
		{"recover"}, {"recover", "--repair-active"}, {"rebuild", "Lab One"},
		{"completion", "powershell"}, {"__complete", "targets", "Lab"},
		{"__complete", "ids", "sbx_"}, {"help"},
	} {
		got, err := claudeSandboxArgs(args)
		if err != nil || !slices.Equal(got, args) {
			t.Errorf("unexpected dispatch %q => %q (%v)", args, got, err)
		}
	}
	for _, help := range []string{"-h", "--help"} {
		got, err := claudeSandboxArgs([]string{help})
		if err != nil || !slices.Equal(got, []string{"help"}) {
			t.Fatalf("missing help alias %q", help)
		}
	}
	for _, name := range strings.Fields(claudeSandboxCommands) {
		got, err := claudeSandboxArgs([]string{"--env", name, "--no-start", "--", "help", "status"})
		o, parseErr := parseWorkspaceOptions(got)
		if err != nil || parseErr != nil || o.kind != "claude" || o.target != name || !o.noStart || !slices.Equal(o.arguments, []string{"help", "status"}) {
			t.Errorf("explicit target collision: %q", name)
		}
		direct, err := parseWorkspaceOptions([]string{"claude", name})
		if err != nil || direct.target != name || direct.kind != "claude" {
			t.Fatalf("main CLI lost %q", name)
		}
	}
	for _, args := range [][]string{nil, {"Lab One"}, {"--id=sbx_01", "-C", "/workspace"}, {"stop"}, {"delete"}, {"task-worker"}, {"serve"}, {"--", "recover"}} {
		got, err := claudeSandboxArgs(args)
		if err != nil || !slices.Equal(got, append([]string{"claude"}, args...)) {
			t.Fatalf("non-command %q escaped the Claude launcher", args)
		}
	}
}

func TestClaudeEntry52ReadOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "never-created")
	t.Setenv("LEE_SANDBOX_LOCAL", filepath.Join(root, "local"))
	t.Setenv("LEE_SANDBOX_ROAMING", filepath.Join(root, "roaming"))
	t.Setenv("LEE_SANDBOX_HOST_SSH", filepath.Join(root, "ssh"))
	t.Setenv("LEE_SANDBOX_CANDIDATE", "")
	t.Setenv("LEE_SANDBOX_STATE_DB", "")
	t.Setenv("LEE_SANDBOX_DB_PATH", "")
	for _, args := range [][]string{{"__complete", "ids"}, {"__complete", "targets", "中"}, {"__complete", "dirs", "/workspace"}} {
		if err := run(append([]string{"--claude-sandbox"}, args...)); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"rebuild"}, {"rebuild", " "}, {"rebuild", "--help"}, {"rebuild", "--id"},
		{"rebuild", "--no-start"}, {"rebuild", "box", "extra"}, {"recover", "box"},
		{"recover", "--repair-active", "extra"}, {"envs", "invalid"}, {"doctor", "--env", "box"},
	} {
		if err := run(append([]string{"--claude-sandbox"}, args...)); err == nil {
			t.Errorf("accepted malformed command %q", args)
		}
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only or rejected commands touched state")
	}
}

func TestClaudeEntry52Scripts(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "claude-sandbox.cmd"))
	if err != nil || strings.ReplaceAll(string(script), "\r\n", "\n") != "@echo off\nsetlocal DisableDelayedExpansion\n\"%~dp0sandbox.exe\" --claude-sandbox %*\n" {
		t.Fatalf("unexpected Claude CLI wrapper: %v", err)
	}
	for _, shell := range []string{"powershell", "bash", "zsh"} {
		rendered := renderedCompletion(t, shell)
		if strings.Contains(rendered, "@CLAUDE_") || !strings.Contains(rendered, claudeSandboxCommands+" "+claudeSandboxOptions) {
			t.Errorf("%s missing the dedicated alias vocabulary", shell)
		}
		if shell == "powershell" && (!strings.Contains(rendered, "if (!$items.Count) { return $noMatch }") || !strings.Contains(rendered, "if ($claudeEntry)")) {
			t.Error("missing PowerShell alias or empty result guard")
		}
	}
}
