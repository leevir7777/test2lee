package sbx

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestSSHPrompt34Managed(t *testing.T) {
	sb := NewSandbox("隔离环境 2")
	var got string
	r := &Runtime{guestContextFn: func(_ context.Context, current *Sandbox, user, script string) (string, error) {
		if user != "root" || current != sb {
			t.Fatal("wrong guest")
		}
		got = script
		return "", nil
	}}
	if err := r.ensureTerminalPrompt(t.Context(), sb); err != nil {
		t.Fatal(err)
	}
	fresh := renderSSHServerSetupScriptForTest(sb, 2201, true, true)
	for _, s := range []string{got, fresh} {
		for _, part := range []string{"SSH_CONNECTION", "LEE_LOCAL_TERMINAL", "LEE_SSH_WELCOME", "[ -t 1 ]", "*i*)", "容器中 · 隔离环境 2", " · root", "PROMPT_COMMAND+=(__lee_prompt)", "add-zsh-hook precmd __lee_prompt", "%F{blue}%~", "\\w", "➜", "test ! -L", "cmp -s"} {
			if !strings.Contains(s, part) {
				t.Errorf("missing prompt component %q", part)
			}
		}
	}
	for _, forbidden := range []string{sb.ID, "Isolated environment", "隔離環境", "lee_title", "lee_note", ".hushlogin", "chpasswd", "sshd_config", "systemctl", "/etc/ssh/", "authorized_keys", ".bashrc", ".zshrc", "/home/", "/root/", sb.WorkspacePassword, sb.RootPassword} {
		if strings.Contains(got, forbidden) {
			t.Fatal("unexpected login side effect")
		}
	}
	sb.Name = "演示 %F{red}$(echo BAD)\x1b\nLEE_PROMPT\n\\u" + string(rune(96)) + "!'"
	label := terminalPromptName(sb)
	if strings.ContainsAny(label, "$%\\\x1b\n!'"+string(rune(96))) || !strings.Contains(label, "演示") {
		t.Fatal("prompt injection")
	}
}

func TestSSHPrompt34Interactive(t *testing.T) {
	// Opt in with a local shell binary. No WSL, login shell, network, or home files.
	for _, shell := range []string{"BASH", "ZSH"} {
		t.Run(shell, func(t *testing.T) {
			exe := os.Getenv("LEE_TEST_PROMPT_" + shell)
			if exe == "" {
				t.Skip("no isolated shell specified")
			}
			sb := NewSandbox("隔离环境 2")
			dir := t.TempDir()
			args := []string{"--noprofile", "--norc", "-i"}
			init := "PROMPT_COMMAND=': keep'\n"
			if shell == "ZSH" {
				args = []string{"-f", "-i"}
				init = "setopt promptsubst\n"
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, args...)
			cmd.Dir = dir
			cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "HOME=" + dir, "ZDOTDIR=" + dir, "HISTFILE=", "TERM=dumb", "LANG=C.UTF-8"}
			script := terminalPromptScript(sb)
			cmd.Stdin = strings.NewReader(init + script + "\nPS1='custom> '\ncd /\nprintf 'PROMPT_TEST_%s\\n' pass\nPS1='user-overwrite> '\nexit\n")
			out, err := cmd.CombinedOutput()
			_, tail, mark := strings.Cut(string(out), "PROMPT_TEST_pass")
			if err != nil || !mark || strings.Count(tail, "[容器中 · 隔离环境 2") < 2 || !strings.Contains(tail, "➜") || !strings.Contains(tail, "\033[") || !strings.Contains(tail, "/") {
				t.Fatalf("shell prompt not restored: %v %q", err, string(out))
			}
		})
	}
}
