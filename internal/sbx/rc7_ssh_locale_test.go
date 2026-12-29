package sbx

import (
	"strings"
	"testing"
)

func TestRC7SSHClientConfigSendsLocale(t *testing.T) {
	access := SSHAccessConfig{Alias: "lee-sbx-test", Port: 2222, User: "workspace"}
	got := renderSSHConfig(access.Alias, 0, access.Port, access.User, "", true)
	for _, want := range []string{
		"Host lee-sbx-test",
		"HostName 127.0.0.1",
		"Port 2222",
		"User workspace",
		"SendEnv LANG LC_*",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("SSH client config missing %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "SendEnv LANG LC_*") != 1 {
		t.Fatalf("SendEnv directive is not idempotent/generated once:\n%s", got)
	}
}

func TestRC7SSHServerConfigAcceptsLocaleAndPAM(t *testing.T) {
	sb := NewSandbox("ssh")
	sb.Locale = "zh_CN.UTF-8"
	sb.Timezone = "Asia/Shanghai"
	script := renderSSHServerSetupScript(sb, 2222, false, false)
	for _, want := range []string{
		"UsePAM yes",
		"AcceptEnv LANG LC_*",
		"Port 2222",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("sshd setup script missing %q:\n%s", want, script)
		}
	}
	if strings.Count(script, "AcceptEnv LANG LC_*") != 1 {
		t.Fatalf("AcceptEnv generated more than once:\n%s", script)
	}
	if strings.Count(script, "UsePAM yes") != 1 {
		t.Fatalf("UsePAM generated more than once:\n%s", script)
	}
}

func TestRC7NonInteractiveSSHCommandExplicitlySetsEnv(t *testing.T) {
	sb := NewSandbox("ssh-cmd")
	sb.Locale = "zh_CN.utf8"
	sb.Timezone = "China Standard Time"
	access := SSHAccessConfig{Alias: "lee-sbx-test", Config: "/tmp/lee-ssh-config"}
	args := sshRemoteCommandArgs(access, sb, "echo $LANG $TZ")
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"ssh",
		"-F /tmp/lee-ssh-config",
		"lee-sbx-test",
		"env",
		"LANG='zh_CN.UTF-8'",
		"LC_ALL='zh_CN.UTF-8'",
		"LANGUAGE='zh_CN:zh'",
		"TZ='Asia/Shanghai'",
		"bash -lc",
		"echo $LANG $TZ",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("SSH remote args missing %q:\n%s", want, joined)
		}
	}
}
