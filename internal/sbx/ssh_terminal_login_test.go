package sbx

import (
	"crypto/ed25519"
	"crypto/rand"
	"golang.org/x/crypto/ssh"
	"strings"
	"testing"
)

func TestOneClickSSH33(t *testing.T) {
	key, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p, e := ssh.NewPublicKey(key)
	if e != nil {
		t.Fatal(e)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
	pin := "box-0-5001 " + pub + " guest\n"
	if !verifyTerminalPin([]byte(pin), "box-0-5001", pub+" changed-comment") {
		t.Fatal("matching key rejected")
	}
	for _, bad := range []string{"", pin + pin, strings.Replace(pin, "5001", "5002", 1), strings.Replace(pin, "-0-", "-1-", 1), "box-0-5001 ssh-ed25519 truncated"} {
		if verifyTerminalPin([]byte(bad), "box-0-5001", pub) {
			t.Fatal("wrong or ambiguous pin accepted")
		}
	}
	a := SSHAccessConfig{Config: "profile config", Alias: "lee-test"}
	opts := strings.Join(terminalAuthArgs(a), " ")
	for _, v := range []string{"BatchMode=yes", "IdentitiesOnly=yes", "PreferredAuthentications=publickey", "PasswordAuthentication=no", "StrictHostKeyChecking=yes", "KbdInteractiveAuthentication=no"} {
		if !strings.Contains(opts, v) {
			t.Fatal(v)
		}
	}
	if !strings.Contains(renderSSHConfig(a.Alias, 0, 5001, "workspace", "known", true), "PasswordAuthentication yes") {
		t.Fatal("manual password login lost")
	}
}
