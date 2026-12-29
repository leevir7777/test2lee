package sbx

import (
	"bytes"
	"context"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoginVisibilityAndScope(t *testing.T) {
	s := newV030Service(t)
	one, two := NewSandbox("one"), NewSandbox("two")
	for _, sb := range []*Sandbox{one, two} {
		r34must(t, s.Store.CreateSandbox(sb))
	}
	srv := NewServer(s)
	ask := func(id, user, op string, auth bool) (int, string) {
		r := httptest.NewRequest("POST", "http://127.0.0.1/api/sandboxes/"+id+"/ssh/login", strings.NewReader(fmt.Sprintf(`{"op":"%s","user":"%s"}`, op, user)))
		r.SetPathValue("id", id)
		if auth {
			r.Header.Set("X-Lee-Token", srv.Token())
		}
		w := httptest.NewRecorder()
		srv.loginAPI(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cached login data")
		}
		return w.Code, w.Body.String()
	}
	for _, tc := range []struct {
		id, role, op string
		auth         bool
		code         int
	}{{one.ID, "workspace", "view", true, 200}, {one.ID, "workspace", "reveal", false, 403}, {one.ID, "root", "reveal", true, 403}, {one.ID, "fake", "view", true, 400}, {two.ID, "workspace", "reveal", true, 200}, {one.ID, "workspace", "reveal", true, 200}} {
		c, b := ask(tc.id, tc.role, tc.op, tc.auth)
		if c != tc.code || strings.Contains(b, one.RootPassword) || strings.Contains(b, two.RootPassword) {
			t.Fatalf("invalid scope/status %v", c)
		}
		for _, v := range []*Sandbox{one, two} {
			if strings.Contains(b, v.WorkspacePassword) != (tc.id == v.ID && tc.op == "reveal" && tc.code == 200) {
				t.Fatal("password visibility")
			}
		}
	}
}
func TestRC6LoginWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	host := filepath.Join(s.Paths.Local, "host-ssh")
	t.Setenv("LEE_SANDBOX_HOST_SSH", host)
	r34must(t, os.MkdirAll(host, 0700))
	prev := []byte("# existing account\r\nHost unrelated\r\n  HostName example.invalid\r\n")
	cfg := filepath.Join(host, "config")
	r34must(t, os.WriteFile(cfg, prev, 0600))
	sb.RootPassword = NewPassword(12)
	sb.WorkspacePassword = NewPassword(12)
	sb.Locale = "zh_CN.UTF-8"
	opt := SSHAccess{Enabled: true, PasswordAuthentication: true}
	sb.SSHAccessJSON = jsonText(opt)
	r34must(t, s.Store.SaveSandbox(sb))
	ports, e := s.Paths.EnsurePorts(sb.ID)
	r34must(t, e)
	r34must(t, s.runtime.provision(context.Background(), sb, ports, io.Discard))
	opt.ShortName = "studio"
	r34must(t, s.updateLogin(sb, opt))
	if _, e = s.LoginAccess(sb.ID, "root"); e == nil {
		t.Fatal("root on by default")
	}
	opt.RootLogin = true
	r34must(t, s.updateLogin(sb, opt))
	r34must(t, s.Paths.linkAliases(true))
	r34must(t, s.Paths.linkAliases(true))
	hostKey, e := s.runtime.HostKey(sb)
	r34must(t, e)
	key, _, _, _, e := ssh.ParseAuthorizedKey([]byte(hostKey))
	r34must(t, e)
	for _, user := range []string{"workspace", "root"} {
		a, e := s.LoginAccess(sb.ID, user)
		r34must(t, e)
		out, e := exec.Command("ssh.exe", "-F", cfg, "-o", "BatchMode=yes", a.Alias, "id -un").CombinedOutput()
		if e != nil || strings.TrimSpace(string(out)) != user {
			t.Fatalf("alias key login %s %v %s", user, e, out)
		}
		pass := sb.WorkspacePassword
		if user == "root" {
			pass = sb.RootPassword
		}
		c, e := ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", a.Port), &ssh.ClientConfig{User: user, Timeout: 8 * time.Second, Auth: []ssh.AuthMethod{ssh.Password(pass)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(key)})
		r34must(t, e)
		session, e := c.NewSession()
		r34must(t, e)
		out, e = session.CombinedOutput("id -un")
		c.Close()
		if e != nil || strings.TrimSpace(string(out)) != user {
			t.Fatal("password session identity")
		}
		prompt := "[容器中 · " + terminalPromptName(sb)
		if user == "root" {
			prompt += " · root"
		}
		prompt += "]"
		for _, locale := range []string{"zh_CN.UTF-8", "en_US.UTF-8", "ja_JP.UTF-8", "en_US.UTF-8"} {
			sb.Locale = locale
			r34must(t, s.runtime.ApplyLocaleTimezone(sb))
			cmd := exec.Command("ssh.exe", "-tt", "-F", a.Config, "-o", "BatchMode=yes", a.Alias, `exec "$SHELL" -il`)
			cmd.Stdin = strings.NewReader("printf 'LEE_ACTIVE=%s\\n' \"$LANG\"; exit\n")
			out, e = cmd.CombinedOutput()
			localized := bytes.Contains(out, []byte("LEE_ACTIVE="+locale))
			visible := bytes.Count(out, []byte(prompt)) == 1 && bytes.Contains(out, []byte("➜")) && bytes.Contains(out, []byte("\033[1;33m"))
			quiet := true
			for _, noise := range []string{sb.ID, "Lee Sandbox  ·", "Isolated environment", "隔離環境", "当前位于沙箱内", "Last login:", "Welcome to Ubuntu"} {
				if bytes.Contains(out, []byte(noise)) {
					quiet = false
				}
			}
			if e != nil || !visible || !localized || !quiet {
				t.Fatalf("interactive login %s %s error=%v language=%t prompt=%t quiet=%t", user, locale, e, localized, visible, quiet)
			}
			t.Logf("%s %s interactive SSH locale and quiet Chinese prompt verified", user, locale)
		}
		sb.Locale = "zh_CN.UTF-8"
		r34must(t, s.runtime.ApplyLocaleTimezone(sb))
		t.Logf("%s: OpenSSH alias %s, pinned host key, managed key, separate password and single-line Chinese prompt passed", user, a.Alias)
	}
	r34must(t, s.Paths.linkAliases(false))
	b, e := os.ReadFile(cfg)
	if e != nil || !bytes.Equal(b, prev) {
		t.Fatal("unrelated host config changed")
	}
	opt.RootLogin = false
	opt.PasswordAuthentication = false
	r34must(t, s.updateLogin(sb, opt))
	a, e := s.LoginAccess(sb.ID, "workspace")
	r34must(t, e)
	if out, e := exec.Command("ssh.exe", "-F", a.Config, "-o", "BatchMode=yes", a.Alias, "id -un").CombinedOutput(); e != nil || strings.TrimSpace(string(out)) != "workspace" {
		t.Fatalf("key-only login %v %s", e, out)
	}
	out, e := s.runtime.RootExec(sb, "/usr/sbin/sshd -T | grep -E '^(passwordauthentication|permitrootlogin|listenaddress) '")
	r34must(t, e)
	if !strings.Contains(out, "passwordauthentication no") || !strings.Contains(out, "permitrootlogin no") || !strings.Contains(out, "listenaddress 127.0.0.1:") {
		t.Fatal(out)
	}
	t.Log("D04 local-only policy, root opt-out, key-only mode and alias removal preserved unrelated config")
	opt.PasswordAuthentication = true
	r34must(t, s.updateLogin(sb, opt))

}
