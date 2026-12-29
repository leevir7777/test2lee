//go:build windows

package sbx

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestR8ProxySessionsWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	sb.Locale = "zh_CN.UTF-8"
	r34must(t, s.runtime.ApplyLocaleTimezone(sb))
	a := rc7TestGuestSpec()
	r34must(t, s.runtime.InstallClaudeProxyEnvSpec(sb, a))
	// Exercise the upgrade path from a legacy root-only generated file, too.
	if _, err := s.runtime.RootExec(sb, "chown root:root /etc/gitconfig && chmod 0600 /etc/gitconfig"); err != nil {
		t.Fatal(err)
	}
	r34must(t, s.runtime.InstallClaudeProxyEnvSpec(sb, a))
	out, err := s.runtime.RootExec(sb, `set -e
test "$(stat -c %a:%U:%G /etc/gitconfig)" = '640:root:workspace'
runuser -u workspace -- test ! -w /etc/gitconfig
test "$(runuser -u workspace -- git config --system --get http.proxy)" = 'http://172.17.0.1:7890'
test "$(stat -c %a:%U:%G /etc/lee-sandbox/proxy.env)" = '640:root:workspace'
test "$(stat -c %a:%U:%G /usr/local/etc/npmrc)" = '640:root:workspace'
runuser -u workspace -- test ! -w /etc/lee-sandbox/proxy.env
runuser -u workspace -- test -r /etc/lee-sandbox/proxy.env
for f in /etc/profile /etc/environment /etc/gitconfig /etc/zsh/zshenv /etc/systemd/system.conf.d/99-lee-proxy.conf;do
 ! grep -q 'rc7user:' "$f" || exit 10
done
helper=/usr/local/libexec/lee-sandbox/git-proxy-credential
sh -n "$helper"
send(){ printf 'protocol=http\nhost=%s\n\n' "$1" | runuser -u workspace -- "$helper" get; }
send 172.17.0.1:7890 |grep -q '^username=rc7user$'
test -z "$(send 172.17.0.1:7891)"
test -z "$(send 127.0.0.1:7890)"
test -z "$(send another.invalid:7890)"
! systemctl show-environment | grep -q rc7user || exit 11
grep -Eiq '^UsePAM[[:space:]]+yes' /etc/ssh/sshd_config
locale -a|grep -iq zh_cn
echo scope-ok`)
	if err != nil || !strings.Contains(out, "scope-ok") {
		t.Fatalf("scope/locale/PAM check failed %v", err)
	}
	ainfo, e := s.LoginAccess(sb.ID, "workspace")
	r34must(t, e)
	cmd := exec.Command("ssh.exe", "-o", "BatchMode=yes", "-F", ainfo.Config, ainfo.Alias, `test "$(id -un)" = workspace && test "$LEE_PROXY_PORT" = 7890 && test "$LEE_PROXY_USERNAME" = rc7user && test -n "$HTTPS_PROXY" && echo PAM-ok`)
	b, e := cmd.Output()
	if e != nil || strings.TrimSpace(string(b)) != "PAM-ok" {
		t.Fatalf("real SSH PAM proxy environment not ready: %v", e)
	}
	t.Log("WSL: real zh_CN locale, proxy applied twice, root-owned settings, exact Git proxy endpoint and PAM workspace login passed")
}
func TestR8PacketMatrixWSL(t *testing.T) {
	if os.Getenv("LEE_TEST_PRIVATE_NETNS") != "1" {
		t.Skip("private test network only")
	}
	s, sb := r34Sandbox(t)
	ports, e := s.Paths.EnsurePorts(sb.ID)
	r34must(t, e)
	r34must(t, s.ensureGuestProxyCredential(sb))
	r34must(t, s.runtime.InstallGuestAgent(sb))
	cfg := NewGuestConfig(sb, ports, "192.0.2.1")
	cfg.ResolvConf = "/tmp/lee-qa-resolv"
	// Only the in-namespace responder sees this synthetic login. The resolver
	// is a documentation address assigned to its private interface.
	cfg.ProxyUsername, cfg.ProxyPassword = "qa23", "fixture"
	cfg.DNSListen = "127.0.0.1:53"
	cfg.DNSResolvers = []string{"[2001:db8:23:2::53]:53"}
	r34must(t, s.runtime.WriteGuestRuntimeConfig(sb, cfg))
	script, e := os.ReadFile(filepath.Join("..", "..", "scripts", "qa-guest-network.sh"))
	r34must(t, e)
	out, e := s.runtime.RootExec(sb, strings.ReplaceAll(string(script), "\r", ""))
	t.Log(strings.TrimSpace(out))
	if e != nil || !strings.Contains(out, "matrix OK") ||
		!strings.Contains(out, "IPv4 and IPv6 controls OK") ||
		!strings.Contains(out, "DNS A/AAAA via authenticated SOCKS OK") ||
		!strings.Contains(out, "dual-stack unexpected=0") {
		t.Fatalf("guest network matrix %v", e)
	}
}

// Guarded by r34Sandbox's throwaway distribution and marker. Only the
// disposable guest's system Git file is moved or restored.
func TestR8GitProxyModesWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	root := func(script string) {
		t.Helper()
		if _, err := s.runtime.RootExec(sb, script); err != nil {
			t.Fatal("guest config check", err)
		}
	}
	root(`set -eu
test ! -e /etc/gitconfig.lee-test
if test -f /etc/gitconfig; then mv /etc/gitconfig /etc/gitconfig.lee-test; fi`)
	defer root(`set -eu
if test -f /etc/gitconfig.lee-test; then mv -f /etc/gitconfig.lee-test /etc/gitconfig; else rm -f /etc/gitconfig; fi`)
	spec := rc7TestGuestSpec()
	r34must(t, s.runtime.InstallClaudeProxyEnvSpec(sb, spec))
	root(`set -eu
test "$(stat -c %a:%U:%G /etc/gitconfig)" = '640:root:workspace'
runuser -u workspace -- git config --system --get http.proxy >/dev/null
test "$(stat -c %a:%U:%G /etc/lee-sandbox/proxy.env)" = '640:root:workspace'
chown root:root /etc/gitconfig
chmod 0600 /etc/gitconfig
printf '# private administrator setting\n' >>/etc/gitconfig
sha256sum /etc/gitconfig >/etc/.lee-private-git-check`)
	if s.runtime.InstallClaudeProxyEnvSpec(sb, spec) == nil {
		t.Fatal("unrelated private configuration accepted")
	}
	root(`set -eu
test "$(stat -c %a:%U:%G /etc/gitconfig)" = '600:root:root'
sha256sum --check /etc/.lee-private-git-check >/dev/null
rm /etc/.lee-private-git-check`)
	t.Log("clean install, workspace access, private file owner/mode/content preserved")
}
