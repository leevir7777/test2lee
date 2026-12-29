package sbx

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Require the marked throwaway distro and systemd's own private network.
// Exercise the exact packaged Linux image, including a live restart, without
// applying any rules or resolver settings in the main WSL network namespace.
func TestGuestIdentity23WSL(t *testing.T) {
	if os.Getenv("LEE_TEST_PRIVATE_NETNS") != "1" {
		t.Skip("isolated guest required")
	}
	s, sb := r34Sandbox(t)
	rt := s.runtime
	ports, err := s.Paths.EnsurePorts(sb.ID)
	r34must(t, err)
	r34must(t, s.ensureGuestProxyCredential(sb))
	r34must(t, rt.InstallGuestAgent(sb))
	file, err := rt.Paths.GuestAgent()
	r34must(t, err)
	want, _, err := hashFile(file)
	r34must(t, err)
	cfg := NewGuestConfig(sb, ports, "192.0.2.1")
	cfg.ResolvConf = "/tmp/lee-qa-resolv"
	r34must(t, rt.WriteGuestRuntimeConfig(sb, cfg))
	run := func(command string) string {
		t.Helper()
		out, err := rt.RootExec(sb, "set -eu\nunit="+GuestAgentUnitName+"\n"+command)
		if err != nil {
			t.Fatal("private guest service control failed", err)
		}
		return strings.TrimSpace(out)
	}
	run(`test "$(cat /workspace/.lee-disposable)" = lee-review-76fd2132
test "$(command -v lee-sandboxd)" = /usr/local/bin/lee-sandboxd
test /usr/local/bin/lee-sandboxd -ef /usr/local/libexec/lee-sandbox/guestd
test "$(systemctl show lee-sandboxd.service -p Id --value)" = "$unit"
if systemctl is-active --quiet "$unit"; then exit 1; fi
test ! -e /run/lee-sandbox/allow-clear
test ! -e /run/lee-qa-identity23
mkdir /run/systemd/system/$unit.d
mkdir -m 0700 /run/lee-qa-identity23
printf '[Service]\nPrivateNetwork=yes\n' >"/run/systemd/system/$unit.d/23-isolation.conf"
`)
	defer func() {
		run(`test "$(cat /workspace/.lee-disposable)" = lee-review-76fd2132
systemctl stop "$unit"
rm -f "/run/systemd/system/$unit.d/23-isolation.conf" /run/lee-qa-identity23/state.json
rmdir "/run/systemd/system/$unit.d" /run/lee-qa-identity23
systemctl daemon-reload`)
	}()
	run(`echo 'nameserver 127.0.0.53' > /tmp/lee-qa-resolv
systemctl daemon-reload
test "$(systemctl show "$unit" -p PrivateNetwork --value)" = yes
systemctl start "$unit"`)
	check := func() int {
		t.Helper()
		r34must(t, rt.WaitGuestAgent(sb, 15*time.Second))
		st, err := rt.GuestAgentState(sb)
		r34must(t, err)
		found := run(`p=$(systemctl show "$unit" -p MainPID --value)
test "$(readlink /proc/$p/ns/net)" != "$(readlink /proc/self/ns/net)"
sha256sum /proc/$p/exe | cut -d' ' -f1`)
		if !strings.EqualFold(found, want) {
			t.Fatal("running guestd differs from package")
		}
		return st.PID
	}
	first := check()
	run(`cp /var/lib/lee-sandbox/guest-runtime/state.json /run/lee-qa-identity23/state.json
systemctl restart "$unit"`)
	if check() == first {
		t.Fatal("guest failed to change generation")
	}
	stale := cfg
	stale.StateDirectory = "/run/lee-qa-identity23"
	if _, e := rt.liveGuestState(sb, stale); e == nil {
		t.Fatal("accepted heartbeat from prior PID")
	}
	run(`systemctl stop "$unit"`)
	if _, e := rt.GuestAgentState(sb); e == nil {
		t.Fatal("accepted stopped unit")
	}
	t.Log("guest command and systemd service aliases resolve to the same installed agent")
	var aliases, clean strings.Builder
	writeGuestAliases(&aliases, false)
	writeGuestAliases(&clean, true)
	// Run collision and removal checks under a private scratch directory.
	local := strings.NewReplacer(GuestAgentCommandAlias, "/run/lee-qa-identity23/cmd", GuestAgentUnitAlias, "/run/lee-qa-identity23/unit")
	run(`cd /run/lee-qa-identity23
printf owned > cmd
ln -s unrelated unit
` + local.Replace(aliases.String()+clean.String()) + `
test "$(cat cmd)" = owned
test "$(readlink unit)" = unrelated
rm -f -- cmd unit
` + local.Replace(aliases.String()+aliases.String()+clean.String()) + `
test ! -L cmd
test ! -L unit`)
	t.Log("alias install and removal preserved foreign file and dangling link")
	t.Logf("running guestd matches packaged SHA256 %s before and after private systemd restart; previous PID heartbeat and stopped service rejected", want)
}
