package sbx

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Opt-in test for the marked disposable WSL instance only. The real unit
// runs in a private systemd network namespace with its own resolver, rule and
// state paths. Restore any preceding test's config by rename, not by copying.
func TestGuestRecovery31WSL(t *testing.T) {
	if os.Getenv("LEE_TEST_PRIVATE_NETNS") != "1" {
		t.Skip("private WSL integration only")
	}
	s, sb := r34Sandbox(t)
	rt := s.runtime
	ports, err := s.Paths.EnsurePorts(sb.ID)
	r34must(t, err)
	r34must(t, s.ensureGuestProxyCredential(sb))
	const scratch = "/run/lee-qa-recovery31"
	header := "set -eu\nunit=" + GuestAgentUnitName + "\nbase=" + scratch + "\nconfig=" + GuestRuntimeConfigPath + "\n" + `
test "$(cat /workspace/.lee-disposable)" = lee-review-76fd2132
drop=/run/systemd/system/$unit.d
`
	control := func(script string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		out, err := rt.RootExecContext(ctx, sb, header+script)
		return strings.TrimSpace(out), err
	}
	run := func(script string) string {
		t.Helper()
		out, err := control(script)
		if err != nil {
			t.Fatal("disposable guest service control failed")
		}
		return out
	}
	run(`test ! -e "$base" && test ! -L "$base" || exit 1
test ! -e "$drop" && test ! -L "$drop" || exit 1
test ! -e /run/lee-sandbox/allow-clear
test ! -L "$config"
if test -e "$config"; then test -f "$config"; fi
if systemctl is-active --quiet "$unit"; then exit 1; fi`)
	r34must(t, rt.InstallGuestAgent(sb))
	run(`test "$(systemctl show "$unit" -p ActiveState --value)" = inactive
mkdir -m 0700 "$base"`)
	defer func() {
		_, err := control(`test -d "$base" && test ! -L "$base" || exit 1
if test -f "$base/owned"; then
  systemctl stop "$unit"
  if test -f "$base/config.saved"; then
    mv -fT -- "$base/config.saved" "$config"
  else
    rm -f -- "$config"
  fi
fi
if test -f "$drop/31-isolation.conf"; then
  rm -f -- "$drop/31-isolation.conf"
  rmdir "$drop"
  systemctl daemon-reload
fi
rm -f -- "$base/live/state.json" "$base/snapshot/state.json" "$base/resolv" "$base/resolv.lee-sandbox" "$base/rules" "$base/blocked" "$base/owned"
if test -d "$base/live"; then rmdir "$base/live"; fi
if test -d "$base/snapshot"; then rmdir "$base/snapshot"; fi
rmdir "$base"`)
		if err != nil {
			t.Error("disposable guest fixture cleanup failed")
		}
	}()
	run(`mkdir "$drop" "$base/snapshot"
printf '[Service]\nPrivateNetwork=yes\n' > "$drop/31-isolation.conf"
systemctl daemon-reload
test "$(systemctl show "$unit" -p PrivateNetwork --value)" = yes
printf 'nameserver 127.0.0.53\n' > "$base/resolv"
printf 'not a directory' > "$base/blocked"
if test -f "$config"; then mv -T -- "$config" "$base/config.saved"; fi
touch "$base/owned"`)
	cfg := NewGuestConfig(sb, ports, "192.0.2.1")
	cfg.HeartbeatMS = 1000
	cfg.StateDirectory = scratch + "/live"
	cfg.ResolvConf = scratch + "/resolv"
	cfg.RulesPath = scratch + "/rules"
	r34must(t, rt.WriteGuestRuntimeConfig(sb, cfg))
	run(`test "$(stat -c %a "$config")" = 600
systemctl start "$unit"`)
	check := func() (int, string) {
		t.Helper()
		r34must(t, rt.WaitGuestAgent(sb, 15*time.Second))
		r34must(t, rt.verifyGuestRecovery(t.Context(), sb))
		state, err := rt.GuestAgentState(sb)
		r34must(t, err)
		if state.ConfigSourceID == "" {
			t.Fatal("expected the packaged guest agent with config identity support")
		}
		run(`p=$(systemctl show "$unit" -p MainPID --value)
test "$p" -gt 1
test "$(readlink /proc/$p/ns/net)" != "$(readlink /proc/self/ns/net)"`)
		return state.PID, state.ConfigSourceID
	}
	pid, first := check()
	cfg.PeerProxyPorts = []int{31001}
	if cfg.ProxyPort == 31001 {
		cfg.PeerProxyPorts = []int{31002}
	}
	r34must(t, rt.WriteGuestRuntimeConfig(sb, cfg))
	if err := rt.verifyGuestRecovery(t.Context(), sb); !errors.Is(err, errGuestConfigReplaced) {
		t.Fatal("same-port old configuration not rejected", err)
	}
	run(`systemctl restart "$unit"`)
	current, second := check()
	if current == pid || first == second {
		t.Fatal("restart did not bind the new configuration")
	}
	t.Log("B11/B14 same-port config replacement rejected before restart and accepted after reload in a private service namespace")
	snapshot, err := rt.readGuestConfig(sb)
	r34must(t, err)
	snapshot.StateDirectory = scratch + "/snapshot"
	run(`cp "$base/live/state.json" "$base/snapshot/state.json"`)
	if _, err := rt.liveGuestState(sb, snapshot); err != nil {
		t.Fatal("fresh snapshot was not readable", err)
	}
	time.Sleep(9 * time.Second)
	if _, err := rt.liveGuestState(sb, snapshot); !errors.Is(err, errGuestHeartbeatStale) {
		t.Fatal("expired same-process snapshot accepted", err)
	}
	r34must(t, rt.verifyGuestRecovery(t.Context(), sb))
	t.Log("B15 frozen heartbeat rejected with same PID and boot, live service still recovered")
	run(`systemctl stop "$unit"`)
	broken := cfg
	broken.StateDirectory = scratch + "/blocked"
	r34must(t, rt.WriteGuestRuntimeConfig(sb, broken))
	run(`systemctl start "$unit"
for i in $(seq 1 40); do
  if test "$(systemctl show "$unit" -p NRestarts --value)" -gt 0; then exit 0; fi
  sleep 0.2
done
exit 1`)
	if rt.verifyGuestRecovery(t.Context(), sb) == nil {
		t.Fatal("unwritable state reported ready")
	}
	run(`systemctl stop "$unit"`)
	r34must(t, rt.WriteGuestRuntimeConfig(sb, cfg))
	run(`systemctl start "$unit"`)
	check()
	t.Log("B15 unpublishable heartbeat triggered systemd restart; service recovered after valid configuration was restored")
}
