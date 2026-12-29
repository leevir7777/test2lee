//go:build windows

package sbx

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
)

// Database and PID files are temporary. No process, relay or desktop is
// started and no listener is contacted.
func desktop30Fixture(t *testing.T) (*Service, *Sandbox, Ports) {
	t.Helper()
	s := rc7TestService(t)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	sb.Locale = "en-US"
	sb.BypassRulesJSON = "[]"
	sb.ProxyConfigJSON = `{"note":"synthetic-private-value"}`
	if err := s.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateEgress(&Egress{ID: sb.CustomEgressID, Name: "fixture", NodeLink: "vless://synthetic-private-value", ProxyConfigJSON: sb.ProxyConfigJSON, CreatedAt: now(), UpdatedAt: now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	ports := Ports{BrowserSocks: 41000, ClashAPI: 41001, VMSocks: 41002, SSH: 41003, Debug: 41004}
	desktop30Ports(t, s, sb, ports)
	base := s.Paths.BrowserDir(sb.ID)
	for file, role := range map[string]string{
		clashPIDPath(base): proxyRoleClash, proxyPIDPath(base): proxyRoleSingbox, filepath.Join(base, "host-xray-1.pid"): proxyRoleXray,
	} {
		if err := writeProxyPIDRecordAtomic(file, &ProxyPIDRecord{SandboxID: sb.ID, Generation: proxyGeneration(sb), PID: 56, ProcessCreatedAtMS: 100, Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(claudeinject.DefaultManagedDir(base), "user-data")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"locale":"en-US"}`), 0600); err != nil {
		t.Fatal(err)
	}
	return s, sb, ports
}

func desktop30Ports(t *testing.T, s *Service, sb *Sandbox, p Ports) {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(s.Paths.portsPath(sb.ID), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDesktop30PreflightBinding(t *testing.T) {
	for _, mode := range []string{"same ID edited", "same ID revision", "same PID reused", "different PID", "relay restart", "kernel changed", "controller replaced", "SOCKS replaced", "locale", "time zone", "bypass", "config", "recreated", "stopped", "missing PID"} {
		t.Run(mode, func(t *testing.T) {
			s, sb, p := desktop30Fixture(t)
			ctx := t.Context()
			key, ok := s.desktopRouteKey(ctx, sb, p)
			if !ok || len(key) != 64 || !s.sameDesktopRoute(ctx, sb, p, key) {
				t.Fatal("no stable identity")
			}
			fresh := *sb
			var err error
			switch mode {
			case "same ID edited":
				_, err = s.Store.db.Exec("UPDATE custom_egresses SET node_link=? WHERE id=?", "vless://different", sb.CustomEgressID)
			case "same ID revision":
				err = s.Store.SetSetting(lineRevKey(sb.ID), "1")
			case "missing PID":
				err = os.Remove(clashPIDPath(s.Paths.BrowserDir(sb.ID)))
			case "same PID reused", "different PID", "relay restart":
				path := clashPIDPath(s.Paths.BrowserDir(sb.ID))
				if mode == "relay restart" {
					path = filepath.Join(s.Paths.BrowserDir(sb.ID), "host-xray-1.pid")
				}
				rec, e := readProxyPIDRecord(path)
				if e != nil {
					t.Fatal(e)
				}
				if mode == "different PID" {
					rec.PID++
				} else {
					rec.ProcessCreatedAtMS++
				}
				err = writeProxyPIDRecordAtomic(path, rec)
			case "kernel changed":
				err = s.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox)
			case "controller replaced", "SOCKS replaced":
				changed := p
				if mode == "controller replaced" {
					changed.ClashAPI++
				} else {
					changed.BrowserSocks += 20
				}
				desktop30Ports(t, s, sb, changed)
			default:
				switch mode {
				case "locale":
					fresh.Locale = "zh_CN.UTF-8"
				case "time zone":
					fresh.Timezone = "Asia/Tokyo"
				case "bypass":
					fresh.BypassRulesJSON = `["example.invalid"]`
				case "config":
					fresh.ProxyConfigJSON = `{"replacement":true}`
				case "recreated":
					fresh.CreatedAt = "2099-03-01T00:00:00Z"
				case "stopped":
					fresh.Status = StatusStopped
				}
				err = s.Store.SaveSandbox(&fresh)
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.sameDesktopRoute(ctx, sb, p, key) {
				t.Fatal("old launch proof survived a change")
			}
			// The changed snapshot must be rejected before the controller
			// request and before any actual window operation.
			if e := s.confirmDesktopRoute(ctx, sb, p, key); !errors.Is(e, errDesktopRouteChanged) {
				t.Fatal("preflight approval not revoked")
			}
			calls := 0
			ev := desktopRouteEvidence{Running: true, MainPID: 1, MainStarted: 1234, Locale: "en-US", StartTimezone: sb.Timezone, observedRoute: key, observedPorts: p}
			wait, e := s.reuseSignedDesktop(sb, ev, nil, func(*Sandbox, desktopRouteEvidence) bool { calls++; return true }, nil)
			if e == nil || wait != nil || calls != 0 {
				t.Fatal("stale window was activated")
			}
		})
	}
}

func TestDesktop30PersistedRoute(t *testing.T) {
	s, sb, p := desktop30Fixture(t)
	first, ok := s.desktopRouteKey(t.Context(), sb, p)
	if !ok {
		t.Fatal("initial snapshot")
	}
	launch := settingsForDesktop(sb, p)
	launch.routeKey = first
	if err := s.rememberDesktopStart(sb.ID, launch, 38, 99); err != nil {
		t.Fatal(err)
	}
	raw, err := s.Store.Setting(desktopStartKey(sb.ID))
	if err != nil || strings.Contains(raw, "synthetic-private-value") || strings.Contains(raw, "vless") || !strings.Contains(raw, first) {
		t.Fatal("launch record retained endpoint data")
	}
	other := &Service{Store: s.Store, Paths: s.Paths}
	ev := desktopRouteEvidence{Running: true, MainPID: 38, MainStarted: 99, Locale: "en-US", observedRoute: first, observedPorts: p}
	other.applyDesktopStart(sb, p, &ev)
	calls := 0
	restore := func(*Sandbox, desktopRouteEvidence) bool { calls++; return true }
	if _, err := other.reuseSignedDesktop(sb, ev, nil, restore, nil); err != nil || calls != 1 {
		t.Fatal("stable hand-off not reusable", err)
	}
	if err := s.Store.SetSetting(lineRevKey(sb.ID), "2"); err != nil {
		t.Fatal(err)
	}
	changed, ok := other.desktopRouteKey(t.Context(), sb, p)
	if !ok || first == changed {
		t.Fatal("missing revision change")
	}
	ev.observedRoute = changed
	if !errors.Is(desktopLaunchCheck(ev, sb), errDesktopPriorRoute) {
		t.Fatal("prior process not distinguished")
	}
	if _, err := other.reuseSignedDesktop(sb, ev, nil, restore, nil); err == nil || calls != 1 {
		t.Fatal("previous launch used a new route")
	}
	if err := s.Store.SetSetting(prefsKey, `{"language":"en-US"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := other.reuseSignedDesktop(sb, ev, nil, restore, nil); err == nil || !strings.Contains(err.Error(), "route changed") || calls != 1 {
		t.Fatal("missing English advice")
	}
	ev.recordedRoute = ""
	sess := &DesktopSession{State: DesktopStateRunning, SandboxID: sb.ID, PID: 38, StartedMS: 99, launchSettings: launch}
	if _, err := other.reuseSignedDesktop(sb, ev, sess, restore, nil); err == nil || calls != 1 {
		t.Fatal("lost in-memory launch identity")
	}
	sess.launchSettings = nil
	sess.Profile = filepath.Join(other.Paths.Local, "other-profile")
	if _, err := other.reuseSignedDesktop(sb, ev, sess, restore, nil); err == nil || calls != 1 {
		t.Fatal("other profile restored")
	}
}

func TestDesktop30RelayByKernel(t *testing.T) {
	for _, kernel := range []string{KernelSingbox, KernelClash} {
		t.Run(kernel, func(t *testing.T) {
			s, sb, p := desktop30Fixture(t)
			// The selected node is second in the pool. Only Mihomo should
			// use Xray #2; sing-box materializes just one node as Xray #1.
			other := &Egress{ID: "another", Name: "inactive", NodeLink: "vless://synthetic-other", ProxyConfigJSON: sb.ProxyConfigJSON, CreatedAt: now(), UpdatedAt: now()}
			if err := s.Store.CreateEgress(other); err != nil {
				t.Fatal(err)
			}
			if err := s.Store.addLine(sb.ID, other.ID, -1); err != nil {
				t.Fatal(err)
			}
			if err := s.Store.addLine(sb.ID, sb.CustomEgressID, 1); err != nil {
				t.Fatal(err)
			}
			if err := s.Store.SetSetting(kernelSettingKey(sb.ID), kernel); err != nil {
				t.Fatal(err)
			}
			dir := s.Paths.BrowserDir(sb.ID)
			one, two := filepath.Join(dir, "host-xray-1.pid"), filepath.Join(dir, "host-xray-2.pid")
			if err := writeProxyPIDRecordAtomic(two, &ProxyPIDRecord{SandboxID: sb.ID, Generation: proxyGeneration(sb), PID: 75, ProcessCreatedAtMS: 140, Role: proxyRoleXray}); err != nil {
				t.Fatal(err)
			}
			active, inactive := one, two
			if kernel == KernelClash {
				active, inactive = two, one
			}
			base, ok := s.desktopRouteKey(t.Context(), sb, p)
			if !ok {
				t.Fatal("initial route")
			}
			if err := os.Remove(inactive); err != nil || !s.sameDesktopRoute(t.Context(), sb, p, base) {
				t.Fatal("unrelated relay changed the route")
			}
			rec, err := readProxyPIDRecord(active)
			if err != nil || rec == nil {
				t.Fatal("missing selected relay")
			}
			rec.ProcessCreatedAtMS++
			if err := writeProxyPIDRecordAtomic(active, rec); err != nil {
				t.Fatal(err)
			}
			after, ok := s.desktopRouteKey(t.Context(), sb, p)
			if !ok || after == base {
				t.Fatal("selected relay restarted but route identity did not change")
			}
			ev := desktopRouteEvidence{Running: true, MainPID: 21, MainStarted: 42, Locale: "en-US", recordedRoute: base, observedRoute: after, observedPorts: p}
			if !errors.Is(desktopLaunchCheck(ev, sb), errDesktopPriorRoute) {
				t.Fatal("old window accepted")
			}
			if err := os.Remove(active); err != nil {
				t.Fatal(err)
			}
			if _, ok := s.desktopRouteKey(t.Context(), sb, p); ok {
				t.Fatal("absent relay accepted")
			}
		})
	}
}

func TestDesktop30ProfileOwnership(t *testing.T) {
	s, sb, _ := desktop30Fixture(t)
	for _, id := range []string{".", "..", "", `..\other`, "peer/child", "other:", sb.ID + "."} {
		if desktopProfileSafe(s.Paths, id) {
			t.Fatal("profile escape accepted")
		}
	}
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
	if err := os.WriteFile(filepath.Join(profile, "roaming"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if desktopProfileSafe(s.Paths, sb.ID) {
		t.Fatal("file in place of profile directory")
	}
	const exe = `C:\Synthetic\Claude.exe`
	const flags = ` --proxy-server=socks5://127.0.0.1:41000 --lang=en-US --accept-lang=en-US,en --disable-quic`
	line := `"` + exe + `" "--user-data-dir=` + profile + `"` + flags
	if !desktopCommandOwnsProfile(line, profile) {
		t.Fatal("valid command rejected")
	}
	if desktopCommandOwnsProfile(line+" /TYPE=renderer", profile) || desktopCommandOwnsProfile(line+" -type=utility", profile) {
		t.Fatal("helper process accepted")
	}
	row := winprocess.Command{ExecutablePath: exe, ProcessId: 27, CommandLine: strings.Replace(line, "--accept-lang=en-US,en", "--accept-lang=zh-CN,zh", 1)}
	if !selectDesktopRoot([]winprocess.Command{row}, exe, profile, 41000).Conflict {
		t.Fatal("different requested content language accepted")
	}
	for _, extra := range []string{` --user-data-dir=C:\Other`, ` /USER-DATA-DIR=C:\Other`, ` --lang=zh-CN`, ` --proxy-server=socks5://127.0.0.1:41000`, ` --no-proxy-server`, ` --proxy-bypass-list=*`, ` --profile-directory=Other`, ` -- --lang=ja-JP`} {
		row := winprocess.Command{ExecutablePath: exe, ProcessId: 27, CommandLine: line + extra}
		if desktopCommandOwnsProfile(row.CommandLine, profile) || !selectDesktopRoot([]winprocess.Command{row}, exe, profile, 41000).Conflict {
			t.Fatal("ambiguous profile or network flags accepted")
		}
	}
}

func TestDesktop30InstallChange(t *testing.T) {
	s, sb, p := desktop30Fixture(t)
	const exe = `C:\Synthetic\new\Claude.exe`
	ev := desktopRouteEvidence{observedExe: exe}
	started := func(pid int) int64 {
		if pid != 510 {
			t.Fatal("unexpected process")
		}
		return 901
	}
	if err := s.desktopLaunchOwner(sb.ID, exe, ev, started); err != nil {
		t.Fatal("first launch rejected")
	}
	if err := s.rememberDesktopStart(sb.ID, settingsForDesktop(sb, p), 510, 901); err != nil {
		t.Fatal(err)
	}
	if err := s.desktopLaunchOwner(sb.ID, exe, ev, started); !errors.Is(err, errDesktopOwnerActive) {
		t.Fatal("new version allowed to claim active profile")
	}
	if err := s.desktopLaunchOwner(sb.ID, exe, ev, func(int) int64 { return 902 }); err != nil {
		t.Fatal("PID recycled, old record blocked launch")
	}
	if err := s.desktopLaunchOwner(sb.ID, exe, ev, func(int) int64 { return -1 }); !errors.Is(err, errDesktopInventoryChanged) {
		t.Fatal("inconclusive owner probe allowed reuse")
	}
	if err := s.desktopLaunchOwner(sb.ID, exe, ev, func(int) int64 { return 0 }); err != nil {
		t.Fatal("exited owner blocked launch")
	}
	if err := s.desktopLaunchOwner("different", exe, ev, started); err != nil {
		t.Fatal("other sandbox blocked")
	}
	for _, image := range []string{"", `C:\Synthetic\old\Claude.exe`} {
		ev.observedExe = image
		if err := s.desktopLaunchOwner(sb.ID, exe, ev, started); !errors.Is(err, errDesktopInventoryChanged) {
			t.Fatal("installation changed during process check")
		}
	}
}
