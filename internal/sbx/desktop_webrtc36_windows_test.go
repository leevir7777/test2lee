//go:build windows

package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
)

func TestDesktopWebRTC36(t *testing.T) {
	const exe = `C:\Synthetic\Claude.exe`
	const plain = " --webrtc-ip-handling-policy=disable_non_proxied_udp"
	const forced = " --force-webrtc-ip-handling-policy=disable_non_proxied_udp"
	for _, tc := range []struct {
		name, flags, want string
	}{
		{"both", plain + forced, "current"},
		{"both-reordered", forced + plain, "current"},
		{"legacy", "", "legacy"},
		{"legacy-English", "", "legacy"},
		{"missing-plain", forced, "conflict"},
		{"missing-forced", plain, "conflict"},
		{"unsafe", forced + " --webrtc-ip-handling-policy=default", "conflict"},
		{"unsafe-forced", plain + " --force-webrtc-ip-handling-policy=default", "conflict"},
		{"duplicate", plain + forced + plain, "conflict"},
		{"duplicate-forced", plain + forced + forced, "conflict"},
		{"slash-override", plain + forced + " /WEBRTC-IP-HANDLING-POLICY=default", "conflict"},
		{"alternate-prefix", plain + forced + " -force-webrtc-ip-handling-policy=default", "conflict"},
		{"detached-value", forced + " --webrtc-ip-handling-policy disable_non_proxied_udp", "conflict"},
		{"conflicting-second-main", plain + forced, "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFeatureService(t)
			if tc.name == "legacy-English" {
				if e := s.Store.SetSetting(prefsKey, `{"language":"en-US"}`); e != nil {
					t.Fatal(e)
				}
			}
			sb := &Sandbox{ID: "synthetic", Locale: "en-US", Timezone: "Etc/UTC"}
			profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
			if err := os.MkdirAll(profile, 0700); err != nil {
				t.Fatal(err)
			}
			const contents = `{"locale":"en-US","other":"unchanged"}`
			pref := filepath.Join(profile, "config.json")
			if err := os.WriteFile(pref, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			line := `"` + exe + `" "--user-data-dir=` + profile + `" --proxy-server=socks5://127.0.0.1:41123 --disable-quic --lang=en-US --accept-lang=en-US,en`
			row := winprocess.Command{ProcessId: 37, ExecutablePath: exe, CommandLine: line + tc.flags}
			rows := []winprocess.Command{row}
			if tc.name == "conflicting-second-main" {
				rows = append(rows, winprocess.Command{ProcessId: 38, ExecutablePath: exe, CommandLine: line})
			} else if desktopCommandOwnsProfile(row.CommandLine, profile) != (tc.want != "conflict") {
				t.Fatal("unexpected ownership")
			}
			ev := selectDesktopRoot(rows, exe, profile, 41123)
			if !ev.Running || ev.Conflict != (tc.want == "conflict") || ev.LegacyWebRTC != (tc.want == "legacy") {
				t.Fatal("incorrect process selection")
			}
			ev.MainStarted = 12345
			if tc.want == "legacy" {
				if !errors.Is(desktopLaunchCheck(ev, sb), errDesktopLegacyWebRTC) {
					t.Fatal("legacy window accepted")
				}
				st := desktopSurfaceStatus(sb, ev, ExitSurfaceStatus{OK: true})
				if st.OK || !st.Degraded || !strings.Contains(st.Error, "WebRTC") {
					t.Fatal("legacy policy not reported")
				}
			}
			session := &DesktopSession{SandboxID: sb.ID, Profile: profile, PID: 37, StartedMS: 12345, State: DesktopStateRunning, done: make(chan struct{})}
			restores, notices := 0, 0
			wait, err := s.reuseSignedDesktop(sb, ev, session, func(*Sandbox, desktopRouteEvidence) bool { restores++; return true }, func(string) { notices++ })
			if tc.want == "current" {
				if wait == nil || err != nil || restores != 1 || notices != 1 {
					t.Fatal("valid window was not reused")
				}
			} else {
				if wait != nil || err == nil || restores != 0 || notices != 0 {
					t.Fatal("restored or claimed an incompatible process")
				}
				if tc.want == "legacy" && (!strings.Contains(err.Error(), "WebRTC") || !strings.Contains(err.Error(), map[bool]string{true: "reopen", false: "重新打开"}[tc.name == "legacy-English"])) {
					t.Fatal("missing localized restart instructions")
				}
			}
			if session.PID != 37 || session.State != DesktopStateRunning {
				t.Fatal("running session changed")
			}
			select {
			case <-session.done:
				t.Fatal("session was stopped")
			default:
			}
			if data, e := os.ReadFile(pref); e != nil || string(data) != contents {
				t.Fatal("profile was modified")
			}
		})
	}
}
