//go:build windows

package sbx

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

func TestDesktop27TimedTraffic(t *testing.T) {
	since := time.Now().Add(-time.Second)
	stamp := func(at time.Time) json.RawMessage {
		raw, err := json.Marshal(at)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	controller := clientSocket{pid: 2, state: tcpListening, local: netip.MustParseAddrPort("127.0.0.1:8130")}
	client := clientSocket{pid: 3, state: tcpConnected, local: netip.MustParseAddrPort("127.0.0.1:4777"), peer: netip.MustParseAddrPort("127.0.0.1:8011")}
	for _, tc := range []struct {
		name              string
		start             json.RawMessage
		addedLater, fresh bool
	}{
		{"existing", stamp(since.Add(-time.Minute)), false, false},
		{"existing without timestamp", nil, false, false},
		{"invalid clock", stamp(since.Add(time.Hour)), false, false},
		{"malformed timestamp", json.RawMessage(`"bad"`), false, false},
		{"first poll short connection", stamp(since.Add(time.Millisecond)), false, true},
		{"later short connection without timestamp", nil, true, true},
		{"old flow first attributed later", stamp(since.Add(-time.Minute)), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := trafficWindow{since: since}
			ev := desktopRouteEvidence{Running: true}
			f := desktopFlow{ID: "test", Start: tc.start, Download: 91234, Chains: []string{"chosen"}}
			f.Metadata.SourceIP, f.Metadata.SourcePort, f.Metadata.Host = "127.0.0.1", json.RawMessage("4777"), "claude.ai"
			if tc.addedLater {
				w.sockets(&ev, []clientSocket{controller}, 8011, 8130, trafficInstance{PID: 2})
			}
			poll := func() {
				local, owned := w.sockets(&ev, []clientSocket{controller, client}, 8011, 8130, trafficInstance{PID: 2})
				if !owned {
					t.Fatal("missing proxy controller")
				}
				w.correlate(&ev, local, []desktopFlow{f, f}, "chosen")
			}
			poll()
			if ev.Vendor != 1 || ev.Expected != 1 || ev.Unavailable || ev.Conflict {
				t.Fatal("lost ownership or double-counted a connection")
			}
			var initial int64
			if tc.fresh {
				initial = f.Download
				if ev.Received != initial || ev.Matches != 1 {
					t.Fatal("missed short connection")
				}
			} else {
				poll()
				if ev.Received != 0 || ev.Matches != 0 {
					t.Fatal("historical traffic reported as new")
				}
				idle := desktopSurfaceStatus(&Sandbox{}, ev, ExitSurfaceStatus{OK: true})
				if idle.OK || idle.Degraded || idle.Status != rc7StatusNotVerified || !strings.Contains(idle.Error, "没有新增回包") {
					t.Fatal("idle connection must remain unverified")
				}
			}
			f.Download += 3
			poll()
			f.Download += 7
			poll()
			f.Download -= 1
			poll()
			if ev.Matches != 1 || ev.Vendor != 1 || ev.Received != initial+10 {
				t.Fatal("counter delta, duplicate or regression handled incorrectly")
			}
			f.Chains[0] = "other"
			poll()
			if !ev.Conflict {
				t.Fatal("other route accepted")
			}
		})
	}
}

func TestDesktop27DisplayLanguage(t *testing.T) {
	for _, tc := range []struct{ name, lang, contents, want string }{
		{"English", "en-US", `{"locale":"en-US"}`, "matched"},
		{"English regional", "en-GB", `{"locale":"en-US"}`, "matched"},
		{"Chinese", "zh-CN", `{"locale":"zh-Hans"}`, "matched"},
		{"Japanese", "ja-JP", `{"locale":"ja-JP"}`, "matched"},
		{"different display language", "en-US", `{"locale":"zh-Hans","other":"private-marker"}`, "mismatch"},
		{"legacy preference", "en-US", `{}`, "missing"},
		{"missing profile", "en-US", "", "missing"},
		{"damaged preference", "en-US", `{"locale":`, "unreadable"},
		{"no launch flag", "", `{"locale":"en-US"}`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(claudeinject.DefaultManagedDir(root), "user-data")
			path := filepath.Join(dir, "config.json")
			if tc.contents != "" {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tc.contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			state := desktopLocaleState(root, tc.lang)
			if state != tc.want {
				t.Fatalf("got %q, want %q", state, tc.want)
			}
			data, err := os.ReadFile(path)
			if string(data) != tc.contents || (tc.contents == "" && !os.IsNotExist(err)) {
				t.Fatal("reading display language changed the profile")
			}
			ev := desktopRouteEvidence{Running: true, Locale: tc.lang, Matches: 1,
				ClientRouteStats: ClientRouteStats{Verified: true, Vendor: 1, Received: 1, LocaleState: state}}
			status := desktopSurfaceStatus(&Sandbox{Locale: tc.lang}, ev, ExitSurfaceStatus{OK: true})
			raw, err := json.Marshal(status)
			if err != nil || strings.Contains(string(raw), "private-marker") || !strings.Contains(string(raw), `"locale_state":"`+tc.want+`"`) {
				t.Fatal("unexpected public locale evidence")
			}
		})
	}
}

func TestDesktop27RouteLabels(t *testing.T) {
	for _, tc := range []struct{ lang, summary, mismatch, unknown, title string }{
		{"zh-CN", "登录页未验证", "界面语言配置与启动语言不符", "未保存界面语言", "线路已核对，登录页未验证"},
		{"en-US", "Sign-in page unverified", "Saved display language differs", "No saved display language", "Route verified, sign-in page unverified"},
	} {
		app, err := workspaceAsset("app.js", tc.lang)
		if err != nil {
			t.Fatal(err)
		}
		detail, err := workspaceAsset("detail.js", tc.lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range []string{tc.summary, tc.mismatch, tc.unknown, "desktopLocaleSummary(s.client_route.locale_state)"} {
			if !strings.Contains(string(app), part) {
				t.Errorf("%s missing Desktop label %q", tc.lang, part)
			}
		}
		if !strings.Contains(string(detail), tc.title) || !strings.Contains(string(detail), "desktopLocaleSummary(s.client_route.locale_state)") {
			t.Errorf("%s Desktop row lost route or display-language scope", tc.lang)
		}
	}
}

func TestDesktop27StartupMessage(t *testing.T) {
	settings := settingsForDesktop(&Sandbox{Locale: "ja_JP.UTF-8", Timezone: "Asia/Tokyo"}, Ports{BrowserSocks: 47000})
	for _, tc := range []struct{ lang, scope, warning, language string }{
		{"zh-CN", "进程已启动，登录页未验证", "未能保存启动时区记录", "启动语言 ja-JP"},
		{"en-US", "process started. Sign-in page unverified", "Could not save the launch time zone", "Launch language ja-JP"},
	} {
		for _, recorded := range []bool{true, false} {
			msg := settings.startMessage(tc.lang, "1.2.3", "synthetic", recorded)
			for _, want := range []string{tc.scope, tc.language, "Asia/Tokyo", "47000", "1.2.3", "synthetic"} {
				if !strings.Contains(msg, want) {
					t.Errorf("%s startup lost %s", tc.lang, want)
				}
			}
			if strings.ContainsAny(msg, "\r\n") || strings.Contains(msg, tc.warning) == recorded {
				t.Errorf("%s startup warning not in single final message", tc.lang)
			}
		}
	}
}

func TestDesktop27CachedTraffic(t *testing.T) {
	svc := rc7TestService(t)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	now := time.Now().UTC()
	for _, tc := range []struct {
		name              string
		current, degraded bool
	}{
		{"legacy", false, false},
		{"legacy failure", false, true},
		{"current", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &ClientRouteStats{DeltaOnly: tc.current, Verified: !tc.degraded, Received: 123, Vendor: 1}
			desktop := ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, OK: !tc.degraded, Status: rc7StatusHealthy, ClientRoute: c, MatchedConnections: 1}
			if tc.degraded {
				desktop.Degraded, desktop.Status, desktop.Error = true, rc7StatusDegraded, "route conflict"
			}
			surfaces := map[string]ExitSurfaceStatus{
				rc7SurfaceBrowser:       {ID: rc7SurfaceBrowser, OK: true, IP: "192.0.2.33"},
				rc7SurfaceTerminal:      {ID: rc7SurfaceTerminal, OK: true, IP: "192.0.2.33"},
				rc7SurfaceClaudeCLI:     {ID: rc7SurfaceClaudeCLI, OK: true, IP: "192.0.2.33", APIHTTPStatus: 401, Source: rc7SourceClaudePreflight},
				rc7SurfaceClaudeDesktop: desktop,
			}
			original := rc7OverallReport(sb, surfaces, 180, now)
			original.RouteRevision = svc.Store.lineRevisionCounter(sb.ID)
			original.SampleOrder, original.SampleStarted = 81, rc7FormatTime(now)
			raw, err := json.Marshal(ExitMonitorReport{BySandbox: map[string]ExitSandboxReport{sb.ID: original}})
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Store.SetSetting(exitMonitorStateKey, string(raw)); err != nil {
				t.Fatal(err)
			}
			report := svc.GetExitMonitorReport().BySandbox[sb.ID]
			for _, id := range []string{rc7SurfaceBrowser, rc7SurfaceTerminal, rc7SurfaceClaudeCLI} {
				if !reflect.DeepEqual(report.Surfaces[id], surfaces[id]) {
					t.Fatalf("client migration changed %s", id)
				}
			}
			if report.SampleOrder != original.SampleOrder || report.SampleStarted != original.SampleStarted || report.RouteRevision != original.RouteRevision {
				t.Fatal("lost sample identity")
			}
			got := report.Surfaces[rc7SurfaceClaudeDesktop]
			if tc.current {
				if !reflect.DeepEqual(got, desktop) || report.Status != rc7StatusHealthy {
					t.Fatal("current sample changed")
				}
				return
			}
			if got.OK || got.ClientRoute == nil || got.ClientRoute.Verified || got.ClientRoute.Received != 0 || got.MatchedConnections != 0 {
				t.Fatal("legacy counters credited to current sample")
			}
			if tc.degraded {
				if !got.Degraded || !report.Degraded || report.Error != "route conflict" {
					t.Fatal("lost prior route failure")
				}
			} else if got.Status != rc7StatusNotVerified || report.Status != "partial_unknown" || report.Degraded {
				t.Fatal("legacy sample was not downgraded to unknown")
			}
		})
	}
}
