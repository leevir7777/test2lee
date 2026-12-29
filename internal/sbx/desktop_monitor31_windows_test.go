//go:build windows

package sbx

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// No actual process or network. These are the owner rows after the native
// table parser has discarded PIDs with stale process creation times.
func TestDesktop31ConnectionPair(t *testing.T) {
	for _, kind := range []string{"current", "wrong peer", "no accept", "foreign server", "controller recycled", "helper restarted", "UDP", "other inbound", "same inbound numeric", "sing-box missing inbound"} {
		t.Run(kind, func(t *testing.T) {
			ep := netip.MustParseAddrPort
			socks := ep("127.0.0.1:4200")
			source := ep("127.0.0.1:4800")
			controller := clientSocket{pid: 30, state: tcpListening, local: ep("127.0.0.1:4201")}
			client := clientSocket{pid: 10, state: tcpConnected, local: source, peer: socks}
			server := clientSocket{pid: 30, state: tcpConnected, local: socks, peer: source}
			since := time.Now().Add(-time.Second)
			owners := map[int]int64{10: since.Add(-time.Second).UnixMilli(), 30: since.Add(-2 * time.Second).UnixMilli()}
			instance := trafficInstance{PID: 30, StartedMS: owners[30]}
			flow := desktopFlow{ID: "flow", Chains: []string{"chosen"}, Download: 123}
			flow.Start, _ = json.Marshal(since.Add(5 * time.Millisecond))
			flow.Metadata.Host, flow.Metadata.Network, flow.Metadata.SourceIP = "api.anthropic.com", "tcp", "127.0.0.1"
			flow.Metadata.SourcePort = json.RawMessage(`"4800"`)
			flow.Metadata.InboundPort = json.RawMessage(`"4200"`)
			want := false
			switch kind {
			case "current":
				want = true
			case "wrong peer":
				server.peer = ep("127.0.0.1:4801")
			case "no accept":
				server.state = tcpOpening
			case "foreign server":
				server.pid = 50
			case "controller recycled":
				owners[30]++
			case "helper restarted":
				owners[10] = since.Add(15 * time.Millisecond).UnixMilli()
			case "UDP":
				flow.Metadata.Network = "udp"
			case "other inbound":
				flow.Metadata.InboundPort = json.RawMessage("4201")
			case "same inbound numeric":
				flow.Metadata.InboundPort = json.RawMessage("4200")
				want = true
			case "sing-box missing inbound":
				flow.Metadata.InboundPort = nil
				want = true
			}
			w := trafficWindow{since: since}
			ev := desktopRouteEvidence{Running: true}
			rows := []clientSocket{client, server, controller}
			local, _ := w.sockets(&ev, rows, 4200, 4201, instance)
			w.pairDesktopSockets(local, rows, owners, instance, 4200)
			w.correlate(&ev, local, []desktopFlow{flow, flow}, "chosen")
			if want && (ev.Matches != 1 || ev.Received != 123 || ev.Vendor != 1 || ev.Conflict || ev.Unavailable) {
				t.Fatal("short paired connection lost or counted twice")
			}
			if !want && (ev.Matches != 0 || ev.Received != 0 || ev.Vendor != 0) {
				t.Fatal("unrelated bytes counted as client traffic")
			}
		})
	}
}

func TestDesktop31LateReview(t *testing.T) {
	s, sb, p := desktop30Fixture(t)
	key, ok := s.desktopRouteKey(t.Context(), sb, p)
	if !ok {
		t.Fatal("missing route")
	}
	ev := desktopRouteEvidence{MainPID: 12, MainStarted: 200, Running: true, Matches: 1, Locale: "en-US", observedRoute: key, observedPorts: p,
		ClientRouteStats: ClientRouteStats{Verified: true, DeltaOnly: true, Received: 234, Vendor: 1, WindowState: "visible"}}
	sample := desktopSurfaceStatus(sb, ev, ExitSurfaceStatus{OK: true})
	raw, err := json.Marshal(sample)
	if err != nil || !sample.OK || sample.ClientRoute.RouteEpoch == "" || strings.Contains(string(raw), key) || strings.Contains(string(raw), "synthetic-private-value") {
		t.Fatal("missing or unsafe sample epoch")
	}
	for _, state := range []string{"visible", "hidden", "minimized", "none", "multiple", "unknown", "exited"} {
		got, discarded := s.reviewDesktopSample(t.Context(), sb, sample, func(pid int, start int64) string {
			if pid != ev.MainPID || start != ev.MainStarted {
				t.Fatal("different instance reviewed")
			}
			return state
		})
		if state == "exited" {
			if !discarded || got.OK || got.ClientRoute != nil || got.MatchedConnections > 0 || got.ErrorClass != rc7ErrorNotRunning {
				t.Fatal("exited process retained successful sample")
			}
		} else if discarded || !got.OK || got.ClientRoute.WindowState != state || got.ClientRoute.Received != 234 || got.MatchedConnections != 1 {
			t.Fatal("valid routing and display state conflated", state)
		}
		if sample.ClientRoute.WindowState != "visible" {
			t.Fatal("modified prior observation")
		}
	}
	visible := func(int, int64) string { return "visible" }
	stale := sample
	stale.ClientStartedMS++
	if got, discarded := s.reviewDesktopSample(t.Context(), sb, stale, visible); !discarded || got.OK || got.ClientRoute != nil {
		t.Fatal("old sample shifted to a new process")
	}
	path := filepath.Join(s.Paths.BrowserDir(sb.ID), "host-xray-1.pid")
	rec, err := readProxyPIDRecord(path)
	if err != nil || rec == nil {
		t.Fatal("missing relay fixture")
	}
	rec.ProcessCreatedAtMS++
	if err = writeProxyPIDRecordAtomic(path, rec); err != nil {
		t.Fatal(err)
	}
	if got, discarded := s.reviewDesktopSample(t.Context(), sb, sample, visible); !discarded || got.OK || got.ClientRoute != nil || got.ErrorClass != ErrClassProxyUnverified {
		t.Fatal("proxy restart left traffic attributed to prior relay")
	}
}

func TestDesktop31WindowChoice(t *testing.T) {
	choice := desktopWindowChoice{state: "none"}
	choice.add(1, 900, 600, true, true, false)
	choice.add(2, 170, 600, false, true, false)
	if choice.handle != 0 || choice.state != "none" {
		t.Fatal("dialog or helper treated as main window")
	}
	choice.add(3, 900, 600, false, true, false)
	if choice.handle != 3 || choice.state != "visible" {
		t.Fatal("main window unrecognized")
	}
	choice.add(4, 900, 600, false, false, false)
	choice.add(5, 900, 600, false, true, false)
	if choice.handle != 0 || choice.state != "multiple" {
		t.Fatal("ambiguous window activated")
	}
	var icon, hidden desktopWindowChoice
	icon.add(6, 0, 0, false, true, true)
	hidden.add(7, 900, 600, false, false, false)
	if icon.state != "minimized" || hidden.state != "hidden" {
		t.Fatal("window state misreported")
	}
}

func TestDesktop31NewLaunchAfterCache(t *testing.T) {
	s, sb, p := desktop30Fixture(t)
	old := ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, OK: true, ClientPID: 41, ClientStartedMS: 202, MatchedConnections: 4,
		ClientLocale: "en-US", ClientTimezone: "Etc/UTC", ClientRoute: &ClientRouteStats{Verified: true, Received: 250, Vendor: 4}}
	stopped := ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, Status: rc7StatusNotVerified, ErrorClass: rc7ErrorNotRunning}
	if err := s.rememberDesktopStart(sb.ID, settingsForDesktop(sb, p), 41, 230); err != nil {
		t.Fatal(err)
	}
	inspect := func(pid int, started int64) string {
		if pid == 41 && started == 230 {
			return "visible"
		}
		return "exited"
	}
	for _, sample := range []ExitSurfaceStatus{old, stopped} {
		current, updated := s.reviewDesktopSample(t.Context(), sb, sample, inspect)
		if !updated || current.OK || current.ClientStartedMS != 230 || current.ClientPID != 41 || current.Status != rc7StatusNotVerified || current.ErrorClass != ErrClassProxyUnverified ||
			current.ClientLocale != "" || current.ClientTimezone != "" || current.MatchedConnections != 0 || current.ClientRoute == nil || current.ClientRoute.WindowState != "visible" ||
			current.ClientRoute.Verified || current.ClientRoute.Vendor != 0 || current.ClientRoute.Received != 0 {
			t.Fatal("new process was reported as stopped, or credited with the previous process's traffic")
		}
	}
	old.ClientStartedMS = 250
	if got, _ := s.reviewDesktopSample(t.Context(), sb, old, inspect); got.ClientPID != 0 || got.ErrorClass != rc7ErrorNotRunning {
		t.Fatal("old receipt restored after a newer session exited")
	}
}

func TestDesktop31ClosedWindowAndLocale(t *testing.T) {
	s, sb, _ := desktop30Fixture(t)
	for _, tc := range []struct{ language, state, notice, label string }{
		{"en-US", "none", "without a main window", "No main window found"},
		{"zh-CN", "none", "未找到可恢复的主窗口", "进程在后台，未找到主窗口"},
		{"en-US", "multiple", "multiple Claude Desktop windows", "Multiple main windows"},
		{"zh-CN", "multiple", "有多个 Claude Desktop 窗口", "有多个主窗口"},
	} {
		if err := s.Store.SetSetting(prefsKey, `{"language":"`+tc.language+`"}`); err != nil {
			t.Fatal(err)
		}
		ev := desktopRouteEvidence{Running: true, MainPID: 38, MainStarted: 99, Locale: "en-US", ClientRouteStats: ClientRouteStats{WindowState: tc.state}}
		var success bool
		wait, err := s.reuseSignedDesktop(sb, ev, nil, func(*Sandbox, desktopRouteEvidence) bool { return false }, func(string) { success = true })
		if wait != nil || err == nil || !strings.Contains(err.Error(), tc.notice) || success {
			t.Fatal("closed or ambiguous window not explained", tc.language, tc.state)
		}
		detail, e := workspaceAsset("detail.js", tc.language)
		if e != nil || !strings.Contains(string(detail), "c.window_state") || !strings.Contains(string(detail), tc.label) {
			t.Fatal("localized status missing", tc.language, tc.state)
		}
	}
	prev := ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, ClientPID: 5, ClientStartedMS: 100, ConsecutiveFailures: 4}
	cur := ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, ClientPID: 5, ClientStartedMS: 110, Status: rc7StatusDegraded}
	if got := mergeExitSurface(prev, cur, 180, time.Now()); got.ConsecutiveFailures != 1 {
		t.Fatal("prior PID failure history inherited")
	}
}
