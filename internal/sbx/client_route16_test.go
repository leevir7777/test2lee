package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestRoute16RenderedContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for UI contract")
	}
	sb := &Sandbox{ID: "JP", Locale: "ja-JP", Timezone: "Asia/Tokyo", CustomEgressID: "fixture"}
	event := desktopRouteEvidence{Running: true, Matches: 2, StartTimezone: "Asia/Tokyo", Locale: "ja-JP", ClientRouteStats: ClientRouteStats{Samples: 25, Processes: 7, Vendor: 3, Verified: true, Received: 1024, UDP: 1, IPv6: 1}}
	browser := ExitSurfaceStatus{OK: true}
	ok := desktopSurfaceStatus(sb, event, browser)
	mixed := desktopSurfaceStatus(sb, event, ExitSurfaceStatus{Degraded: true, ErrorClass: ErrClassTimeout})
	event.Conflict = true
	rejected := desktopSurfaceStatus(sb, event, browser)
	if !ok.OK || !mixed.Degraded || rejected.OK {
		t.Fatal("bad sample")
	}
	raw, e := json.Marshal([]ExitSurfaceStatus{ok, mixed, rejected})
	if e != nil {
		t.Fatal(e)
	}
	for _, language := range []string{"zh-CN", "en-US"} {
		t.Run(language, func(t *testing.T) {
			// Exercise the exact localized scripts the backend serves. Keep
			// their bytes off the command line (Windows has a length limit).
			assets := map[string]string{}
			for _, name := range []string{"app.js", "detail.js"} {
				data, err := workspaceAsset(name, language)
				if err != nil {
					t.Fatal(err)
				}
				assets[name] = string(data)
			}
			input, err := json.Marshal(assets)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(node, filepath.Join("..", "..", "scripts", "check-route-panel.mjs"), string(raw), language)
			cmd.Stdin = bytes.NewReader(input)
			out, e := cmd.CombinedOutput()
			if e != nil {
				t.Fatalf("%v: %s", e, out)
			}
			t.Logf("%s", out)
		})
	}
	t.Log("real serialized Desktop status shown in both route panels")
}

func TestRoute16PriorLaunch(t *testing.T) {
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "route-original")
	sb.Timezone = "Asia/Tokyo"
	sb.Locale = "ja-JP"
	if e := s.Store.SaveSandbox(sb); e != nil {
		t.Fatal(e)
	}
	p := Ports{BrowserSocks: 51008}
	ev := desktopRouteEvidence{Running: true, MainPID: 37, MainStarted: 123, Locale: "ja-JP", Matches: 2, ClientRouteStats: ClientRouteStats{Verified: true, Received: 1234, Vendor: 3}}
	inspect := func() desktopRouteEvidence {
		copy := ev
		other := &Service{Store: s.Store, Paths: s.Paths}
		other.applyDesktopStart(sb, p, &copy)
		return copy
	}
	if v := inspect(); v.StartTimezone != "" || v.SettingsChanged || desktopLaunchCheck(v, sb) != nil {
		t.Fatal("legacy client assigned a timezone")
	}
	if e := s.rememberDesktopStart(sb.ID, settingsForDesktop(sb, p), ev.MainPID, ev.MainStarted); e != nil {
		t.Fatal(e)
	}
	if v := inspect(); v.StartTimezone != "Asia/Tokyo" || v.SettingsChanged || desktopLaunchCheck(v, sb) != nil {
		t.Fatal("independent caller lost launch timezone", v)
	}
	sb.Timezone = "Asia/Shanghai"
	v := inspect()
	if !v.SettingsChanged || v.StartTimezone != "Asia/Tokyo" || desktopLaunchCheck(v, sb) == nil {
		t.Fatal("stale client was reused")
	}
	st := desktopSurfaceStatus(sb, v, ExitSurfaceStatus{OK: true})
	if st.OK || !st.Degraded || st.ClientTimezone != "Asia/Tokyo" || st.ClientRoute.Verified {
		t.Fatal("false success", st)
	}
	p.BrowserSocks++
	v = inspect()
	if !v.Conflict || desktopLaunchCheck(v, sb) == nil {
		t.Fatal("bad port accepted")
	}
	p.BrowserSocks--
	ev.MainStarted++
	if v := inspect(); v.StartTimezone != "" || v.SettingsChanged {
		t.Fatal("old PID credited")
	}
	if e := s.Store.SetSetting(desktopChangedKey(sb.ID), "200"); e != nil {
		t.Fatal(e)
	}
	if v := inspect(); !v.SettingsChanged || desktopLaunchCheck(v, sb) == nil {
		t.Fatal("legacy instance allowed after settings edit")
	}
	ev.MainStarted = 201
	if v := inspect(); v.SettingsChanged {
		t.Fatal("newer client incorrectly marked stale")
	}
	if e := s.Store.SetSetting(desktopStartKey(sb.ID), "{"); e != nil {
		t.Fatal(e)
	}
	if v := inspect(); !v.Unavailable || desktopLaunchCheck(v, sb) == nil {
		t.Fatal("bad record")
	}
	t.Log("independent service, timezone edit, SOCKS mismatch, old profile, PID reuse and malformed launch record checked")
}

func TestRoute16SettingsInvalidateReport(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	matchGuestExits28(s, "192.0.2.39")
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	rc7DesktopRunningHook = func(*Service, string) bool { return false }
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo { return ExitIPInfo{OK: true, IP: "192.0.2.39"} }
	if _, e := s.CheckSandboxExitNow(context.Background(), sb.ID); e != nil {
		t.Fatal(e)
	}
	if s.GetExitMonitorReport().BySandbox[sb.ID].IP == "" {
		t.Fatal("no baseline")
	}
	sb.Timezone = "Europe/Paris"
	if e := s.Store.SaveSandbox(sb); e != nil {
		t.Fatal(e)
	}
	if v := s.GetExitMonitorReport().BySandbox[sb.ID]; v.OK || v.IP != "" || len(v.Surfaces) != 0 {
		t.Fatal("old report accepted")
	}
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		sb.Locale = "fr-FR"
		if e := s.Store.SaveSandbox(sb); e != nil {
			t.Fatal(e)
		}
		return ExitIPInfo{OK: true, IP: "192.0.2.40"}
	}
	if _, e := s.CheckSandboxExitNow(context.Background(), sb.ID); !errors.Is(e, ErrLineRevisionConflict) {
		t.Fatal("late result accepted", e)
	}
	t.Log("timezone change and language edit during sampling invalidate old monitor evidence")
}

func TestRoute16PairParallel(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	matchGuestExits28(svc, "192.0.2.10")
	a := rc7RunningSandbox(t, svc, "rc7-sbx-0111")
	b := rc7RunningSandbox(t, svc, "rc7-sbx-0222")
	rc7DesktopRunningHook = func(*Service, string) bool { return false }
	// Both clients need to be observed before either probe returns.
	entered := make(chan string, 2)
	proceed := make(chan struct{})
	rc7BrowserExitHook = func(ctx context.Context, _ *Service, sb *Sandbox) ExitIPInfo {
		entered <- sb.ID
		select {
		case <-proceed:
		case <-ctx.Done():
			return ExitIPInfo{}
		}
		return ExitIPInfo{OK: true, IP: "192.0.2.10"}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := svc.CheckAllExitNow(ctx); done <- e }()
	ids := map[string]bool{}
	for j := 0; j < 2; j++ {
		select {
		case id := <-entered:
			ids[id] = true
		case <-ctx.Done():
			cancel()
			<-done
			t.Fatal("second sandbox not observed concurrently")
		case e := <-done:
			t.Fatal("early termination", e)
		}
	}
	if !ids[a.ID] || !ids[b.ID] {
		cancel()
		<-done
		t.Fatal("wrong sandbox")
	}
	a.Timezone = "Europe/Paris"
	if e := svc.Store.SaveSandbox(a); e != nil {
		cancel()
		<-done
		t.Fatal(e)
	}
	close(proceed)
	if e := <-done; !errors.Is(e, ErrLineRevisionConflict) {
		t.Fatal("missing conflict", e)
	}
	state := svc.GetExitMonitorReport()
	if state.BySandbox[a.ID].IP != "" || state.BySandbox[b.ID].IP != "192.0.2.10" {
		t.Fatal("peer not isolated")
	}
	t.Log("overlapping samples, changed settings rejected, other sandbox committed")
}

func TestRoute16LateMonitorCannotOverwrite(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	matchGuestExits28(svc, "192.0.2.21")
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	rc7DesktopRunningHook = func(*Service, string) bool { return false }
	gate := make(chan struct{})
	arrived := make(chan struct{})
	var calls atomic.Int32
	rc7BrowserExitHook = func(ctx context.Context, _ *Service, sb *Sandbox) ExitIPInfo {
		if calls.Add(1) == 1 {
			close(arrived)
			select {
			case <-gate:
			case <-ctx.Done():
				return ExitIPInfo{}
			}
			return ExitIPInfo{OK: true, IP: "192.0.2.20"}
		}
		return ExitIPInfo{OK: true, IP: "192.0.2.21"}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := svc.CheckSandboxExitNow(ctx, sb.ID); done <- e }()
	select {
	case <-arrived:
	case <-ctx.Done():
		<-done
		t.Fatal("initial probe blocked")
	}
	_, second := svc.CheckSandboxExitNow(ctx, sb.ID)
	close(gate)
	if e := <-done; e != nil || second != nil {
		t.Fatal(e, second)
	}
	if got := svc.GetExitMonitorReport().BySandbox[sb.ID]; got.IP != "192.0.2.21" || got.SampleOrder != 2 {
		t.Fatal("slower first report won")
	}
	cancel()
	if _, e := svc.CheckSandboxExitNow(ctx, sb.ID); !errors.Is(e, context.Canceled) {
		t.Fatal("ignored cancel", e)
	}
	if calls.Load() != 2 {
		t.Fatal("canceled request started a new check")
	}
	t.Log("later manual report retained and canceled request did not start")
}
