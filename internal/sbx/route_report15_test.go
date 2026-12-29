package sbx

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRoute15NoBrowserAddressInDesktop(t *testing.T) {
	sb := &Sandbox{ID: "test", CustomEgressID: "A", Locale: "ja-JP"}
	previous := ExitSurfaceStatus{IP: "192.0.2.11", LastIP: "192.0.2.11", LastGeo: "old"}
	browser := ExitSurfaceStatus{OK: true, IP: "192.0.2.10", Geo: "Example", EgressID: "A"}
	client := desktopRouteEvidence{Running: true, Matches: 1, Locale: "ja-JP", ClientRouteStats: ClientRouteStats{Vendor: 1, Verified: true, Received: 896, Samples: 3}}
	now := time.Now()
	ok := mergeExitSurface(previous, desktopSurfaceStatus(sb, client, browser), 180, now)
	if !ok.Success() || ok.Degraded || ok.IP != "" || ok.LastIP != "" || ok.Geo != "" || ok.Stale || ok.ClientRoute.Received != 896 {
		t.Fatal(ok)
	}
	failed := ExitSurfaceStatus{Degraded: true, ErrorClass: ErrClassTimeout}
	mixed := mergeExitSurface(previous, desktopSurfaceStatus(sb, client, failed), 180, now)
	if mixed.OK || !mixed.Degraded || mixed.IP != "" || !mixed.ClientRoute.Verified {
		t.Fatal(mixed)
	}
	client.OtherLocal = 1
	conflict := desktopSurfaceStatus(sb, client, browser)
	if conflict.OK || !conflict.Degraded || conflict.ClientRoute.Verified {
		t.Fatal("local route conflict")
	}
	idle := mergeExitSurface(previous, desktopSurfaceStatus(sb, desktopRouteEvidence{Running: true}, browser), 180, now)
	if idle.Success() || idle.Degraded || idle.Status != rc7StatusNotVerified || idle.IP != "" || idle.LastIP != "" {
		t.Fatal(idle)
	}
	t.Log("confirmed traffic retained on strict timeout, other-sandbox refused, idle and legacy desktop IP never promoted")
}

func TestRoute15DirtySelectionHidesEvidence(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	matchGuestExits28(s, "192.0.2.42")
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	rc7DesktopRunningHook = func(*Service, string) bool { return false }
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo { return ExitIPInfo{OK: true, IP: "192.0.2.42"} }
	first, e := s.CheckSandboxExitNow(context.Background(), sb.ID)
	if e != nil || first.BySandbox[sb.ID].IP == "" {
		t.Fatal("no baseline", e)
	}
	sb.CustomEgressID = "new"
	if e = s.Store.SaveSandbox(sb); e != nil {
		t.Fatal(e)
	}
	if r := s.GetExitMonitorReport().BySandbox[sb.ID]; r.OK || r.IP != "" || len(r.Surfaces) != 0 {
		t.Fatal("stale selection leaked", r)
	}
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		sb.CustomEgressID = "newer"
		if e := s.Store.SaveSandbox(sb); e != nil {
			t.Fatal(e)
		}
		return ExitIPInfo{OK: true, IP: "192.0.2.43"}
	}
	if _, e = s.CheckSandboxExitNow(context.Background(), sb.ID); !errors.Is(e, ErrLineRevisionConflict) {
		t.Fatal("in-flight route switch was accepted", e)
	}
	t.Log("stale and in-flight evidence both rejected after selection change")
}
