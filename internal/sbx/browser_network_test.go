package sbx

import (
	"context"
	"errors"
	"testing"
	"time"
)

func browserOnlyMonitorFixture(t *testing.T) (*Service, *Sandbox) {
	t.Helper()
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	sb.Mode = ModeWebOnly
	if _, err := s.Store.db.Exec("UPDATE sandboxes SET mode=? WHERE id=?", sb.Mode, sb.ID); err != nil {
		t.Fatal(err)
	}
	s.runtime.runningFn = func(string) (bool, error) {
		t.Error("browser-only operation queried VM inventory")
		return false, errors.New("no VM backend")
	}
	return s, sb
}

func TestBrowserOnlyMonitor(t *testing.T) {
	s, sb := browserOnlyMonitorFixture(t)
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		return ExitIPInfo{OK: true, IP: "203.0.113.53", Source: "sandbox-strict", ProxyKind: "socks5"}
	}
	got, err := s.CheckSandboxExitNow(context.Background(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	item := got.BySandbox[sb.ID]
	if !item.OK || !item.WebOnly || item.IP != "203.0.113.53" || item.Status != rc7StatusHealthy ||
		item.AddressState != "browser_only" || len(item.Surfaces) != 1 || !item.Surfaces[rc7SurfaceBrowser].Success() {
		t.Fatalf("wrong browser network report: %+v", item)
	}
	if _, err := s.Store.db.Exec("UPDATE sandboxes SET mode=? WHERE id=?", ModeSandbox, sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.GetExitMonitorReport().BySandbox[sb.ID]; ok {
		t.Fatal("previous browser-only check survived conversion")
	}
	if _, ok := s.liveRoute(context.Background(), sb); ok {
		t.Fatal("stale mode reused the current route")
	}
	if _, err := s.checkSandboxExit(context.Background(), sb); !errors.Is(err, ErrLineRevisionConflict) {
		t.Fatalf("published stale in-flight sample: %v", err)
	}
}

func TestBrowserOnlyRejectsGuestActionsAndStaleAddress(t *testing.T) {
	s, sb := browserOnlyMonitorFixture(t)
	ctx := context.Background()
	if !sandboxView(sb).WebOnly || sandboxView(NewSandbox("full")).WebOnly {
		t.Fatal("view lost mode")
	}
	for _, check := range []func() error{
		func() error { _, err := s.SSHAccess(sb.ID); return err },
		func() error { _, err := s.LoginAccess(sb.ID, "root"); return err },
		func() error { _, err := s.runtime.RootExecContext(ctx, sb, "true"); return err },
		func() error { _, err := s.runtime.preflightRunning(ctx, sb); return err },
		func() error { return s.OpenClaudeCodeTerminal(ctx, sb.ID, nil) },
		func() error { _, err := s.OpenClaudeDesktop(sb.ID, nil); return err },
		func() error { _, err := s.StartTask(ctx, sb.ID, StartTaskRequest{}); return err },
	} {
		if err := check(); !errors.Is(err, errFullSandboxRequired) {
			t.Errorf("guest entry returned %v", err)
		}
	}
	for _, bad := range []ExitSurfaceStatus{
		{OK: true, IP: "127.0.0.1"},
		{OK: true, IP: "203.0.113.53", Stale: true},
		{OK: false, IP: "203.0.113.53", Degraded: true},
	} {
		got := rc7OverallReport(sb, map[string]ExitSurfaceStatus{rc7SurfaceBrowser: bad}, 60, time.Now())
		if got.OK || got.IP != "" || got.AddressState == "browser_only" {
			t.Fatalf("invalid browser evidence used: %+v", got)
		}
	}
	list, err := s.List()
	if err != nil || len(list) != 1 || list[0].Status == StatusRunning {
		t.Fatalf("lost proxy still reported online: %v %v", list, err)
	}
}
