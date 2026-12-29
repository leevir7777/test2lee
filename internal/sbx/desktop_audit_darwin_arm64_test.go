package sbx

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMacDesktopAuditInterrupted(t *testing.T) {
	svc := &Service{Paths: Paths{Local: t.TempDir()}}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	for issue, ctx := range map[string]context.Context{"audit_timeout": expired, "audit_cancelled": cancelled} {
		st := svc.desktopStatusContext(ctx)
		if st.Issue != issue || st.Ready || st.Installed || st.SignatureValid {
			t.Fatalf("request %s reported %+v", issue, st)
		}
	}
	if !macAuditToolUnavailable(os.ErrPermission) {
		t.Fatal("unable to execute codesign is not an invalid signature")
	}
	partial := DesktopStatus{StageRoot: "private", Exe: "private", Error: "private", Installed: true,
		Version: macDesktopVersion, Ready: true, SignatureValid: true}
	for issue, err := range map[string]error{"audit_timeout": expired.Err(), "audit_cancelled": cancelled.Err(), "audit_failed": os.ErrPermission} {
		status := interruptedMacAudit(partial, err).publicDesktopStatus()
		if status["issue"] != issue || status["error"] != macAuditMessage(issue, false) ||
			status["ready"] != false || status["package_ready"] != false || status["signature_valid"] != false || status["installed"] != true {
			t.Fatalf("partial %s result: %v", issue, status)
		}
		if data, err := json.Marshal(status); err != nil || strings.Contains(string(data), "private") {
			t.Fatalf("unsafe public audit response %s: %v", data, err)
		}
	}
}

func TestDesktopTunnelBoundariesArmRelayReview(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sb := &Sandbox{ID: "test"}
	session := &DesktopSession{State: DesktopStateRunning, PID: 12, StartedMS: 200, relay: &desktopTunnel{ctx: ctx}}
	svc := &Service{desktops: map[string]*DesktopSession{sb.ID: session}}
	st := ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, ClientPID: 12, ClientStartedMS: 200, MatchedConnections: 1,
		OK: true, Status: rc7StatusHealthy, LaunchSample: &DesktopLaunchSample{Bytes: 100},
		ClientRoute: &ClientRouteStats{Verified: true, DeltaOnly: true, Received: 100}}
	inspect := func(int, int64) string { return "visible" }
	if got, discarded := svc.reviewDesktopSample(t.Context(), sb, st, inspect); discarded || !got.OK {
		t.Fatal("valid proof discarded")
	}
	cancel()
	got, discarded := svc.reviewDesktopSample(t.Context(), sb, st, inspect)
	if !discarded || got.OK || got.Status != rc7StatusNotVerified || got.ErrorClass != ErrClassProxyUnverified ||
		got.ClientRoute != nil || got.LaunchSample != nil || got.MatchedConnections != 0 {
		t.Fatal("stale relay still shown as verified")
	}
}
