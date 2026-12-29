package sbx

import (
	"os"
	"strings"
	"testing"
)

// Real launch gate only. No application windows, accounts or identifiers.
func TestLiveLaunchProbe29(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if os.Getenv("LEE_QA_LAUNCH29") != "1" || len(ids) != 2 || ids[0] == ids[1] {
		t.Skip("requires two selected, running sandboxes")
	}
	if browserProbeTarget() != guestProbeTargetDefault || browserProbeNonce() != "" {
		t.Fatal("test overrides on production probe")
	}
	setR07BrowserHook(t, nil)
	s, e := OpenForCompletion()
	if e != nil {
		t.Fatal("sandbox reader")
	}
	defer s.Close()
	for i, id := range ids {
		t.Run([]string{"US", "JP"}[i], func(t *testing.T) {
			sb, e := s.Store.GetSandbox(id)
			if e != nil || sb.Status != StatusRunning {
				t.Fatal("guest required")
			}
			ports, e := s.Paths.LookupPorts(id)
			if e != nil || s.verifyLaunchRoute(sb, ports) != nil {
				t.Fatal("route unavailable")
			}
			initial, ok := s.liveRoute(t.Context(), sb)
			if !ok {
				t.Fatal("unknown route")
			}
			dp := s.verifyBrowserSOCKSDataPlane(t.Context(), sb, ports)
			t.Logf("region=%s http=%d verified=%t interactive=%t attempts=%d first=%s class=%s elapsed_ms=%d", []string{"US", "JP"}[i], dp.HTTPStatus, dp.OK(), dp.InteractiveChallenge, dp.Attempts, dp.FirstErrorClass, dp.ErrorClass, dp.ElapsedMS)
			if after, ok := s.liveRoute(t.Context(), sb); !ok || after != initial || s.verifyLaunchRoute(sb, ports) != nil {
				t.Fatal("route changed")
			}
			if !dp.OK() || !dp.ResponseMatched || dp.HTTPStatus == 0 || browserDataPlaneGateError(dp) != nil {
				t.Fatal("production preflight failed")
			}
		})
	}
}
