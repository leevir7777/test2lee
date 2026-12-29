package sbx

import (
	"os"
	"strings"
	"testing"
)

// The exact product check for a first browser and the next window, without
// creating a profile, changing a selector, or triggering a desktop launch.
func TestLiveOpenGate43(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if os.Getenv("LEE_QA_OPEN43") != "1" || len(ids) != 2 || ids[0] == ids[1] {
		t.Skip("opt in with two distinct running sandboxes")
	}
	if os.Getenv(guestBrowserProbeTargetEnv) != "" || browserProbeNonce() != "" {
		t.Fatal("probe override")
	}
	setR07BrowserHook(t, nil)
	s, e := OpenForCompletion()
	if e != nil {
		t.Fatal("no sandbox reader")
	}
	defer s.Close()
	for i, id := range ids {
		t.Run([]string{"US", "JP"}[i], func(t *testing.T) {
			ctx := t.Context()
			b, err := s.Store.GetSandbox(id)
			if err != nil || b.Status != StatusRunning {
				t.Fatal("no running sandbox")
			}
			p, err := s.Paths.LookupPorts(id)
			if err != nil || !ProxyRunning(p) || s.verifyLaunchRoute(b, p) != nil {
				t.Fatal("unverified listener")
			}
			route, ok := s.liveRoute(ctx, b)
			if !ok {
				t.Fatal("no live route")
			}
			info, err := s.browserOpenProbe(ctx, b, p, func(line string) { t.Log(line) })
			if err != nil {
				t.Fatal(err)
			}
			if info == nil || browserOpenExitGate(b, p, *info) != nil || s.confirmBrowserRoute(ctx, b, p, route) != nil {
				t.Fatal("missing evidence or changed route")
			}
			if info.Diagnostics == nil || !info.Diagnostics.TLSVerified || info.Diagnostics.HTTPStatus != 200 {
				t.Fatal("unverified HTTPS response")
			}
			t.Logf("HTTPS verified through selected sandbox SOCKS, status=200 attempts=%d elapsed_ms=%d route=unchanged", info.Attempts, info.DurationMS)
		})
	}
}
