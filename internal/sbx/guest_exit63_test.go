package sbx

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGuestExit63LocalFailure(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	rc7AIProbeHook = func(context.Context, *Service, *Sandbox) *ClaudeNetworkProbe {
		return &ClaudeNetworkProbe{
			State: "guest_proxy_unreachable", ErrorClass: ErrClassTimeout, Detail: "WSL 主机代理未连接", Transport: &ClaudeProbeTransport{Phase: "proxy_tcp", RC: 28},
		}
	}
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		return "LEE_IP 000 000 0.000000 0.000000 0.000000 5.000000 RC=28\n", nil
	}
	cli := s.probeClaudeCLISurface(t.Context(), sb)
	term := s.probeGuestAuthenticatedExit(t.Context(), sb, rc7SurfaceTerminal)
	for _, st := range []ExitSurfaceStatus{cli, term} {
		if st.OK || !st.Degraded || st.GuestIssue != "guest_proxy_unreachable" || st.ErrorClass != ErrClassTimeout || strings.Contains(st.Remediation, "切换线路") || !strings.Contains(st.Remediation, "WSL") {
			t.Fatal("incorrect local failure", st)
		}
	}
	browser := ExitSurfaceStatus{ID: rc7SurfaceBrowser, OK: true, IP: "203.0.113.1"}
	report := rc7OverallReport(sb, map[string]ExitSurfaceStatus{rc7SurfaceBrowser: browser, rc7SurfaceTerminal: term, rc7SurfaceClaudeCLI: cli}, 180, time.Now())
	if report.OK || report.IP != "" || !strings.Contains(report.Error, "代理") || strings.Contains(report.Remediation, "节点") {
		t.Fatal("wrong overall message", report)
	}
	reads := term.IPReads
	if len(reads) == 0 {
		t.Fatal("missing transport history")
	}
	reads[0].Transport.Connect = 200
	if failedGuestTCP(ErrClassTimeout, reads) {
		t.Fatal("an upstream failure was misclassified as local")
	}
}
