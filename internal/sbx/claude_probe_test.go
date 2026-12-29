package sbx

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const probe23Controls = "@@NOAUTH@@\n000 CONNECT=407 RC=56 ERR=\n@@WRONG@@\n000 CONNECT=403 RC=56 ERR=\n@@AUTH@@\n"

func TestPreflight23Transport(t *testing.T) {
	for _, tc := range []struct{ line, phase, state, class string }{
		{"000 000 0.000000 0.000000 0.000000 6.000111 RC=28", "proxy_tcp", "guest_proxy_unreachable", ErrClassTimeout},
		{"000 000 0.000232 0.000000 0.000000 6.000111 RC=28", "connect_pending", "upstream_unreachable", ErrClassTimeout},
		{"000 407 0.000232 0.000000 0.000000 0.004521 RC=56", "connect_rejected", "proxy_auth_failed", ErrClassAuth},
		{"000 200 0.000232 0.000000 0.000000 6.000111 RC=28", "tls_pending", "upstream_unreachable", ErrClassTimeout},
		{"000 200 0.000232 0.000000 0.000000 0.003021 RC=60", "tls_pending", "tls_failed", ErrClassTLS},
		{"000 200 0.000232 0.234056 0.000000 6.000111 RC=28", "tls_complete", "upstream_unreachable", ErrClassTimeout},
		{"200 200 0.000232 0.234056 0.500012 6.000111 RC=28", "response_incomplete", "upstream_unreachable", ErrClassTimeout},
		{"503 200 0.000232 0.234056 0.500012 0.500111 RC=0", "response", "upstream_unreachable", ErrClassUpstream},
		{"403 200 0.000232 0.234056 0.500012 0.500111 RC=0", "response", "origin_rejected", "origin_rejected"},
		{"401 200 0.000232 0.234056 0.500012 0.500111 RC=0", "response", "proxy_ok", ""},
	} {
		probe := parseClaudePreflight(probe23Controls + tc.line + " ERR=private-marker RC=0 LEE_ATTEMPTS=3\n@@LOGIN@@\nLOGIN_REQUIRED")
		if probe.Transport == nil || probe.Transport.Phase != tc.phase || probe.State != tc.state || probe.ErrorClass != tc.class || probe.Attempts != 3 || probe.LoginState != "login_required" {
			t.Errorf("phase %s got state=%s class=%s attempts=%d", tc.phase, probe.State, probe.ErrorClass, probe.Attempts)
			continue
		}
		trace := probe.Transport
		b, err := json.Marshal(probe)
		if err != nil || strings.Contains(string(b), "private-marker") || (trace.TCPMS != 0 && trace.TCPMS != 0.232) {
			t.Fatal("stderr retained or timing conversion incorrect")
		}
		t.Logf("phase=%s rc=%d connect=%d http=%d state=%s", trace.Phase, trace.RC, trace.Connect, trace.HTTP, probe.State)
	}
}

func TestPreflight23RejectIncompleteEvidence(t *testing.T) {
	offline := "@@NOAUTH@@\n000 CONNECT=000 RC=7 ERR=\n@@WRONG@@\n000 CONNECT=000 RC=7 ERR=\n@@AUTH@@\n"
	p := parseClaudePreflight(offline + "000 000 0.000000 0.000000 0.000000 0.004123 RC=7 ERR=407 RC=0")
	if p.State != "guest_proxy_unreachable" || p.ProxyReachable || p.ProxyAuthOK || p.ErrorClass != ErrClassProxyAbsent {
		t.Fatal("failed TCP connection mistaken for an authentication challenge")
	}
	p = parseClaudePreflight(strings.Replace(probe23Controls, "RC=56 ERR=", "RC=28 ERR= RC=56", 1) + "405 200 0.000333 0.020000 0.200000 0.200001 RC=0 ERR=")
	if p.State == "proxy_ok" || p.ProxyAuthOK {
		t.Fatal("unexpected pass based on a control probe stderr token")
	}
	for _, out := range []string{
		probe23Controls + "200 200 0.000333 0.000000 0.200000 0.200001 RC=0 ERR=",
		probe23Controls + "200 000 0.000333 0.020000 0.200000 0.200001 RC=0 ERR=",
		probe23Controls + "200 200 0.000333 NaN 0.200000 0.200001 RC=0 ERR=",
		probe23Controls + "200 RC=0 ERR=",
		probe23Controls + "200 200 0.000333 0.020000 0.200000 0.200001 ERR= RC=0",
		"@@AUTH@@\n200 200 0.000333 0.020000 0.200000 0.200001 RC=0 ERR=",
	} {
		p := parseClaudePreflight(out)
		if p.State == "proxy_ok" || p.ProxyAuthOK || p.APIHTTPStatus != 0 {
			t.Fatal("accepted incomplete authentication or TLS evidence")
		}
	}
	script := claudeCheckCommand("http://localhost", "https://example.invalid", 13)
	for _, marker := range []string{"%{http_code} %{http_connect} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}", "${code%% *}", "28:000|52:000|0:502|0:503|0:504"} {
		if !strings.Contains(script, marker) {
			t.Fatal("missing read-only retry/telemetry contract")
		}
	}
	if strings.Count(script, "curl -q") != 1 || strings.Contains(script, "--insecure") || strings.Contains(script, "POST") {
		t.Fatal("unexpected probe invocation")
	}
}

func TestPreflight23IPTimeoutAndRecovery(t *testing.T) {
	if sandboxExitBudget < claudeRouteBudget+guestIPBudget+5*time.Second {
		t.Fatal("insufficient IP and cleanup budget")
	}
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	n := 0
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { n++; return "", context.DeadlineExceeded }
	p := parseClaudePreflight(probe23Controls + "405 200 0.001000 0.020000 0.200000 0.200001 RC=0 ERR= LEE_ATTEMPTS=2")
	p.EgressIP, p.IPErrorClass = s.readClaudeGuestExitIP(t.Context(), sb, rc7TestGuestSpec())
	rc7AIProbeHook = func(context.Context, *Service, *Sandbox) *ClaudeNetworkProbe { return &p }
	unverified := s.probeClaudeCLISurface(t.Context(), sb)
	if n != len(guestIPReads) || unverified.OK || unverified.IPErrorClass != ErrClassTimeout || unverified.ErrorClass != ErrClassTimeout || unverified.Status != rc7StatusNotVerified || unverified.APIHTTPStatus != 405 || unverified.Transport == nil || unverified.Transport.Phase != "response" || p.State != "proxy_ok" || !p.ProxyAuthOK {
		t.Fatalf("IP timeout changed API evidence: n=%d status=%s api=%d ip=%s", n, unverified.Status, unverified.APIHTTPStatus, unverified.IPErrorClass)
	}
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { return "203.0.113.21", nil }
	p.EgressIP, p.IPErrorClass = s.readClaudeGuestExitIP(t.Context(), sb, rc7TestGuestSpec())
	ok := mergeExitSurface(unverified, s.probeClaudeCLISurface(t.Context(), sb), 60, time.Now())
	if !ok.OK || ok.Stale || ok.IPErrorClass != "" || ok.APIHTTPStatus != 405 || ok.IP != p.EgressIP {
		t.Fatal("valid IP did not recover")
	}
	next := mergeExitSurface(ok, unverified, 60, time.Now())
	if next.OK || !next.Stale || next.Status != rc7StatusNotVerified || next.IPErrorClass != ErrClassTimeout {
		t.Fatal("stale IP accepted")
	}
}
