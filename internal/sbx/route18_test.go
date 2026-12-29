package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// Attribute timeouts without recording proxy credentials, URLs, addresses or
// response bodies. No API key, account or chat prompt is sent.
func TestLiveGuestStage18(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 || os.Getenv("LEE_QA_STAGE18") != "1" {
		t.Skip("opt-in local guest timings")
	}
	s, e := OpenWorker()
	if e != nil {
		t.Fatal("reader")
	}
	t.Cleanup(func() { s.Close() })
	s.runtime, e = NewRuntime(s.Paths)
	if e != nil {
		t.Fatal("runtime")
	}
	for i, id := range ids {
		t.Run([]string{"US", "JP"}[i], func(t *testing.T) {
			t.Parallel()
			sb, e := s.Store.GetSandbox(id)
			if e != nil || sb.Status != StatusRunning {
				t.Fatal("requires running sandbox")
			}
			host, e := s.runtime.GuestHostAddress(sb)
			if e != nil {
				t.Fatal("missing guest endpoint")
			}
			spec, e := s.guestProxySpecForHost(sb, s.kernel(sb), host)
			if e != nil || spec.Password == "" || spec.Username == "" {
				t.Fatal("proxy credential missing")
			}
			for n := 1; n <= 4; n++ {
				cmd := guestProbeCurl(spec.HTTPURL, "https://api.anthropic.com/v1/messages", "--max-time 13 -o /dev/null -w '%{http_code} %{http_connect} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}'")
				ctx, cancel := context.WithTimeout(t.Context(), 16*time.Second)
				out, err := s.rootExecGuest(ctx, sb, guestProbePrelude+guestProbeStep("AUTH", cmd))
				cancel()
				if err != nil {
					t.Fatal("probe invocation")
				}
				var origin, proxy, rc int
				var tcp, tls, first, total float64
				read, _ := fmt.Sscanf(parseSectionOutput(out)["AUTH"], "%d %d %f %f %f %f RC=%d", &origin, &proxy, &tcp, &tls, &first, &total, &rc)
				if read != 7 {
					t.Fatal("incomplete curl metadata")
				}
				t.Logf("region=%s sample=%d connect=%d origin=%d rc=%d local_tcp=%.3fs tls=%.3fs first=%.3fs total=%.3fs", []string{"US", "JP"}[i], n, proxy, origin, rc, tcp, tls, first, total)
				if proxy != 200 || origin == 0 || rc != 0 || tls <= 0 || first <= 0 {
					t.Error("request did not complete")
				}
			}
		})
	}
}

func TestRoute18TransportBudget(t *testing.T) {
	for _, tc := range []struct{ script, want string }{
		{claudeCheckCommand("http://localhost", "https://test.invalid", 13), "1) budget=6 ;; 2) budget=10 ;; *) budget=13"},
		{claudeCheckCommand("http://localhost", "https://test.invalid", 1), "1) budget=1 ;; 2) budget=1 ;; *) budget=1"},
		{guestDataPlaneCurlScript("", "http://localhost", "http://localhost", "http://localhost", "https://test.invalid", ""), "1) budget=4 ;; 2) budget=7 ;; *) budget=10"},
	} {
		if !strings.Contains(tc.script, tc.want) || !strings.Contains(tc.script, `--max-time "$budget"`) {
			t.Fatal("unexpected read budget")
		}
	}
	for _, tc := range []struct{ msg, want string }{
		{"dial tcp: i/o timeout", ErrClassTimeout},
		{"curl: (28) SSL connection timeout", ErrClassTimeout},
		{"proxy authentication failed: timeout", ErrClassAuth},
		{"curl: (60) certificate verification timeout", ErrClassTLS},
		{"TLS certificate rejected", ErrClassTLS},
		{"failed to connect: connection refused", ErrClassProxyAbsent},
	} {
		if got := classifyProxyTransportError(errors.New(tc.msg), ""); got != tc.want {
			t.Errorf("%q got %s want %s", tc.msg, got, tc.want)
		}
	}
	s := rc7TestService(t)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	spec := rc7TestGuestSpec()
	calls := 0
	s.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
		calls++
		if !strings.Contains(script, "--config -") || !strings.Contains(script, "--noproxy ''") {
			t.Fatal("lost explicit guest proxy")
		}
		if calls == 1 {
			return "", context.DeadlineExceeded
		}
		if !strings.Contains(script, "https://ifconfig.co/ip") {
			t.Fatal("missing alternate provider")
		}
		return "203.0.113.47", nil
	}
	if got := s.claudeGuestExitIP(t.Context(), sb, spec); got != "203.0.113.47" || calls != 2 {
		t.Fatal("independent IP probe did not recover", calls)
	}
	calls = 0
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		calls++
		return "", errors.New("curl: (60) certificate failed")
	}
	if got := s.claudeGuestExitIP(t.Context(), sb, spec); got != "" || calls != 1 {
		t.Fatal("certificate failure retried")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := s.claudeGuestExitIP(ctx, sb, spec); got != "" || calls != 1 {
		t.Fatal("cancelled read started")
	}
}

func TestRoute18BoundedReadFallback(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	attempts := 0
	var identity string
	s.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
		attempts++
		for _, line := range strings.Split(script, "\n") {
			if strings.HasPrefix(line, "proxy = ") {
				if identity == "" {
					identity = line
				} else if identity != line {
					t.Fatal("proxy changed")
				}
			}
		}
		if attempts < 3 {
			return "curl: (28) Operation timed out", errors.New("exit 28")
		}
		if !strings.Contains(script, "https://ipinfo.io/ip") || identity == "" {
			t.Fatal("missing explicit final read")
		}
		return "203.0.113.30", nil
	}
	st := s.probeGuestAuthenticatedExit(t.Context(), sb, rc7SurfaceTerminal)
	if !st.OK || st.Attempts != 3 || st.FirstErrorClass != ErrClassTimeout || attempts != 3 {
		t.Fatalf("expected two timeouts and verified third HTTPS read, got %s attempts=%d", st.ErrorClass, st.Attempts)
	}
}

func TestRoute18OriginRejection(t *testing.T) {
	for _, code := range []int{403, 429} {
		p := ClaudeNetworkProbe{State: "origin_rejected", APIHTTPStatus: code}
		if !p.originRejected() || !strings.Contains(p.summary(), fmt.Sprintf("HTTP %d", code)) || strings.Contains(p.summary(), "服务可达") {
			t.Fatal("unexpected origin rejection message")
		}
	}
}

func TestRoute18NoBorrowedEvidence(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	calls := 0
	s.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) { calls++; return "203.0.113.12", nil }
	rc7DesktopRunningHook = func(*Service, string) bool { return false }
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo { return ExitIPInfo{OK: true, IP: "203.0.113.14"} }
	for _, tc := range []struct {
		name          string
		code          int
		authenticated bool
		ip, status    string
	}{
		{"no API response", 0, true, "203.0.113.17", rc7StatusDegraded},
		{"anonymous", 405, false, "203.0.113.17", rc7StatusDegraded},
		{"origin denied", 403, true, "203.0.113.17", rc7StatusDegraded},
		{"limited", 429, true, "203.0.113.17", rc7StatusDegraded},
		{"missing IP", 405, true, "", rc7StatusNotVerified},
		{"complete", 405, true, "203.0.113.17", rc7StatusHealthy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = 0
			rc7AIProbeHook = func(context.Context, *Service, *Sandbox) *ClaudeNetworkProbe {
				return &ClaudeNetworkProbe{State: "proxy_ok", ProxyAuthRequired: tc.authenticated, ProxyAuthOK: tc.authenticated, APIHTTPStatus: tc.code, EgressIP: tc.ip}
			}
			report, err := s.CheckSandboxExitNow(t.Context(), sb.ID)
			if err != nil {
				t.Fatal(err)
			}
			st := report.BySandbox[sb.ID].Surfaces[rc7SurfaceClaudeCLI]
			if calls != 1 || st.Status != tc.status || st.APIHTTPStatus != tc.code || st.OK != (tc.status == rc7StatusHealthy) || st.IP == "203.0.113.12" || st.IP == "203.0.113.14" {
				t.Fatalf("terminal calls=%d invalid CLI status=%s HTTP=%d", calls, st.Status, st.APIHTTPStatus)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	before := calls
	if _, e := s.runtime.ScriptContext(ctx, sb, "exit 0"); !errors.Is(e, context.Canceled) || calls != before {
		t.Fatal("cancelled guest probe started")
	}
}

// Read-only: use the registered, already running user guests and retain
// no endpoints, credentials, IP addresses or identifiers in test output.
func TestLiveRoute18(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 || os.Getenv("LEE_QA_ROUTE18") != "1" {
		t.Skip("two running guests required")
	}
	s, err := OpenWorker()
	if err != nil {
		t.Fatal("state")
	}
	t.Cleanup(func() { s.Close() })
	s.runtime, err = NewRuntime(s.Paths)
	if err != nil {
		t.Fatal("runtime")
	}
	for i, id := range ids {
		t.Run([]string{"US", "JP"}[i], func(t *testing.T) {
			t.Parallel()
			sb, err := s.Store.GetSandbox(id)
			if err != nil || sb.Status != StatusRunning {
				t.Fatal("not running")
			}
			ctx, cancel := context.WithTimeout(t.Context(), sandboxExitBudget)
			defer cancel()
			start := time.Now()
			api := make(chan ExitSurfaceStatus, 1)
			go func() { api <- s.probeClaudeCLISurface(ctx, sb) }()
			browser := s.probeBrowserSurface(ctx, sb)
			term := s.probeGuestAuthenticatedExit(ctx, sb, rc7SurfaceTerminal)
			cli := <-api
			if tr := cli.Transport; tr != nil {
				for seq, earlier := range tr.Previous {
					t.Logf("region=%s prior=%d phase=%s connect=%d http=%d rc=%d elapsed_ms=%.1f limit_s=%d", []string{"US", "JP"}[i], seq+1, earlier.Phase, earlier.Connect, earlier.HTTP, earlier.RC, earlier.TotalMS, earlier.Limit)
				}
				t.Logf("region=%s phase=%s connect=%d http=%d rc=%d tcp_ms=%.1f tls_ms=%.1f first_ms=%.1f total_ms=%.1f", []string{"US", "JP"}[i], tr.Phase, tr.Connect, tr.HTTP, tr.RC, tr.TCPMS, tr.TLSMS, tr.FirstMS, tr.TotalMS)
			}
			t.Logf("browser=%v class=%s terminal=%v class=%s CLI=%v class=%s API=%d attempts=%d browser_reads=%d terminal_reads=%d cli_ip_reads=%d elapsed_ms=%d", browser.OK, browser.ErrorClass, term.OK, term.ErrorClass, cli.OK, cli.ErrorClass, cli.APIHTTPStatus, cli.Attempts, browser.Attempts, term.Attempts, cli.IPAttempts, time.Since(start).Milliseconds())
			if ctx.Err() != nil || !browser.OK || !term.OK || !cli.OK || cli.APIHTTPStatus == 0 || term.IP == "" || cli.IP == "" || browser.IP == "" {
				t.Fatal("incomplete evidence")
			}
			if cli.Attempts > 1 && (cli.Transport == nil || len(cli.Transport.Previous) != cli.Attempts-1) {
				t.Fatal("missing earlier request evidence")
			}
			if term.IP != cli.IP || browser.IP != term.IP {
				t.Fatal("different observed exit addresses")
			}
		})
	}
}
