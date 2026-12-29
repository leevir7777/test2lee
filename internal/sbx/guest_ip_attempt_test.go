package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

const goodIPMeasurement = "LEE_IP 200 200 0.001000 0.200000 0.250000 0.260000 RC=0\n"
const slowIPMeasurement = "LEE_IP 000 200 0.001000 0.000000 0.000000 5.000000 RC=28\n"

func TestGuestIPAttempt35Validation(t *testing.T) {
	for _, c := range []struct {
		name, out, class string
		retry            bool
	}{
		{"ok", goodIPMeasurement + "203.0.113.30", "", false},
		{"stall", slowIPMeasurement, ErrClassTimeout, true},
		{"proxy-auth", "LEE_IP 000 407 0.001000 0.000000 0.000000 0.010000 RC=56\n", ErrClassAuth, false},
		{"proxy-policy", "LEE_IP 000 403 0.001000 0.000000 0.000000 0.010000 RC=28\n", ErrClassUpstream, false},
		{"certificate", "LEE_IP 000 200 0.001000 0.000000 0.000000 0.010000 RC=60\n", ErrClassTLS, false},
		{"provider-denied", strings.Replace(goodIPMeasurement, "200", "403", 1), ErrClassUpstream, false},
		{"provider-quota", strings.Replace(goodIPMeasurement, "200", "429", 1), ErrClassUpstream, true},
		{"proxy-quota", "LEE_IP 000 429 0.001000 0.000000 0.000000 0.010000 RC=56\n", ErrClassUpstream, false},
		{"redirect", strings.Replace(goodIPMeasurement, "200", "302", 1), ErrClassUpstream, false},
		{"no-connect", "LEE_IP 200 000 0.001000 0.200000 0.500000 0.510000 RC=0\n203.0.113.99", ErrClassProtocol, false},
		{"time-reversed", strings.Replace(goodIPMeasurement, "0.200000", "1.200000", 1), ErrClassProtocol, false},
		{"malformed", "LEE_IP 200 200 ERR=secret\n203.0.113.99", ErrClassProtocol, false},
		{"empty", "LEE_IP 200 200", ErrClassProtocol, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var row GuestIPAttempt
			body, class, retry := guestIPReply(c.out, nil, &row)
			if class != c.class || retry != c.retry || (class != "" && body != "") || (class == "" && body != "203.0.113.30") {
				t.Errorf("class %q retry %t", class, retry)
			}
			b, _ := json.Marshal(row)
			if strings.Contains(string(b), "secret") || strings.Contains(string(b), "203.0.") {
				t.Fatal("leaked raw output")
			}
		})
	}
}

func TestGuestIPAttempt35Independent(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	s.runtime.scriptFn = nil
	spec := rc7TestGuestSpec()
	ctx, cancel := context.WithTimeout(t.Context(), sandboxExitBudget)
	defer cancel()
	for _, surface := range []string{rc7SurfaceTerminal, rc7SurfaceClaudeCLI} {
		first, second := "api.ipify.org", "ip.me"
		if surface == rc7SurfaceClaudeCLI {
			first, second = "ifconfig.me", "ifconfig.co"
		}
		calls := 0
		s.runtime.guestContextFn = func(_ context.Context, _ *Sandbox, user, script string) (string, error) {
			calls++
			if user != "workspace" || !strings.Contains(script, "--config -") || !strings.Contains(script, "--noproxy ''") ||
				strings.Count(script, "proxy = \"http://") != 1 || strings.Contains(script, "--location") || strings.Contains(script, "--insecure") {
				t.Fatal("guest contract")
			}
			if calls == 1 && strings.Contains(script, "https://"+first) {
				return slowIPMeasurement, nil
			}
			if calls == 2 && strings.Contains(script, "https://"+second) {
				return goodIPMeasurement + "203.0.113.31", nil
			}
			t.Fatal("unexpected endpoint or attempt")
			return "", errors.New("bad read")
		}
		result := s.readGuestExitForSurface(ctx, sb, spec, surface)
		if result.attempts != 2 || result.firstError != ErrClassTimeout || result.ip != "203.0.113.31" || len(result.reads) != 2 || result.reads[0].Transport.Phase != "tls_pending" || result.reads[1].Transport.Phase != "response" || result.reads[0].Provider != first || result.reads[1].Provider != second {
			t.Fatal("trace did not match independent requests")
		}
	}
}

func TestGuestIPAttempt35NeverUseErrorBody(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	for _, bad := range []string{
		strings.Replace(goodIPMeasurement, "200", "403", 1) + "203.0.113.32",
		goodIPMeasurement + "127.0.0.1",
		goodIPMeasurement + "203.0.113.10\n203.0.113.32",
		goodIPMeasurement + "203.0.113.10\nLEE_IP 200 200 RC=0",
		"LEE_IP 000 407 0.001000 0.000000 0.000000 0.001000 RC=56\n203.0.113.32",
	} {
		calls := 0
		s.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) { calls++; return bad, nil }
		st := s.probeGuestAuthenticatedExit(t.Context(), sb, rc7SurfaceTerminal)
		if st.OK || st.IP != "" || calls != 1 || len(st.IPReads) != 1 || st.IPReads[0].ErrorClass == "" {
			t.Fatal("invalid guest address or rejection accepted")
		}
	}
}

func TestGuestIPAttempt35Details(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		raw, err := workspaceAsset("detail.js", lang)
		if err != nil {
			t.Fatal(err)
		}
		_, tail, ok := strings.Cut(string(raw), "function claudeTransportSummary(")
		if !ok {
			t.Fatal("summary")
		}
		block, _, ok := strings.Cut(tail, "const detailMonitorReads")
		if !ok {
			t.Fatal("panel")
		}
		cmd := exec.Command("node", "-")
		cmd.Stdin = strings.NewReader("function claudeTransportSummary(" + block + `
const assert=require('node:assert/strict');
function el(tag,attrs,...children){return {tag,attrs,children,append(child){this.children.push(child)}}}
const clientRouteSummary=()=>'',rc7ExitStatusText=()=>'';
const r=rc7ExitSurfaceRow({id:'terminal',ip_reads:[{transport:{phase:'tls_pending',connect:200,http:0,rc:28,total_ms:5000},provider:'api.ipify.org',duration_ms:5100,limit_s:5,error_class:'timeout'}]});
const text=JSON.stringify(r);
assert.ok(text.includes('details')&&text.includes('api.ipify.org')&&text.includes('CONNECT 200')&&text.includes('5100 ms / 5 s')&&text.includes('timeout'));
`)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("panel %s %v %.700s", lang, err, out)
		}
	}
}
