package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A positive aggregate baseline needs three independent matching results.
// Only set the two non-browser fixtures. Ordering tests control the browser
// reply independently, so a late or wrong response cannot satisfy them.
func matchGuestExits28(s *Service, ip string) {
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { return ip + "\n", nil }
	rc7AIProbeHook = func(context.Context, *Service, *Sandbox) *ClaudeNetworkProbe {
		return &ClaudeNetworkProbe{State: "proxy_ok", ProxyAuthRequired: true, ProxyAuthOK: true, APIHTTPStatus: 405, EgressIP: ip}
	}
}

func exitSamples28() map[string]ExitSurfaceStatus {
	samples := map[string]ExitSurfaceStatus{}
	for _, id := range []string{rc7SurfaceBrowser, rc7SurfaceTerminal, rc7SurfaceClaudeCLI} {
		samples[id] = ExitSurfaceStatus{ID: id, IP: "192.0.2.32", OK: true, Status: rc7StatusHealthy, Source: rc7SourceClaudePreflight, APIHTTPStatus: 405, Attempts: 1}
	}
	samples[rc7SurfaceClaudeDesktop] = ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, Status: rc7StatusNotVerified, ErrorClass: rc7ErrorNotRunning}
	return samples
}

func TestExitConsistency28(t *testing.T) {
	for _, tc := range []struct {
		name, ip          string
		ok, stale, failed bool
		aggregate         string
		usable, problem   bool
	}{
		{"agree", "192.0.2.32", true, false, false, "192.0.2.32", true, false},
		{"mapped address", "::ffff:192.0.2.32", true, false, false, "192.0.2.32", true, false},
		{"different", "198.51.100.2", true, false, false, "", false, true},
		{"different families", "2001:db8::1", true, false, false, "", false, false},
		{"old browser address", "192.0.2.4", false, true, true, "", false, true},
		{"unknown with cached address", "192.0.2.32", false, true, false, "", false, false},
		{"invalid success", "", true, false, false, "", false, false},
		{"local address", "127.0.0.1", true, false, false, "", false, false},
		{"missing required", "", false, false, false, "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ss := exitSamples28()
			a := ss[rc7SurfaceBrowser]
			a.IP = tc.ip
			a.OK = tc.ok
			a.Stale = tc.stale
			a.Degraded = tc.failed
			if !tc.ok {
				a.Status = rc7StatusNotVerified
			}
			if tc.stale {
				a.LastIP = a.IP
			}
			if tc.failed {
				a.ErrorClass = ErrClassTimeout
				a.Status = rc7StatusDegraded
				a.Error = "timeout"
			}
			ss[rc7SurfaceBrowser] = a
			if tc.name == "missing required" {
				delete(ss, rc7SurfaceBrowser)
			}
			out := rc7OverallReport(&Sandbox{}, ss, 180, time.Now())
			if out.IP != tc.aggregate || out.OK != tc.usable || out.Degraded != tc.problem {
				t.Errorf("wrong aggregate ok=%v, degraded=%v, exportedAddress=%v", out.OK, out.Degraded, out.IP != "")
			}
			if tc.failed && out.ErrorClass != ErrClassTimeout {
				t.Error("lost primary cause")
			}
			if tc.name == "different" && (out.ErrorClass != "exit_mismatch" || out.Remediation == "") {
				t.Error("missing divergence details")
			}
			if ss[rc7SurfaceTerminal].IP != "192.0.2.32" {
				t.Error("source modified")
			}
		})
	}
}

func TestExitConsistency28StoredLegacy(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	ss := exitSamples28()
	a := ss[rc7SurfaceTerminal]
	a.IP = "198.51.100.7"
	ss[rc7SurfaceTerminal] = a
	old := ExitSandboxReport{SandboxID: sb.ID, CheckedAt: rc7FormatTime(time.Now()), CheckedLocale: sb.Locale, CheckedTimezone: sb.Timezone, RouteRevision: svc.Store.lineRevisionCounter(sb.ID), EgressID: sb.CustomEgressID, SampleOrder: 8, Surfaces: ss, IP: "192.0.2.32", OK: true, Status: rc7StatusHealthy}
	data, _ := json.Marshal(ExitMonitorReport{BySandbox: map[string]ExitSandboxReport{sb.ID: old}})
	if e := svc.Store.SetSetting(exitMonitorStateKey, string(data)); e != nil {
		t.Fatal(e)
	}
	got := svc.GetExitMonitorReport().BySandbox[sb.ID]
	if got.OK || !got.Degraded || got.IP != "" || got.ErrorClass != "exit_mismatch" || got.SampleOrder != 8 {
		t.Fatal("old result must not advertise one of two different exit addresses")
	}
}

func TestExitConsistency28Recovered(t *testing.T) {
	ss := exitSamples28()
	a := ss[rc7SurfaceClaudeCLI]
	a.Attempts = 3
	ss[rc7SurfaceClaudeCLI] = a
	result := rc7OverallReport(&Sandbox{}, ss, 180, time.Now())
	data, _ := json.Marshal(result)
	if !result.OK || !strings.Contains(string(data), `"recovered_after_retry":true`) {
		t.Fatal("a later success must not hide the failed attempts")
	}
}
func TestExitConsistency28IPOnlyRetry(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	count := 0
	svc.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) {
		count++
		if count == 1 {
			return "curl: (28) Operation timed out", errors.New("exit 28")
		}
		return "192.0.2.32", nil
	}
	p := ClaudeNetworkProbe{State: "proxy_ok", ProxyAuthRequired: true, ProxyAuthOK: true, Attempts: 1, APIHTTPStatus: 405}
	p.EgressIP, p.IPErrorClass = svc.measureClaudeGuestExitIP(t.Context(), sb, rc7TestGuestSpec(), &p.IPAttempts)
	rc7AIProbeHook = func(_ context.Context, _ *Service, _ *Sandbox) *ClaudeNetworkProbe { return &p }
	ss := exitSamples28()
	st := svc.probeClaudeCLISurface(t.Context(), sb)
	ss[rc7SurfaceClaudeCLI] = st
	result := rc7OverallReport(sb, ss, 180, time.Now())
	if !result.OK || !result.RecoveredAfterRetry || st.Attempts != 1 || st.IPAttempts != 2 || st.IPErrorClass != "" || count != 2 {
		t.Fatal("separate lookup count missing")
	}
}

func TestExitConsistency28UI(t *testing.T) {
	for _, lang := range []string{"en-US", "zh-CN"} {
		t.Run(lang, func(t *testing.T) {
			raw, err := workspaceAsset("app.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			_, body, ok := strings.Cut(string(raw), "function exitMonitorNotice(")
			if !ok {
				t.Fatal("notice")
			}
			body, _, ok = strings.Cut(body, "async function loadExitMonitor(")
			if !ok {
				t.Fatal("load")
			}
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader("function exitMonitorNotice(" + body + `
const assert=require("node:assert/strict");
let chip={classList:{add(){},remove(){}}}, el={},dot={}, state={};
const $=x=>x==='top-exit-ip'?el:x==='top-exit-dot'?dot:chip;
const rc7SelectedMonitorReport=r=>r.target, fmtTime=()=>"-";
const run=(t)=>{state.exitMonitor={target:t};renderExitMonitorTop();return el.textContent};
const old={ip:"OLD",last_ip:"OLD",error_class:"exit_mismatch",degraded:true};
assert.match(run(old),/Exit addresses differ|本轮出口地址不一致/);
assert.ok(!el.textContent.includes('OLD')&&dot.className.includes("warn"));
assert.match(run({...old,degraded:false,error_class:'exit_mixed_family'}),/IPv4/);
assert.ok(!el.textContent.includes('OLD'));
assert.doesNotMatch(run({ok:true,address_state:"matched",ip:"CURRENT",recovered_after_retry:true}),/Connected after retry|重试后连通/);
globalThis.window={leeDiagnostics:true};
assert.match(run({ok:true,address_state:"matched",ip:"CURRENT",recovered_after_retry:true}),/Connected after retry|重试后连通/);
assert.ok(el.textContent.includes('CURRENT')&&dot.className.includes("warn"));
assert.ok(run({ok:true,address_state:"matched",ip:"CURRENT"}).includes("CURRENT")&&dot.className.includes("ok"));
`)
			if b, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("render %v %.300s", e, b)
			}
		})
	}
}
