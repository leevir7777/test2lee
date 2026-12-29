package sbx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNodeDiagnostics21(t *testing.T) {
	for _, tc := range []struct {
		label       string
		status      int
		trusted, ok bool
		attempts    int
	}{
		{"normal", 200, true, true, 1}, {"ip-quota", 429, true, true, 2}, {"denied", 403, true, false, 1}, {"redirect", 302, true, false, 1}, {"untrusted", 200, false, false, 1},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var calls atomic.Int32
			fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Host == "ipinfo.io" {
					w.WriteHeader(tc.status)
					io.WriteString(w, `{"ip":"203.0.113.12","country":"US"}`)
					return
				}
				if r.Host != "api.ipify.org" {
					t.Error("unknown provider")
				}
				io.WriteString(w, "203.0.113.12")
			}))
			defer fixture.Close()
			pool := x509.NewCertPool()
			if tc.trusted {
				pool.AddCert(fixture.Certificate())
			}
			client := &http.Client{Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", fixture.Listener.Addr().String())
				},
				TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"},
			}, Timeout: 3 * time.Second}
			var report EgressResult
			info, err := inspectNodeExit(t.Context(), client, &report, nil)
			d := report.Diagnostics
			if d == nil || d.NodeTCP || !d.TLSStarted || d.TLSVerified != tc.trusted || d.ProviderLimited != (tc.status == 429) || report.Attempts != tc.attempts || (err == nil) != tc.ok {
				t.Fatalf("invalid observation %+v attempts=%d error=%v", d, report.Attempts, err)
			}
			if tc.ok && (info.IP != "203.0.113.12" || d.HTTPStatus != 200) {
				t.Error("incorrect verified response")
			}
			if tc.trusted && !tc.ok && d.HTTPStatus != tc.status {
				t.Error("origin status lost")
			}
			if !tc.trusted && (calls.Load() != 0 || d.HTTPStatus != 0) {
				t.Error("untrusted origin reached")
			}
			if tc.trusted && int(calls.Load()) != tc.attempts {
				t.Error("metadata or provider retried")
			}
			raw, _ := json.Marshal(d)
			if strings.Contains(string(raw), "203.") || strings.Contains(string(raw), "example.com") || strings.Contains(string(raw), "ipinfo") {
				t.Error("diagnostics contain a private request value")
			}
		})
	}
}

func TestNodeDiagnosticsCancel21(t *testing.T) {
	var sampled atomic.Int32
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() })}
	var report EgressResult
	_, err := inspectNodeExit(ctx, client, &report, func() bool { sampled.Add(1); cancel(); return true })
	if !errors.Is(err, context.Canceled) || sampled.Load() != 1 || report.OK || report.Diagnostics == nil || !report.Diagnostics.NodeTCP || report.Diagnostics.TLSVerified {
		t.Fatal("TCP-only evidence must not mark the node healthy")
	}
}

func TestNodeDiagnosticsUI21(t *testing.T) {
	for _, lang := range []string{"en-US", "zh-CN"} {
		t.Run(lang, func(t *testing.T) {
			base := startTestServer(t, &english17Backend{fakeBackend: &fakeBackend{}, prefs: Prefs{Language: lang}})
			res, e := http.Get(base + "/app.js?lang=" + lang)
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			js, e := io.ReadAll(res.Body)
			if e != nil || res.StatusCode != 200 {
				t.Fatal("missing script")
			}
			_, body, ok := strings.Cut(string(js), "function exitProbeDetail(probe) {")
			if !ok {
				t.Fatal("UI helper missing")
			}
			body, _, ok = strings.Cut(body, "const activeExitChecks")
			if !ok {
				t.Fatal("unexpected helper boundary")
			}
			cmd := exec.Command("node", "-")
			cmd.Stdin = strings.NewReader("function exitProbeDetail(probe) {" + body + `
const show = (ok,d)=>exitProbeDetail({duration_ms:1420,attempts:2,ok,diagnostics:d});
const a=show(false,{node_tcp_observed:true,tls_started:true});
const b=show(true,{tls_verified:true,provider_limited:true,http_status:200});
const c=show(false,{tls_verified:true,http_status:403});
if (!a.includes("TCP")||!a.includes("TLS")||a.includes("403")||!b.includes("TLS")||b.includes("HTTP 200")||!c.includes("403"))process.exit(1);
console.log(a,b,c);`)
			out, e := cmd.Output()
			if e != nil {
				t.Fatal(e)
			}
			msg := string(out)
			t.Log(msg)
			if lang == "en-US" && (!strings.Contains(msg, "incomplete") || !strings.Contains(msg, "rate-limited") || strings.ContainsAny(msg, "查节点秒")) {
				t.Error("English diagnostics")
			}
			if lang == "zh-CN" && (!strings.Contains(msg, "未完成") || !strings.Contains(msg, "限流")) {
				t.Error("Chinese diagnostics")
			}
		})
	}
}
