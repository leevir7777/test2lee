package sbx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Synthetic HTTP transports and virtual time only. Never consult a real
// sandbox, alter trust settings, or send a request outside the test.
func TestExitBrowser42LateProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := manualBrowserExitTiming(t.Context())
		if limits.request != 24*time.Second || limits.handshake != 21*time.Second || limits.budget != 26*time.Second {
			t.Fatal("changed existing deadlines")
		}
		var joined atomic.Int32
		c := &http.Client{Timeout: limits.request, Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
			defer joined.Add(1)
			tr := httptrace.ContextClientTrace(req.Context())
			if req.URL.Scheme != "https" {
				return nil, errors.New("not https")
			}
			if req.URL.Host != "ipinfo.io" {
				tr.TLSHandshakeStart()
			}
			if req.URL.Host == "ip.me" || req.URL.Host == "ifconfig.me" {
				tr.TLSHandshakeDone(tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{}}}, nil)
			}
			if req.URL.String() == "https://ifconfig.me/ip" {
				select {
				case <-time.After(18750 * time.Millisecond):
					return exitBody12("203.0.113.42\n")
				case <-req.Context().Done():
				}
			}
			<-req.Context().Done()
			return nil, req.Context().Err()
		})}
		var m nodeMeasurements
		start := time.Now()
		info, n, err := limits.measure(t.Context(), c, &m)
		d := m.snapshot(false, err)
		if err != nil || info.IP != "203.0.113.42" || n != 4 || joined.Load() != 4 || len(d.Sources) != 4 || time.Since(start) != 24750*time.Millisecond || !d.TLSVerified || d.HTTPStatus != 200 {
			t.Fatalf("unexpected fallback: reads=%d joined=%d err=%v diagnostics=%+v elapsed=%s", n, joined.Load(), err, d, time.Since(start))
		}
		hosts := []string{"ipinfo.io", "api.ipify.org", "ip.me", "ifconfig.me"}
		phases := []string{"connect", "tls", "headers", "response"}
		for i, s := range d.Sources {
			if s.Provider != hosts[i] || s.Phase != phases[i] || s.ElapsedMS <= 0 {
				t.Fatalf("misattributed trace: %+v", s)
			}
		}
		if x := d.Sources[3]; x.Result != "ok" || x.HTTPStatus != 200 || x.ElapsedMS != 18750 {
			t.Fatalf("wrong provider timing %+v", x)
		}
		payload, _ := json.Marshal(d)
		if strings.Contains(string(payload), "203.0.113.42") || strings.Contains(string(payload), "https://") {
			t.Fatal("unexpected diagnostic content")
		}
		t.Logf("virtual elapsed=%s reads=%d joined=%d sources=%+v", time.Since(start), n, joined.Load(), d.Sources)
	})
}

func TestExitBrowser42Limits(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
		pass bool
	}{
		{"quick", 1, true}, {"quota", 3, false}, {"invalid", 3, false}, {"tls", 1, false}, {"denied", 1, false}, {"auth", 1, false},
		{"invalid-fourth", 4, false}, {"cancel", 1, false}, {"parent", 4, false}, {"routine", 3, false}, {"switch", 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				l := manualBrowserExitTiming(ctx)
				if tc.name == "routine" {
					l = diagnosticExitTiming(ctx)
				}
				if tc.name == "switch" {
					l.confirm = true
				}
				var joined atomic.Int32
				c := &http.Client{Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
					defer joined.Add(1)
					switch tc.name {
					case "quick":
						return exitBody12(`{"ip":"203.0.113.42"}`)
					case "invalid":
						return exitBody12("synthetic-private-detail")
					case "denied", "auth", "quota":
						resp, _ := exitBody12("synthetic-private-detail")
						resp.StatusCode = map[string]int{"denied": 403, "auth": 407, "quota": 429}[tc.name]
						return resp, nil
					case "tls":
						return nil, errors.New("x509: synthetic-private-detail")
					case "cancel":
						cancel()
					case "invalid-fourth":
						if req.URL.Host == "ifconfig.me" {
							return exitBody12("198.18.1.2")
						}
						return nil, context.DeadlineExceeded
					case "switch":
						if req.URL.Host == "ipinfo.io" {
							return exitBody12(`{"ip":"203.0.113.42"}`)
						}
					}
					<-req.Context().Done()
					return nil, req.Context().Err()
				})}
				var m nodeMeasurements
				start := time.Now()
				info, n, err := l.measure(ctx, c, &m)
				d := m.snapshot(false, err)
				if (err == nil) != tc.pass || (info.IP != "") != tc.pass || n != tc.want || int(joined.Load()) != n || time.Since(start) > 2*time.Second {
					t.Fatalf("reads=%d joined=%d elapsed=%s error=%v", n, joined.Load(), time.Since(start), err)
				}
				if tc.name == "routine" || tc.name == "switch" {
					if len(d.Sources) != 0 {
						t.Fatal("manual sources used by a routine or acceptance probe")
					}
				} else if len(d.Sources) != n {
					t.Fatal("wrong trace count")
				}
				if tc.name == "invalid-fourth" && d.Sources[3].Result != "invalid_response" {
					t.Fatal("unusable fallback response not rejected")
				}
				b, _ := json.Marshal(d)
				if strings.Contains(string(b), "synthetic-private-detail") || strings.Contains(string(b), "203.0.113.42") {
					t.Fatal("diagnostics included private input")
				}
			})
		})
	}
}
