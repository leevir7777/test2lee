package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Inspect the HTTP handler's deadline before it would launch any proxy.
func TestManualNode54HTTP(t *testing.T) {
	s := newV030Service(t)
	srv := NewServer(s)
	old := rc7EgressNodeProbeHook
	t.Cleanup(func() { rc7EgressNodeProbeHook = old })
	for _, tc := range []struct {
		name, link, query string
		limit, want       time.Duration
	}{
		{"manual-vless", "vless://fixture.invalid", "?refresh=1", 0, 52 * time.Second},
		{"poll-vless", "vless://fixture.invalid", "", 0, 34 * time.Second},
		{"not-manual", "vless://fixture.invalid", "?refresh=0", 0, 34 * time.Second},
		{"manual-other", "ss://fixture.invalid", "?refresh=1", 0, 34 * time.Second},
		{"parent-deadline", "vless://fixture.invalid", "?refresh=1", 7 * time.Second, 7 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := &Egress{ID: "eg_" + randomHex(8), Name: tc.name, NodeLink: tc.link, CreatedAt: now(), UpdatedAt: now()}
			r34must(t, s.Store.CreateEgress(node))
			ctx := t.Context()
			if tc.limit != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.limit)
				defer cancel()
			}
			calls := 0
			rc7EgressNodeProbeHook = func(probe context.Context, _ *Service, id string) ExitIPInfo {
				calls++
				end, ok := probe.Deadline()
				left := time.Until(end)
				t.Logf("measurement plus startup %s", left.Round(time.Second))
				if id != node.ID || !ok || left > tc.want || left < tc.want-time.Second {
					t.Fatalf("unexpected probe budget: got %s want %s", left, tc.want)
				}
				if parent, bounded := ctx.Deadline(); bounded && !end.Equal(parent) {
					t.Fatal("shorter parent changed")
				}
				return ExitIPInfo{OK: true, IP: "203.0.113.54"}
			}
			for i := 0; i < 2; i++ {
				req := httptest.NewRequestWithContext(ctx, "GET", "/api/egresses/"+node.ID+"/exit-ip"+tc.query, nil)
				req.SetPathValue("id", node.ID)
				w := httptest.NewRecorder()
				srv.getEgressExitIP(w, req)
				var response struct{ Exit ExitIPInfo }
				r34must(t, json.Unmarshal(w.Body.Bytes(), &response))
				if w.Code != 200 || !response.Exit.OK || response.Exit.IP != "203.0.113.54" {
					t.Fatalf("unexpected workbench response: %d", w.Code)
				}
			}
			if tc.query == "?refresh=1" && calls != 2 || tc.query != "?refresh=1" && calls != 1 {
				t.Fatalf("cache policy changed: calls=%d", calls)
			}
		})
	}
}

// Advance Go virtual time with a synthetic RoundTripper. No sockets, public
// echo service, or helper process. Exercise the actual schedule and reader.
func TestManualNode54SlowEcho(t *testing.T) {
	for _, provider := range []string{"api.ipify.org", "ip.me"} {
		t.Run(provider, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				budget, schedule := nodeDiagnosticPlan(&Egress{NodeLink: " VLESS://fixture.invalid"}, true)
				ctx, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				time.Sleep(nodeCoreReadyBudget)
				limits := schedule(ctx)
				client, err := limits.nodeClient(1)
				r34must(t, err)
				transport := client.Transport.(*http.Transport)
				if limits != (sandboxExitTiming{budget: 44 * time.Second, handshake: 44 * time.Second, request: 44 * time.Second, stagger: 2500 * time.Millisecond}) ||
					client.Timeout != limits.request || transport.TLSHandshakeTimeout != limits.handshake || transport.Proxy != nil || transport.DialContext == nil {
					t.Fatalf("invalid transport or changed providers: %+v", limits)
				}
				const lag = 35309 * time.Millisecond
				var startTimes sync.Map
				var joined atomic.Int32
				start := time.Now()
				client.Transport = exitRound12(func(r *http.Request) (*http.Response, error) {
					defer joined.Add(1)
					startTimes.Store(r.URL.Host, time.Since(start))
					if r.URL.Host == provider {
						select {
						case <-time.After(lag):
							return exitBody12("203.0.113.54")
						case <-r.Context().Done():
						}
					}
					<-r.Context().Done()
					return nil, r.Context().Err()
				})
				var result EgressResult
				info, err := limits.inspectNodeExit(ctx, client, &result, nil)
				r34must(t, err)
				applyExitInfo(&result, info)
				for i, host := range []string{"ipinfo.io", "api.ipify.org", "ip.me"} {
					observed, ok := startTimes.Load(host)
					if !ok || observed != time.Duration(i)*limits.stagger {
						t.Fatalf("provider %s offset: %v", host, observed)
					}
				}
				offset, _ := startTimes.Load(provider)
				t.Logf("virtual after startup=%s successful read=%s joined=%d attempts=%d", time.Since(start), lag, joined.Load(), result.Attempts)
				if !result.OK || result.IP != "203.0.113.54" || result.Diagnostics.HTTPStatus != 200 || result.Attempts != 3 ||
					joined.Load() != 3 || time.Since(start) != offset.(time.Duration)+lag {
					t.Fatal("slow reply lost or workers not joined")
				}
			})
		})
	}
}

func TestManualNode54Limits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		want  error
	}{
		{"short-parent", 1200 * time.Millisecond, context.DeadlineExceeded},
		{"cancel", 700 * time.Millisecond, context.Canceled},
		{"stall", 44 * time.Second, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				budget, schedule := nodeDiagnosticPlan(&Egress{NodeLink: "vless://fixture.invalid"}, true)
				if tc.name == "short-parent" {
					budget = tc.delay
				}
				ctx, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				if tc.name == "cancel" {
					time.AfterFunc(tc.delay, cancel)
				}
				limits := schedule(ctx)
				if limits.budget != min(budget, 44*time.Second) || limits.handshake != limits.budget || limits.request != limits.budget || limits.stagger != min(limits.budget/4, 2500*time.Millisecond) {
					t.Fatal("caller limit not applied to transport")
				}
				var joined atomic.Int32
				client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
					defer joined.Add(1)
					<-r.Context().Done()
					return nil, r.Context().Err()
				})}
				var result EgressResult
				start := time.Now()
				info, err := limits.inspectNodeExit(ctx, client, &result, nil)
				if !errors.Is(err, tc.want) || time.Since(start) != tc.delay || info.IP != "" || int(joined.Load()) != result.Attempts {
					t.Fatalf("elapsed=%s attempts=%d joined=%d err=%v", time.Since(start), result.Attempts, joined.Load(), err)
				}
			})
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := new(Service).CheckManualEgress(ctx, "cancel-before-read"); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled CLI check reached storage")
	}
}

func TestManualNode54Refusal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  int
		class string
	}{
		{"certificate", 0, ErrClassTLS},
		{"auth", 407, ErrClassAuth},
		{"refused", 403, ErrClassUpstream},
		{"private-address", 200, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, schedule := nodeDiagnosticPlan(&Egress{NodeLink: "vless://fixture.invalid"}, true)
			var attempts atomic.Int32
			client := &http.Client{Transport: exitRound12(func(*http.Request) (*http.Response, error) {
				attempts.Add(1)
				if tc.code == 0 {
					return nil, errors.New("x509: unknown certificate")
				}
				resp, err := exitBody12("127.0.0.1")
				resp.StatusCode = tc.code
				return resp, err
			})}
			var result EgressResult
			info, err := schedule(t.Context()).inspectNodeExit(t.Context(), client, &result, nil)
			if err == nil || info.IP != "" || result.OK || attempts.Load() > 3 ||
				tc.class != "" && (attempts.Load() != 1 || classifyProxyTransportError(err, "") != tc.class) {
				t.Fatalf("unexpected acceptance or retry: attempts=%d err=%v", attempts.Load(), err)
			}
		})
	}
}

func TestManualNode54Unchanged(t *testing.T) {
	for _, manual := range []bool{true, false} {
		for _, link := range []string{"", "ss://fixture.invalid", "vless://fixture.invalid"} {
			if manual && isVLESSLink(link) {
				continue
			}
			budget, schedule := nodeDiagnosticPlan(&Egress{NodeLink: link}, manual)
			if budget != 34*time.Second || schedule(t.Context()) != diagnosticExitTiming(t.Context()) {
				t.Fatal("extended unrelated node check")
			}
		}
	}
	auto := xrayAdmissionTiming(t.Context())
	if auto.budget != 22*time.Second || auto.request != 22*time.Second || auto.handshake != 21*time.Second || auto.stagger != 1250*time.Millisecond {
		t.Fatal("automatic Xray budget changed")
	}
}
