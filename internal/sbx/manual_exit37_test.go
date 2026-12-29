package sbx

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Go advances virtual time only when all workers block. No real socket,
// proxy process, application data or external service is used here.
func TestManualExit37SlowEcho(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first bool
		want  time.Duration
	}{
		{"first-provider", true, 18 * time.Second},
		{"last-provider", false, 23 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), nodeDiagnosticBudget)
				defer cancel()
				time.Sleep(nodeCoreReadyBudget) // even a slow core leaves a full read window
				limits := diagnosticExitTiming(ctx)
				client, err := limits.nodeClient(1)
				if err != nil {
					t.Fatal(err)
				}
				tr := client.Transport.(*http.Transport)
				if limits.budget != 26*time.Second || client.Timeout != 24*time.Second || tr.TLSHandshakeTimeout != 21*time.Second || tr.DialContext == nil || tr.Proxy != nil {
					t.Fatal("temporary core does not have the runtime diagnostic transport limits")
				}
				var finished atomic.Int32
				client.Transport = exitRound12(func(r *http.Request) (*http.Response, error) {
					defer finished.Add(1)
					if (tc.first && r.URL.Host == "ipinfo.io") || (!tc.first && r.URL.Host == "ip.me") {
						select {
						case <-time.After(18 * time.Second):
							if tc.first {
								return exitBody12(`{"ip":"203.0.113.37"}`)
							}
							return exitBody12("203.0.113.37")
						case <-r.Context().Done():
						}
					}
					<-r.Context().Done()
					return nil, r.Context().Err()
				})
				var result EgressResult
				start := time.Now()
				info, err := limits.inspectNodeExit(ctx, client, &result, nil)
				elapsed := time.Since(start)
				t.Logf("virtual elapsed=%s reads=%d joined=%d success=%t", elapsed, result.Attempts, finished.Load(), err == nil)
				if elapsed != tc.want || err != nil || info.IP != "203.0.113.37" || result.Attempts != 3 || finished.Load() != 3 || result.Diagnostics.HTTPStatus != 200 {
					t.Fatalf("slow public echo lost: %v", err)
				}
			})
		})
	}
}

func TestManualExit37AutomaticBudgets(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		timing                              nodeExitSchedule
		budget, request, handshake, elapsed time.Duration
	}{
		{"auto-mihomo", automaticNodeTiming, 22 * time.Second, 13 * time.Second, 11 * time.Second, 21 * time.Second},
		{"auto-legacy", legacyAutomaticNodeTiming, 22 * time.Second, 18 * time.Second, 10 * time.Second, 22 * time.Second},
		{"non-xray-switch", switchExitTiming, 14 * time.Second, 13 * time.Second, 11 * time.Second, 14 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				limits := tc.timing(t.Context())
				client, err := limits.nodeClient(1)
				if err != nil {
					t.Fatal(err)
				}
				if limits.budget != tc.budget || client.Timeout != tc.request || client.Transport.(*http.Transport).TLSHandshakeTimeout != tc.handshake || limits.stagger != 4*time.Second {
					t.Fatal("automatic admission budget changed")
				}
				client.Transport = exitRound12(func(r *http.Request) (*http.Response, error) {
					<-r.Context().Done()
					return nil, r.Context().Err()
				})
				start := time.Now()
				var result EgressResult
				info, err := limits.inspectNodeExit(t.Context(), client, &result, nil)
				if !errors.Is(err, context.DeadlineExceeded) || info.IP != "" || time.Since(start) != tc.elapsed || result.Attempts != 3 {
					t.Fatalf("automatic deadline mismatch: elapsed=%s attempts=%d err=%v", time.Since(start), result.Attempts, err)
				}
				t.Logf("virtual elapsed=%s budget=%s request=%s handshake=%s", tc.elapsed, tc.budget, tc.request, tc.handshake)
			})
		})
	}
}

func TestManualExit37ParentDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 1400*time.Millisecond)
		defer cancel()
		time.Sleep(time.Second)
		limits := diagnosticExitTiming(ctx)
		client, err := limits.nodeClient(1)
		if err != nil {
			t.Fatal(err)
		}
		const left = 400 * time.Millisecond
		if limits.budget != left || client.Timeout != left || client.Transport.(*http.Transport).TLSHandshakeTimeout != left || limits.stagger != left/4 {
			t.Fatal("parent deadline does not cover the full check")
		}
		var finished atomic.Int32
		client.Transport = exitRound12(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			finished.Add(1)
			return nil, r.Context().Err()
		})
		var result EgressResult
		start := time.Now()
		info, err := limits.inspectNodeExit(ctx, client, &result, nil)
		if !errors.Is(err, context.DeadlineExceeded) || info.IP != "" || time.Since(start) != left || result.Attempts != 3 || finished.Load() != 3 {
			t.Fatal("deadline lost or workers left running")
		}
		t.Logf("virtual elapsed=%s joined=%d", time.Since(start), finished.Load())
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := new(Service).CheckEgress(ctx, "cancel-before-read"); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled request reached configuration lookup")
	}
}

func TestManualExit37CancelAndDenial(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		want string
	}{
		{"cancelled", 0, ErrClassCancelled},
		{"certificate", 0, ErrClassTLS},
		{"refused", 0, ErrClassProxyAbsent},
		{"authentication", 407, ErrClassAuth},
		{"authorization", 403, ErrClassUpstream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				switch tc.name {
				case "cancelled":
					cancel()
					return exitBody12(`{"ip":"203.0.113.37"}`)
				case "certificate":
					return nil, errors.New("x509: unknown certificate")
				case "refused":
					return nil, errors.New("connection refused")
				}
				resp, err := exitBody12("")
				resp.StatusCode = tc.code
				return resp, err
			})}
			var result EgressResult
			info, err := inspectNodeExit(ctx, client, &result, nil)
			if err == nil || info.IP != "" || calls.Load() != 1 || result.Attempts != 1 || result.Diagnostics.RetryReads != 0 || classifyProxyTransportError(err, "") != tc.want {
				t.Fatalf("denial lost or retried: calls=%d error=%v", calls.Load(), err)
			}
		})
	}
}

func TestManualExit37Callers(t *testing.T) {
	s, eg, _ := editFixture27(t)
	rc7SetHooks(t, s)
	for _, shorter := range []bool{false, true} {
		parent := context.WithValue(t.Context(), freshEgressProbeKey{}, true)
		if shorter {
			ctx, cancel := context.WithTimeout(parent, 10*time.Second)
			defer cancel()
			parent = ctx
		}
		calls := 0
		check := func(ctx context.Context, want time.Duration) {
			t.Helper()
			calls++
			end, ok := ctx.Deadline()
			if !ok {
				t.Fatal("missing outer deadline")
			}
			if shorter {
				if outer, _ := parent.Deadline(); !end.Equal(outer) {
					t.Fatal("short parent deadline changed")
				}
			} else if left := time.Until(end); left > want || left < want-time.Second {
				t.Fatalf("outer budget %s cannot accommodate startup and the diagnostic", left)
			}
		}
		rc7EgressNodeProbeHook = func(ctx context.Context, _ *Service, _ string) ExitIPInfo {
			check(ctx, 52*time.Second) // explicit refresh of the VLESS fixture
			return ExitIPInfo{OK: true, IP: "203.0.113.37"}
		}
		info, err := s.ExitIP(parent, "", eg.ID)
		if err != nil || !info.OK {
			t.Fatal("manual workbench probe failed")
		}
		health := s.measureLineHealth(parent, eg.ID, func(ctx context.Context, _ string) (EgressResult, error) {
			check(ctx, 34*time.Second) // line/batch health keeps the old budget
			return EgressResult{OK: true, IP: "203.0.113.37"}, nil
		})
		if !health.OK || calls != 2 {
			t.Fatal("manual workbench or line test skipped")
		}
	}
}
