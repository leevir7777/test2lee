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

// All provider requests terminate in a local RoundTripper. The durations
// below are Go virtual time. No sockets, real proxy or WSL are involved.
func TestBrowserExitBudget25SlowEcho(t *testing.T) {
	for _, test := range []struct {
		name  string
		short bool
		want  time.Duration
	}{
		{"launch-and-switch", true, 14 * time.Second},
		{"last-provider-needs-eighteen-seconds", false, 23 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				limits := diagnosticExitTiming(t.Context())
				if test.short {
					limits = switchExitTiming(t.Context())
					if limits.budget != 14*time.Second || limits.request != 13*time.Second ||
						limits.handshake != 11*time.Second || limits.stagger != 4*time.Second {
						t.Fatal("changed launch or switch acceptance deadlines")
					}
				} else if limits.handshake <= 18*time.Second || limits.request <= 18*time.Second ||
					limits.budget > 26*time.Second || limits.budget-2*limits.stagger <= 18*time.Second {
					t.Fatal("slow third echo cannot complete within diagnostic limits")
				}
				var finished atomic.Int32
				client := &http.Client{Timeout: limits.request, Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
					defer finished.Add(1)
					if r.URL.Host == "ip.me" {
						select {
						case <-time.After(18 * time.Second):
							return exitBody12("192.0.2.25")
						case <-r.Context().Done():
						}
					}
					<-r.Context().Done()
					return nil, r.Context().Err()
				})}
				start := time.Now()
				info, attempted, err := limits.measure(t.Context(), client, nil)
				if time.Since(start) != test.want || attempted != 3 || finished.Load() != 3 {
					t.Fatalf("duration=%s attempts=%d joined=%d", time.Since(start), attempted, finished.Load())
				}
				if test.short {
					if !errors.Is(err, context.DeadlineExceeded) || info.IP != "" {
						t.Fatal("slow echo accepted on the short path")
					}
				} else if err != nil || info.IP == "" {
					t.Fatal("slow valid result lost")
				}
				t.Logf("virtual elapsed=%s attempts=%d joined=%d", test.want, attempted, finished.Load())
			})
		})
	}
}

func TestBrowserExitBudget25Deadline(t *testing.T) {
	for _, test := range []struct {
		name        string
		outer, want time.Duration
	}{
		{"short-parent", 240 * time.Millisecond, 240 * time.Millisecond},
		{"bounded", 65 * time.Second, 26 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Include an initial delay for ownership checks.
				parent, cancel := context.WithTimeout(t.Context(), test.outer+time.Second)
				defer cancel()
				time.Sleep(time.Second)
				limits := diagnosticExitTiming(parent)
				if limits.stagger > test.want/4 || limits.request > test.want || limits.handshake > test.want {
					t.Fatal("diagnostic deadlines exceed outer limits")
				}
				start := time.Now()
				var finished atomic.Int32
				client := &http.Client{Timeout: limits.request, Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
					<-r.Context().Done()
					finished.Add(1)
					return nil, r.Context().Err()
				})}
				info, attempts, err := limits.measure(parent, client, nil)
				if info.IP != "" || !errors.Is(err, context.DeadlineExceeded) ||
					time.Since(start) != test.want || attempts != 3 || finished.Load() != 3 {
					t.Fatalf("deadline was not enforced: duration=%s attempts=%d joined=%d", time.Since(start), attempts, finished.Load())
				}
				t.Logf("virtual elapsed=%s stagger=%s attempts=%d joined=%d", test.want, limits.stagger, attempts, finished.Load())
			})
		})
	}
}

func TestBrowserExitBudget25CancelAndDenial(t *testing.T) {
	for _, kind := range []string{"before", "in-flight", "certificate", "authentication"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				limits := diagnosticExitTiming(ctx)
				var calls atomic.Int32
				client := &http.Client{Timeout: limits.request, Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
					calls.Add(1)
					switch kind {
					case "in-flight":
						cancel()
						<-r.Context().Done()
						return nil, r.Context().Err()
					case "certificate":
						return nil, errors.New("x509: unknown certificate")
					default:
						return nil, exitHTTPError(http.StatusProxyAuthRequired)
					}
				})}
				want := 1
				if kind == "before" {
					cancel()
					want = 0
				}
				info, attempts, err := limits.measure(ctx, client, nil)
				if err == nil || info.IP != "" || attempts != want || int(calls.Load()) != want {
					t.Fatal("cancelled or denied probe retried or accepted")
				}
				if ctx.Err() != nil && !errors.Is(err, context.Canceled) {
					t.Fatal("lost caller cancellation")
				}
			})
		})
	}
}

func TestBrowserExitBudget25LiveNode(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID) // no browser port
	called := false
	rc7EgressNodeProbeHook = func(ctx context.Context, _ *Service, _ string) ExitIPInfo {
		called = true
		end, ok := ctx.Deadline()
		if !ok || time.Until(end) > browserExitDiagnosticBudget {
			t.Fatal("secondary observation received a new deadline")
		}
		return ExitIPInfo{OK: true, IP: "192.0.2.25"}
	}
	got := s.probeSandboxExit(t.Context(), sb)
	if !called || !got.NodeReachable || got.OK || got.IP != "" {
		t.Fatal("secondary node result replaced a missing browser route")
	}
}
