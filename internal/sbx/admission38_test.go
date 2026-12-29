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

func TestExit38RedialWindow(t *testing.T) {
	for _, tt := range []struct {
		name           string
		schedule       nodeExitSchedule
		limit, elapsed time.Duration
		ok             bool
	}{
		{"earlier-switch", switchExitTiming, 30 * time.Second, 14 * time.Second, false},
		{"earlier-automatic", automaticNodeTiming, 30 * time.Second, 21 * time.Second, false},
		{"redial-last", xrayAdmissionTiming, 30 * time.Second, 21 * time.Second, true},
		{"short-parent", xrayAdmissionTiming, 5 * time.Second, 5 * time.Second, false},
		{"deadline", xrayAdmissionTiming, 30 * time.Second, 22 * time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), tt.limit)
				defer cancel()
				timing := tt.schedule(ctx)
				client, err := timing.nodeClient(1)
				if err != nil {
					t.Fatal(err)
				}
				tr := client.Transport.(*http.Transport)
				if tt.ok && (tr.TLSHandshakeTimeout < 19*time.Second || client.Timeout < 19*time.Second || tr.Proxy != nil || tr.DialContext == nil) {
					t.Fatal("inconsistent proxy transport")
				}
				var closed atomic.Int32
				client.Transport = exitRound12(func(req *http.Request) (*http.Response, error) {
					defer closed.Add(1)
					if req.URL.Host == "ip.me" && tt.name != "deadline" {
						select {
						case <-time.After(18500 * time.Millisecond):
							return exitBody12("203.0.113.38")
						case <-req.Context().Done():
						}
					} else {
						<-req.Context().Done()
					}
					return nil, req.Context().Err()
				})
				t0 := time.Now()
				var report EgressResult
				info, err := timing.inspectNodeExit(ctx, client, &report, nil)
				if (err == nil) != tt.ok || (info.IP == "203.0.113.38") != tt.ok || (!tt.ok && !errors.Is(err, context.DeadlineExceeded)) || time.Since(t0) != tt.elapsed || closed.Load() != 3 || report.Attempts != 3 {
					t.Fatalf("wrong result elapsed=%s ok=%t attempts=%d closed=%d", time.Since(t0), err == nil, report.Attempts, closed.Load())
				}
				t.Logf("virtual slow echo=18.5s elapsed=%s ok=%t attempts=%d closed=%d", time.Since(t0), err == nil, report.Attempts, closed.Load())
			})
		})
	}
}
func TestExit38RedialReject(t *testing.T) {
	for _, code := range []int{403, 407} {
		timing := xrayAdmissionTiming(t.Context())
		client, err := timing.nodeClient(1)
		if err != nil {
			t.Fatal(err)
		}
		client.Transport = exitRound12(func(*http.Request) (*http.Response, error) { return nil, exitHTTPError(code) })
		var report EgressResult
		if _, err := timing.inspectNodeExit(t.Context(), client, &report, nil); err == nil || report.Attempts != 1 {
			t.Fatal("replayed denial")
		}
	}
}
