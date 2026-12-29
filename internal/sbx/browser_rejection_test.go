package sbx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrowserTransportRejection(t *testing.T) {
	proxy := startR07SOCKS5(t, "", "")
	for _, tc := range []struct {
		name      string
		status    int
		challenge bool
	}{
		{"denied", 403, false},
		{"limited", 429, true},
		{"challenge-truncated", 403, true},
		{"challenge-body-timeout", 403, true},
		{"challenge-oversized", 403, true},
		{"challenge-empty", 403, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var received atomic.Int32
			done := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received.Add(1)
				if tc.challenge {
					w.Header().Set("cf-mitigated", "challenge")
				}
				if tc.name != "challenge-oversized" && tc.name != "challenge-empty" {
					w.Header().Set("Content-Length", "4096")
				}
				w.WriteHeader(tc.status)
				switch tc.name {
				case "challenge-oversized":
					_, _ = w.Write([]byte(strings.Repeat("a", 1<<20+1)))
				case "challenge-empty":
				default:
					_, _ = w.Write([]byte("test"))
					w.(http.Flusher).Flush()
					if tc.name == "challenge-body-timeout" {
						select {
						case <-r.Context().Done():
						case <-done:
						}
					}
				}
			}))
			defer server.Close()
			defer close(done)
			cfg := r07CertPool(t, server)
			got := retrySandboxTransport(t.Context(), func(ctx context.Context) GuestDataPlaneResult {
				return probeSOCKS5HTTPS(ctx, proxy, "", "", server.URL, "", cfg, time.Second)
			})
			if got.OK() || got.InteractiveChallenge || got.ResponseMatched || got.ErrorClass != "origin_rejected" || got.Attempts != 1 || received.Load() != 1 || got.HTTPStatus != tc.status {
				t.Fatalf("HTTP %d class=%s ok=%v attempts=%d requests=%d", got.HTTPStatus, got.ErrorClass, got.OK(), got.Attempts, received.Load())
			}
			err := browserDataPlaneGateError(got)
			if err == nil || !strings.Contains(err.Error(), "origin_rejected") || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", tc.status)) {
				t.Fatal("missing explicit HTTP rejection")
			}
		})
	}
}

func TestBrowserTransportKnownRejectionAtDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got := retrySandboxTransport(ctx, func(context.Context) GuestDataPlaneResult {
		cancel()
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed, HTTPStatus: 403, ErrorClass: "origin_rejected"}
	})
	if got.ErrorClass != "origin_rejected" || got.Attempts != 1 || got.OK() {
		t.Fatal("denial masked by cancellation")
	}
}
