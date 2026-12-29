package sbx

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestExitProvider32(t *testing.T) {
	for _, mode := range []string{"concurrent", "retry", "deadline", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			run, stop := context.WithTimeout(t.Context(), 2*time.Second)
			defer stop()
			c := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
				if mode == "deadline" {
					return nil, context.DeadlineExceeded
				}
				if r.URL.Host == "ipinfo.io" {
					if mode == "retry" {
						return nil, context.DeadlineExceeded
					}
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return exitBody12("1.1.1.1")
			})}
			var m nodeMeasurements
			delay := 2 * time.Second
			if mode == "concurrent" || mode == "legacy" {
				delay = 100 * time.Millisecond
			}
			_, n, err := strictExitMeasured(run, c, delay, &m)
			d := m.snapshot(false, err)
			if mode == "deadline" {
				if err == nil || n != 3 || d.FailedReads != 3 || d.RetryReads != 2 || d.CancelledReads != 0 || d.ParallelReads != 0 {
					t.Fatalf("lost failures: %+v", d)
				}
				return
			}
			if err != nil || n != 2 {
				t.Fatalf("read count %d, err %v", n, err)
			}
			if mode == "retry" {
				if d.FailedReads != 1 || d.RetryReads != 1 || d.CancelledReads != 0 || d.ParallelReads != 0 {
					t.Fatalf("missing retry: %+v", d)
				}
			} else if d.FailedReads != 0 || d.RetryReads != 0 || d.CancelledReads != 1 || d.ParallelReads != 1 {
				t.Fatalf("wrong overlap: %+v", d)
			}
			if mode == "legacy" {
				d = nil
			}
			ok := ExitSurfaceStatus{OK: true, IP: "1.1.1.1", Attempts: 1}
			browser := ok
			browser.Attempts = n
			browser.Diagnostics = d
			r := ExitSandboxReport{RecoveredAfterRetry: true, Surfaces: map[string]ExitSurfaceStatus{rc7SurfaceBrowser: browser, rc7SurfaceTerminal: ok, rc7SurfaceClaudeCLI: ok}}
			r.compareCurrentAddresses()
			if r.AddressState != "matched" || r.RecoveredAfterRetry != (mode == "retry") {
				t.Fatalf("incorrect recovery flag: %v", r.RecoveredAfterRetry)
			}
		})
	}
}
