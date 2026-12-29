package sbx

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// readyProbe issues one authenticated ready request against the in-process
// handler. It is safe to call concurrently.
func readyProbe(t *testing.T, srv *Server) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/update/ready", nil)
	req.Host = "127.0.0.1:39123"
	req.RemoteAddr = "127.0.0.1:51234"
	req.Header.Set("X-Lee-Token", "one-time-token")
	rec := httptest.NewRecorder()
	srv.buildHandler().ServeHTTP(rec, req)
	return rec
}

func healthyReadyStatus(port int, op string) UpdateReadyStatus {
	return UpdateReadyStatus{
		OK: true, PID: os.Getpid(), Port: port, Version: BuildVersion, OperationID: op,
	}
}

// R34-01: a checker invocation that was already in flight when the checker
// was replaced must not write its stale OK result back into the ready cache.
// The request that started before the replacement still receives its own
// response; the next request must observe the replacement checker.
func TestReadyCheckerInFlightResultDoesNotOverwriteReplacement(t *testing.T) {
	srv := NewServer(nil)
	srv.SetUpdateReadyToken("one-time-token")
	srv.SetReadyIdentity(39123, "op-1")

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var oldCalls atomic.Int32
	srv.SetReadyChecker(func() UpdateReadyStatus {
		oldCalls.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return healthyReadyStatus(39123, "op-1")
	})

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstDone <- readyProbe(t, srv) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("old checker never started")
	}

	var newCalls atomic.Int32
	srv.SetReadyChecker(func() UpdateReadyStatus {
		newCalls.Add(1)
		return UpdateReadyStatus{
			OK: false, PID: os.Getpid(), Port: 39123, Version: BuildVersion,
			OperationID: "op-1", Error: "legacy update auto-commit failed",
		}
	})
	close(release)

	first := <-firstDone
	if first.Code != http.StatusOK {
		t.Fatalf("in-flight request should keep its own result, status=%d body=%s", first.Code, first.Body.String())
	}

	// The old result must not have been cached: the next probe runs the new
	// checker and receives 503 rather than a cached 200.
	second := readyProbe(t, srv)
	if second.Code != http.StatusServiceUnavailable {
		t.Fatalf("replacement checker must govern new requests, status=%d body=%s", second.Code, second.Body.String())
	}
	if newCalls.Load() != 1 {
		t.Fatalf("new checker calls=%d, want 1 (stale cache write-back?)", newCalls.Load())
	}
	if oldCalls.Load() != 1 {
		t.Fatalf("old checker calls=%d, want 1", oldCalls.Load())
	}
}

// R34-01: high-concurrency polling paired with checker replacement must not
// race on the checker pointer or cache fields. Run with -race to verify.
func TestReadyCheckerConcurrentPollAndReplace(t *testing.T) {
	srv := NewServer(nil)
	srv.SetUpdateReadyToken("one-time-token")
	srv.SetReadyIdentity(39123, "op-1")
	var generation atomic.Int64
	srv.SetReadyChecker(func() UpdateReadyStatus {
		return healthyReadyStatus(39123, "op-1")
	})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				rec := readyProbe(t, srv)
				if rec.Code != http.StatusOK && rec.Code != http.StatusServiceUnavailable {
					t.Errorf("unexpected ready status %d", rec.Code)
					return
				}
			}
		}()
	}
	for i := 0; i < 20; i++ {
		g := generation.Add(1)
		srv.SetReadyChecker(func() UpdateReadyStatus {
			if g%2 == 0 {
				return healthyReadyStatus(39123, "op-1")
			}
			return UpdateReadyStatus{
				OK: false, PID: os.Getpid(), Port: 39123, Version: BuildVersion,
				OperationID: "op-1", Error: "forced failure",
			}
		})
		time.Sleep(time.Millisecond)
	}
	wg.Wait()
}
