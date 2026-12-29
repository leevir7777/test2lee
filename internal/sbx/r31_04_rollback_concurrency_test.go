package sbx

import (
	"errors"
	"sync"
	"testing"
)

// TestR3104RollbackLockSerializesConcurrentPrepareCalls proves the atomic
// cross-process update lock also serializes concurrent same-process rollback
// preparation attempts. The durable rollback job lease itself is not unified
// with app_update_jobs; see the R31-04 report boundary.
func TestR3104RollbackLockSerializesConcurrentPrepareCalls(t *testing.T) {
	svc := newR0TestService(t)
	const n = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var winner *UpdateOperation
	successes := 0
	conflicts := 0
	otherErrors := []error{}

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			op := newUpdateOperation("rollback", "0.2.30", "0.2.29", "c")
			op.ID = "r3104-rollback-" + string(rune('a'+i))
			err := svc.acquireUpdateLock(op)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
				winner = op
			case errors.Is(err, ErrUpdateAlreadyRunning):
				conflicts++
			default:
				otherErrors = append(otherErrors, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	// A lock only excludes overlapping holders. Keep it until every
	// contender has attempted acquisition, then verify that it is reusable.
	if winner != nil {
		svc.releaseUpdateLockLease(winner.ID, winner.LeaseID)
	}
	if successes != 1 {
		t.Fatalf("successful lock acquisitions = %d, want 1; conflicts=%d other=%v", successes, conflicts, otherErrors)
	}
	if conflicts != n-1 {
		t.Fatalf("conflict count = %d, want %d; other=%v", conflicts, n-1, otherErrors)
	}
	again := newUpdateOperation("rollback", "0.2.30", "0.2.29", "c")
	if err := svc.acquireUpdateLock(again); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	svc.releaseUpdateLockLease(again.ID, again.LeaseID)
	if len(otherErrors) != 0 {
		t.Fatalf("unexpected lock errors: %v", otherErrors)
	}
}

func TestR3104RollbackHTTPGateIsNonReentrantForConcurrentRequests(t *testing.T) {
	// The production handler uses TryLock. This test keeps the same-process
	// request gate honest without constructing the full admin HTTP server.
	if !rollbackRequestGate.TryLock() {
		t.Fatal("unlocked rollback request gate should be acquirable")
	}
	if rollbackRequestGate.TryLock() {
		t.Fatal("second concurrent HTTP rollback request must be rejected while first is in flight")
	}
	rollbackRequestGate.Unlock()
	if !rollbackRequestGate.TryLock() {
		t.Fatal("gate should be acquirable after release")
	}
	rollbackRequestGate.Unlock()
}
