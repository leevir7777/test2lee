//go:build windows

package sbx

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A04: the Windows OS mutex is owned/released on a pinned manager thread.
// Under high contention every release must succeed (no ERROR_NOT_OWNER
// swallowed). Cross-process exclusivity is covered by the existing
// TestV030OSMutexCrossProcess; within one process the update file lock and
// fenced job lease serialize Apply callers, so the named mutex is not the
// in-process concurrency primitive.

func TestA04WindowsMutexHighContentionReleaseErrors(t *testing.T) {
	roaming := filepath.Join(t.TempDir(), "roaming")

	const workers, iterations = 12, 20
	var (
		wg         sync.WaitGroup
		releaseErr int64
		acquired   int64
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				rel, err := acquireUpdateOSMutex(roaming)
				if err != nil {
					// The manager is single-threaded and non-blocking; a
					// contended acquire is a legitimate busy retry.
					if errors.Is(err, ErrUpdateAlreadyRunning) {
						time.Sleep(time.Millisecond)
						continue
					}
					t.Errorf("unexpected mutex acquire error: %v", err)
					return
				}
				atomic.AddInt64(&acquired, 1)
				time.Sleep(time.Millisecond)
				if err := rel(); err != nil {
					atomic.AddInt64(&releaseErr, 1)
					t.Errorf("ReleaseMutex failed on pinned thread: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	if atomic.LoadInt64(&releaseErr) != 0 {
		t.Fatalf("observed %d release errors", releaseErr)
	}
	if atomic.LoadInt64(&acquired) == 0 {
		t.Fatal("no successful acquire/release cycles")
	}
}

func TestA04WindowsMutexReacquireAfterRelease(t *testing.T) {
	roaming := filepath.Join(t.TempDir(), "roaming2")
	rel1, err := acquireUpdateOSMutex(roaming)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if err := rel1(); err != nil {
		t.Fatalf("first release: %v", err)
	}
	rel2, err := acquireUpdateOSMutex(roaming)
	if err != nil {
		t.Fatalf("reacquire after release: %v", err)
	}
	if err := rel2(); err != nil {
		t.Fatalf("second release: %v", err)
	}
}
