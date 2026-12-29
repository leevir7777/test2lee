package sbx

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMacBundledBrowserPresentation(t *testing.T) {
	calls := 0
	err := waitArmPresentation(t.Context(), time.Second, func() (bool, error) {
		calls++
		return calls > 1, nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("initial paint: %v, %d calls", err, calls)
	}
	if err := waitArmPresentation(t.Context(), time.Millisecond, func() (bool, error) {
		return false, nil
	}); !errors.Is(err, errBrowserPresentation) {
		t.Fatalf("invisible process: %v", err)
	}
	if err := waitArmPresentation(t.Context(), time.Second, func() (bool, error) {
		return true, errBrowserShowChanged
	}); !errors.Is(err, errBrowserShowChanged) {
		t.Fatalf("stale process: %v", err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if err := waitArmPresentation(ctx, time.Second, func() (bool, error) {
		t.Fatal("read after cancellation")
		return true, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
