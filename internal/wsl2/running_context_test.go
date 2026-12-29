package wsl2

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWSL24CancelledListBeforeCommand(t *testing.T) {
	// Even command lookup must be skipped for an already expired request.
	t.Setenv("SystemRoot", t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if list, err := RunningContext(ctx); list != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled list result: %v %v", list, err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	if list, err := RunningContext(expired); list != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired list result: %v %v", list, err)
	}
}
