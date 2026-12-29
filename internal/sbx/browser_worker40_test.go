package sbx

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestBrowserWorker40CancelledLaunch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// The nonexistent directory prevents an actual launch even before the fix.
	_, err := LaunchBrowser(ctx, nil, nil, Ports{}, filepath.Join(t.TempDir(), "missing"))
	if !errors.Is(err, context.Canceled) {
		t.Fatal("already cancelled launch still tried to create a process")
	}
}
