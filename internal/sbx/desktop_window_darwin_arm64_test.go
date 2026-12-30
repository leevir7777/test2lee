//go:build darwin && arm64 && cgo

package sbx

import (
	"testing"
	"time"
)

func TestMacDesktopRestoreNeedsWindow(t *testing.T) {
	for _, tt := range []struct {
		name                  string
		request, visibleAfter int
		reused                bool
		want                  int
	}{
		{"restore-rejected", 0, 1, false, 0},
		{"no-window", 1, 0, false, 0},
		{"already-visible", 1, 1, false, 1},
		{"async-unhide", 1, 3, false, 1},
		{"async-foreground", 1, 17, false, 1},
		{"timeout", 1, 20, false, 0},
		{"pid-reused", 1, 2, true, 0},
		{"pid-reused-late", 1, 16, true, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			epoch := int64(100)
			attempts, activations := 0, 0
			got := confirmMacDesktopRestore(func() int64 { return epoch }, func(action int) int {
				switch action {
				case 1:
					activations++
					return tt.request
				case 0:
					attempts++
					if attempts == tt.visibleAfter {
						if tt.reused {
							epoch++
						}
						return 1
					}
					return 2
				default:
					t.Fatal("unexpected window action")
					return 0
				}
			}, func(time.Duration) {})
			if got != tt.want || activations != 1 || attempts > 19 || tt.request == 0 && attempts != 0 {
				t.Fatalf("got %d, activation requests %d, window checks %d", got, activations, attempts)
			}
		})
	}
}
