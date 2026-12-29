//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkbench33Geometry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		screen  workbenchScreen
		wantMax bool
	}{
		{"desktop", workbenchScreen{0, 0, 1920, 1040, 16, 39, 96}, false},
		{"laptop", workbenchScreen{0, 0, 1366, 728, 16, 39, 96}, true},
		{"scaled", workbenchScreen{0, 50, 1920, 1030, 20, 49, 120}, true},
		{"large-scaled", workbenchScreen{-2560, 0, 2560, 1550, 24, 59, 144}, false},
		{"tiny", workbenchScreen{0, 36, 800, 444, 24, 58, 144}, true},
		{"left-taskbar", workbenchScreen{75, 0, 1845, 1080, 16, 39, 96}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.screen
			p := s.layout(workbenchSize{})
			if p.maximized != tc.wantMax || p.x < s.left || p.y < s.top || p.x+p.width > s.left+s.width || p.y+p.height > s.top+s.height ||
				p.minWidth > p.width || p.minHeight > p.height || p.minWidth <= 0 || p.minHeight <= 0 {
				t.Fatalf("invalid layout %+v for %+v", p, s)
			}
			if !p.maximized {
				if client := p.preference(s); client.Width != 1440 || client.Height != 940 {
					t.Fatalf("wrong client DIP dimensions %+v", client)
				}
			}
		})
	}
}

func TestWorkbench33Focus(t *testing.T) {
	for _, test := range []struct {
		minimized, maximized bool
		want                 uintptr
	}{
		{false, true, 0}, {false, false, 0}, {true, true, swMaximize}, {true, false, swRestore},
	} {
		if got := workbenchRestoreMode(test.minimized, test.maximized); got != test.want {
			t.Fatalf("unexpected activation transition: %+v -> %v", test, got)
		}
	}
}

func TestWorkbench33SavedSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	small := workbenchScreen{0, 0, 1366, 728, 16, 39, 96}
	saved := clientPreference(1500, 900, 144, false, workbenchSize{})
	if saved.Width != 1000 || saved.Height != 600 || saved.Maximized {
		t.Fatal(saved)
	}
	if err := saveWorkbenchSize(path, saved); err != nil {
		t.Fatal(err)
	}
	if plan := small.layout(loadWorkbenchSize(path)); plan.maximized || plan.width != 1016 || plan.height != 639 {
		t.Fatalf("user restoration ignored: %+v", plan)
	}
	full := clientPreference(1920, 1000, 96, true, saved)
	if !full.Maximized || full.Width != saved.Width || full.Height != saved.Height ||
		clientPreference(0, 0, 96, false, full) != full || clientPreference(20, 10, 96, false, full) != full {
		t.Fatal("lost useful restoration size")
	}
	if err := saveWorkbenchSize(path, full); err != nil {
		t.Fatal(err)
	}
	if loadWorkbenchSize(path) != full || !small.layout(loadWorkbenchSize(path)).maximized {
		t.Fatal("lost maximized state")
	}
	huge := small.layout(workbenchSize{Width: 3839, Height: 2100})
	if huge.width > small.width || huge.height > small.height {
		t.Fatal("saved size no longer fits display")
	}
	for _, b := range []string{"invalid", "{\"width_dip\":-1,\"height_dip\":900}", "{\"width_dip\":400000,\"height_dip\":900}", string(make([]byte, 4097))} {
		if err := os.WriteFile(path, []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
		if got := loadWorkbenchSize(path); got != (workbenchSize{}) {
			t.Fatal("damaged preference accepted")
		}
	}
}
