package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// No native UI calls. In particular, the foreground handle here belongs to
// a synthetic, unrelated window unless the case says otherwise.
func TestBrowserShow54Windows(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		front                 uintptr
		minimized             []uintptr
		deny, stuck, vanished bool
		restores, activations []uintptr
		want                  error
	}{
		{name: "already active", front: 2},
		{name: "prefer visible", front: 88, minimized: []uintptr{1}, activations: []uintptr{2}},
		{name: "restore one", front: 88, minimized: []uintptr{1, 2}, restores: []uintptr{1}, activations: []uintptr{1}},
		{name: "foreground denied", front: 88, deny: true, activations: []uintptr{1}, want: errBrowserShowForeground},
		{name: "restore only", front: 88, minimized: []uintptr{1, 2}, restores: []uintptr{1}, deny: true, activations: []uintptr{1}, want: errBrowserShowRestored},
		{name: "restore failed", front: 88, minimized: []uintptr{1, 2}, restores: []uintptr{1}, stuck: true, want: errBrowserShowRestore},
		{name: "lost during restore", front: 88, minimized: []uintptr{1, 2}, restores: []uintptr{1}, vanished: true, want: errBrowserShowChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			views := []browserUpdateWindow{{Handle: 1, Thread: 101}, {Handle: 2, Thread: 201}}
			var restores, activations []uintptr
			front := tc.front
			ui := browserShowActions{
				valid: func(v browserUpdateWindow) bool {
					return slices.Contains(views, v) && !(tc.vanished && len(restores) > 0)
				},
				minimized: func(h uintptr) bool {
					return slices.Contains(tc.minimized, h) && (tc.stuck || !slices.Contains(restores, h))
				},
				foreground: func() uintptr { return front },
				restore:    func(h uintptr) { restores = append(restores, h) },
				activate: func(h uintptr) {
					activations = append(activations, h)
					if !tc.deny {
						front = h
					}
				},
			}
			err := ui.show(t.Context(), views)
			if !errors.Is(err, tc.want) || !slices.Equal(restores, tc.restores) || !slices.Equal(activations, tc.activations) {
				t.Fatalf("restore=%v activate=%v err=%v", restores, activations, err)
			}
		})
	}
}

func TestBrowserShow54Stale(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	view := browserUpdateWindow{Handle: 20, Thread: 30}
	ui := browserShowActions{
		valid:      func(v browserUpdateWindow) bool { return v == view },
		minimized:  func(uintptr) bool { return true },
		foreground: func() uintptr { return 0 },
		restore:    func(uintptr) { t.Fatal("restored stale window") },
		activate:   func(uintptr) { t.Fatal("activated stale window") },
	}
	if err := ui.show(ctx, nil); !errors.Is(err, errBrowserShowNoWindow) {
		t.Fatal(err)
	}
	if err := ui.show(ctx, []browserUpdateWindow{{Handle: view.Handle, Thread: view.Thread + 1}}); !errors.Is(err, errBrowserShowChanged) {
		t.Fatal(err)
	}
	ui.restore = func(uintptr) { cancel() }
	if err := ui.show(ctx, []browserUpdateWindow{view}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestBrowserShow54ReadOnly(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("offline")
	sb.Status, sb.FingerprintSeed = StatusStopped, ""
	r34must(t, s.Store.CreateSandbox(sb))
	dir := s.Paths.BrowserDir(sb.ID)
	check := func(want error) {
		t.Helper()
		if err := s.ShowBrowser(t.Context(), sb.Name); !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	}
	check(errBrowserShowMissing)
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("show created a new browser folder")
	}
	s.browserMu.Lock()
	check(ErrSandboxOpBusy)
	s.browserMu.Unlock()
	p := Ports{BrowserSocks: 31001, VMSocks: 31002, ClashAPI: 31003, SSH: 31004, Debug: 31005}
	r34must(t, s.Paths.savePorts(sb.ID, p))
	record := filepath.Join(dir, browserPIDFile)
	r34must(t, os.WriteFile(record, []byte("invalid"), 0600))
	check(errBrowserShowIdentity)
	release, err := s.acquireSandboxOpLock(sb.ID, "test-show", "")
	r34must(t, err)
	check(ErrSandboxOpBusy)
	r34must(t, release())
	release, err = acquireBrowserProfileLock(dir, "test-show", "")
	r34must(t, err)
	check(ErrSandboxOpBusy)
	r34must(t, release())
	r34must(t, os.WriteFile(record, []byte("1900000000 100"), 0600))
	// Neither a stopped sandbox nor a missing proxy may progress to any
	// window lookup or debugging connection.
	check(errBrowserShowRoute)
	sb.Status = StatusRunning
	r34must(t, s.Store.SaveSandbox(sb))
	check(errBrowserShowRoute)
	s.setBrowserCloseMark(sb.ID, &browserCloseMark{Pending: true})
	check(errBrowserShowClosing)
	s.setBrowserCloseMark(sb.ID, nil)
	for _, phase := range []string{BrowserPhaseClosing, BrowserPhasePending, BrowserPhaseFailed, "unknown"} {
		raw := jsonText(BrowserCloseState{Phase: phase})
		r34must(t, os.WriteFile(browserStatePath(dir), []byte(raw), 0600))
		check(errBrowserShowClosing)
		data, err := os.ReadFile(browserStatePath(dir))
		r34must(t, err)
		if string(data) != raw {
			t.Fatal("show altered an existing close operation")
		}
	}
	data, err := os.ReadFile(record)
	r34must(t, err)
	after, err := s.Store.GetSandbox(sb.ID)
	r34must(t, err)
	if string(data) != "1900000000 100" || after.FingerprintSeed != "" || after.UpdatedAt != sb.UpdatedAt {
		t.Fatal("show rewrote PID or sandbox state")
	}
	if _, err := os.Stat(browserProfileDir(s.Paths, sb.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("show created a new profile")
	}
}
