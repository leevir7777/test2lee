package sbx

import (
	"context"
	"errors"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"net"
	"net/http/httptest"
	"os"
	"testing"
)

// Local files model a registration. No WSL command or guest is used.
func fakeShutdownGuest64(t *testing.T, s *Service, box *Sandbox, before func()) *bool {
	t.Helper()
	root := wslInstanceDir(s.Paths.RuntimesDir(), box.ID)
	r34must(t, os.MkdirAll(root, 0700))
	up := true
	s.runtime = &Runtime{Paths: s.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) {
		return []wsl2.Distro{{Name: box.DistroName(), BasePath: root, RegistrationID: "fixture", Version: 2}}, nil
	}, runningFn: func(name string) (bool, error) { return name == box.DistroName() && up, nil },
		stopFn: func(b *Sandbox) error {
			if b.ID != box.ID {
				t.Fatal("foreign sandbox")
			}
			before()
			up = false
			return nil
		}}
	return &up
}

func TestShutdownGuest64(t *testing.T) {
	for _, all := range []bool{true, false} {
		s := newFeatureService(t)
		box := newFeatureSandbox(t, s, "")
		box.Status = StatusRunning
		r34must(t, s.Store.SaveSandbox(box))
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		r34must(t, err)
		defer listener.Close()
		stopped := 0
		up := fakeShutdownGuest64(t, s, box, func() {
			stopped++
			if unlock, e := s.acquireSandboxOpLock(box.ID, "test", ""); e == nil {
				unlock()
				t.Fatal("lost lock")
			}
		})
		srv := NewServer(s)
		attempt := func() error {
			if all {
				return srv.ExitWorkbench(t.Context())
			}
			return s.Stop(t.Context(), box.ID, nil)
		}
		original := s.runtime.stopFn
		s.runtime.stopFn = func(*Sandbox) error { return nil }
		if attempt() == nil || !(*up) || srv.workbenchExiting.Load() {
			t.Fatal("unverified WSL stop")
		}
		s.runtime.stopFn = original
		r34must(t, attempt())
		current, err := s.Store.GetSandbox(box.ID)
		if err != nil || current.Status != StatusStopped || *up || stopped != 1 || srv.workbenchExiting.Load() != all {
			t.Fatal(err, stopped)
		}
		if err = listener.Close(); err != nil {
			t.Fatal("unrelated listener closed")
		}
	}
}
func TestShutdownConsent64(t *testing.T) {
	s := newFeatureService(t)
	srv, _ := NewDesktopServer(s)
	r := httptest.NewRequest("POST", "/?force=true", nil)
	confirm := srv.stopContext(r.Context()).Value(stopConfirmationKey{}).(func(string) bool)
	if confirm("A") {
		t.Fatal("force without dialog")
	}
	srv.SetDialogHandler(func(context.Context, Dialog) (DialogResult, error) {
		return DialogResult{Accepted: true}, errors.New("dialog failed")
	})
	if confirm("A") {
		t.Fatal("force with error")
	}
	if NewServer(s).stopContext(r.Context()).Value(stopConfirmationKey{}) != nil {
		t.Fatal("standalone API escalated")
	}
}

func TestShutdownForwardRetry64(t *testing.T) {
	s := newFeatureService(t)
	box := newFeatureSandbox(t, s, "")
	s.runtime = &Runtime{Paths: s.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) { return nil, nil }}
	f := &forward{done: make(chan struct{})}
	f.wg.Add(1)
	s.drainingForwards = map[string][]*forward{box.ID: {f}}
	srv := NewServer(s)
	if srv.ExitWorkbench(t.Context()) == nil || srv.workbenchExiting.Load() {
		t.Fatal("unconfirmed forward drain")
	}
	f.wg.Done()
	r34must(t, srv.ExitWorkbench(t.Context()))
}
