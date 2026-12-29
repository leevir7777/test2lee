package sbx

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// These temporary stores and simulated registrations are also used by
// portable session and task tests. Never query the host registry here.
func r34must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newR0TestService(t *testing.T) *Service {
	t.Helper()
	root := t.TempDir()
	store, err := OpenStore(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{Paths: Paths{Local: root, Roaming: root}, Store: store}
	t.Cleanup(func() { _ = svc.Close() })
	return svc
}

// No runtime or registration command is permitted in these fixture tests.
func storage33Fixture(t *testing.T) (*Service, *[]wsl2.Distro) {
	t.Helper()
	s := newV030Service(t)
	t.Setenv("LEE_SANDBOX_ROOTFS", filepath.Join(s.Paths.Local, "not-installed.tar"))
	rows := []wsl2.Distro{}
	s.runtime = &Runtime{
		Paths: s.Paths, wslStore: s.Store,
		wslRegistrationsFn: func() ([]wsl2.Distro, error) { return rows, nil },
		installedDistroFn: func(name string) (bool, error) {
			for _, r := range rows {
				if r.Name == name {
					return true, nil
				}
			}
			return false, nil
		},
		runningFn:    func(string) (bool, error) { return false, nil },
		unregisterFn: func(string) error { t.Fatal("unexpected unregister"); return nil },
		removeAllFn:  func(string) error { t.Fatal("unexpected host removal"); return nil },
	}
	return s, &rows
}

// Use only a temporary store and fixture registration.
func taskGuestFixture51(t *testing.T) (*Service, *Sandbox, *[]wsl2.Distro) {
	t.Helper()
	s, rows := storage33Fixture(t)
	sb := NewSandbox("task-owner-test")
	sb.Status = StatusRunning
	r34must(t, s.Store.CreateSandbox(sb))
	leaf := wslInstanceDir(filepath.Join(s.Paths.Local, "disks"), sb.ID)
	r34must(t, os.MkdirAll(leaf, 0700))
	*rows = []wsl2.Distro{{Name: sb.DistroName(), RegistrationID: "first", BasePath: leaf, Version: 2}}
	s.runtime.runningFn = func(string) (bool, error) { return true, nil }
	s.runtime.guestContextFn = func(context.Context, *Sandbox, string, string) (string, error) {
		t.Fatal("unexpected task guest access")
		return "", nil
	}
	return s, sb, rows
}
