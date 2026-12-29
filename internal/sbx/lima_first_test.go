package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Simulate the Apple Silicon creation transaction with a private Lima home.
// No limactl, virtual machine, host registration or network is needed.
func newFirstLimaFixture(t *testing.T) (*Service, *Sandbox) {
	t.Helper()
	home := t.TempDir()
	if usesLima {
		// The native temp directory is too long for the VM's Unix sockets.
		var err error
		home, err = os.MkdirTemp("/private/tmp", "lfr")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	s := newV030Service(t)
	s.runtime = &Runtime{Paths: s.Paths, limaService: s, wslRegistrationsFn: func() ([]wsl2.Distro, error) { return nil, nil }}
	sb := NewSandbox("first-full")
	sb.Status = StatusCreating
	if err := s.insertSandboxRecord(withCreationFeatures(t.Context(), []string{"terminal"}), sb, "", true); err != nil {
		t.Fatal(err)
	}
	return s, sb
}

func TestLimaFirstFullRetry(t *testing.T) {
	s, sb := newFirstLimaFixture(t)
	failure := errors.New("temporary create failure")
	if err := s.createInitialLima(sb, func() error { return failure }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	s.fail(sb, "%s", failure)
	row, err := s.Store.GetSandbox(sb.ID)
	if err != nil || row.Status != StatusError {
		t.Fatalf("failed sandbox not retained: %v", err)
	}
	if pending, err := s.firstLimaPending(row); err != nil || !pending {
		t.Fatal("lost retry marker", err)
	}
	dir, err := limaDir(row)
	if err != nil {
		t.Fatal(err)
	}
	err = s.createInitialLima(row, func() error {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "lima.yaml"), []byte("vmType: vz\n"), 0600); err != nil {
			return err
		}
		lease, _, err := limaLeaseFor(dir, row)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(s.Paths.RuntimeDir(row.ID), 0700); err != nil {
			return err
		}
		return writeJSONAtomic(s.runtime.limaLeasePath(row), lease)
	})
	if err != nil {
		t.Fatal(err)
	}
	if marked, err := s.firstLimaMarker(row); err != nil || marked {
		t.Fatal("owned VM retained first-use marker", err)
	}
	// Simulate loss of the disk and owner file after a successful create.
	for _, path := range []string{filepath.Join(dir, "lima.yaml"), dir, s.runtime.limaLeasePath(row)} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.createInitialLima(row, func() error { t.Fatal("replaced a lost VM"); return nil }); err == nil {
		t.Fatal("lost VM treated as fresh")
	}
}

func TestLimaFirstFullRefusesUnprovenWorkspace(t *testing.T) {
	for _, tc := range []string{"partial-backup", "placement", "lease", "partial-vm", "deleted", "stale", "invalid-path", "invalid-alias"} {
		t.Run(tc, func(t *testing.T) {
			s, sb := newFirstLimaFixture(t)
			dir, err := limaDir(sb)
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "partial-backup":
				err = os.MkdirAll(filepath.Join(s.Paths.BackupsDir(sb.ID), "incomplete"), 0700)
			case "placement":
				err = s.Store.SetSetting(wslPlacementPrefix+sb.ID, jsonText(wslPlacement{Root: filepath.Dir(dir)}))
			case "lease":
				err = os.MkdirAll(s.runtime.limaLeasePath(sb), 0700)
			case "partial-vm":
				err = os.MkdirAll(dir, 0700)
			case "deleted":
				err = s.Store.DeleteSandbox(sb.ID)
			case "stale":
				sb.CreatedAt += "-other"
			case "invalid-path":
				sb.ID = "../" + sb.ID
			case "invalid-alias":
				sb.ID = "sbx-" + sb.ID[4:]
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.createInitialLima(sb, func() error { t.Fatal("unsafe workspace accepted"); return nil }); err == nil {
				t.Fatal("unsafe workspace was not rejected")
			}
		})
	}
}

func TestLimaFirstFullRequiresOwnerAndExcludesRestore(t *testing.T) {
	s, sb := newFirstLimaFixture(t)
	if err := s.createInitialLima(sb, func() error { return nil }); err == nil {
		t.Fatal("accepted a successful command without ownership proof")
	}
	if marked, err := s.firstLimaMarker(sb); err != nil || !marked {
		t.Fatal("unverified create consumed marker", err)
	}
	for _, source := range []string{"", sb.ID} {
		other := NewSandbox("restore-or-clone")
		if err := s.createSandboxRecordFrom(t.Context(), other, source); err != nil {
			t.Fatal(err)
		}
		if marked, err := s.firstLimaMarker(other); err != nil || marked {
			t.Fatal("restore or clone received a blank VM marker", err)
		}
	}
	invalid := NewSandbox("invalid")
	if err := s.insertSandboxRecord(WithWSLRoot(t.Context(), "../outside"), invalid, "", true); err == nil {
		t.Fatal("accepted a relative installation path")
	}
	if marked, err := s.firstLimaMarker(invalid); err != nil || marked {
		t.Fatal("invalid path received a marker", err)
	}
}

func TestLimaFirstFullMarkerTransaction(t *testing.T) {
	s, _ := newFirstLimaFixture(t)
	sb := NewSandbox("interrupted")
	if _, err := s.Store.db.Exec(`CREATE TRIGGER fail_selection BEFORE INSERT ON settings
		WHEN NEW.key LIKE 'sandbox.features.%' BEGIN SELECT RAISE(ABORT,'test selection write failure'); END`); err != nil {
		t.Fatal(err)
	}
	ctx := withCreationFeatures(t.Context(), []string{"terminal", "browser"})
	if err := s.insertSandboxRecord(ctx, sb, "", true); err == nil {
		t.Fatal("committed a partial selection")
	}
	if _, err := s.Store.GetSandbox(sb.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("partial sandbox record retained", err)
	}
	if marked, err := s.firstLimaMarker(sb); err != nil || marked {
		t.Fatal("orphaned first-use marker", err)
	}
}

func TestLimaVerifyGuestProxyHost(t *testing.T) {
	loop := []string{"127.0.0.1"}
	for _, tc := range []struct {
		hosts     []string
		guest     string
		arm, want bool
	}{
		{loop, limaGateway, true, true},
		{loop, "127.0.0.1", true, false},
		{loop, "192.168.5.3", true, false},
		{[]string{limaGateway}, limaGateway, true, false},
		{nil, limaGateway, true, false},
		{loop, limaGateway, false, false},
		{loop, "127.0.0.1", false, true},
		{[]string{"172.17.0.1"}, "172.17.0.1", false, true},
	} {
		if got := verifyGuestProxyHost(tc.hosts, tc.guest, tc.arm); got != tc.want {
			t.Errorf("host %v, guest %s, Apple Silicon %v: got %v", tc.hosts, tc.guest, tc.arm, got)
		}
	}
}
