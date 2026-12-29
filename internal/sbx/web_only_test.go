package sbx

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestLimaWebOnlyTransitions(t *testing.T) {
	browser := []string{"browser"}
	terminal := []string{"terminal"}
	both := []string{"terminal", "browser"}
	for _, tt := range []struct {
		name, from string
		old, add   []string
		only, mac  bool
		want       string
		features   []string
	}{
		{"disable guest", ModeSandbox, both, nil, true, true, ModeWebOnly, browser},
		{"explicit only", ModeSandbox, terminal, browser, true, true, ModeWebOnly, browser},
		{"add terminal", ModeWebOnly, browser, terminal, false, true, ModeSandbox, both},
		{"add desktop", ModeWebOnly, browser, []string{"desktop"}, false, true, ModeSandbox, []string{"browser", "desktop"}},
		{"idempotent", ModeWebOnly, browser, browser, false, true, ModeWebOnly, browser},
		{"legacy record", ModeSandbox, browser, browser, false, true, ModeSandbox, browser},
		{"windows preserved", ModeSandbox, terminal, browser, false, false, ModeSandbox, both},
		{"windows only unsupported", ModeSandbox, both, nil, true, false, "", nil},
		{"corrupt record", ModeWebOnly, both, terminal, false, true, "", nil},
		{"contradictory request", ModeSandbox, both, terminal, true, true, "", nil},
		{"empty addition", ModeWebOnly, browser, nil, false, true, "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fs, mode, err := featureChange(tt.from, tt.old, tt.add, tt.only, tt.mac)
			if (tt.want == "") != (err != nil) || mode != tt.want || !slices.Equal(fs, tt.features) {
				t.Fatalf("mode %q, features %v, err %v", mode, fs, err)
			}
		})
	}
}

func TestLimaWebOnlyCreationAndClone(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("browser")
	ctx := withCreationFeatures(t.Context(), []string{"browser"})
	if err := s.createSandboxRecord(ctx, sb); err != nil {
		t.Fatal(err)
	}
	clone := NewSandbox("clone")
	clone.Mode = sb.Mode
	if err := s.createSandboxRecordFrom(ctx, clone, sb.ID); err != nil {
		t.Fatal(err)
	}
	for _, box := range []*Sandbox{sb, clone} {
		row, err := s.Store.GetSandbox(box.ID)
		if err != nil || row.webOnly() != usesLima || row.Mode != box.Mode {
			t.Fatalf("wrong mode on %s, err %v", box.Name, err)
		}
		if fs, err := s.sandboxFeatures(row.ID); err != nil || !slices.Equal(fs, []string{"browser"}) {
			t.Fatalf("wrong features %v, err %v", fs, err)
		}
		if marked, err := s.firstLimaMarker(row); err != nil || marked != usesLima {
			t.Fatalf("unexpected initial marker %v, err %v", marked, err)
		}
		if raw, err := s.Store.Setting(wslPlacementPrefix + row.ID); err != nil || (raw == "") != usesLima {
			t.Fatal("wrong disk placement", err)
		}
		if err := s.Store.DeleteSandbox(row.ID); err != nil {
			t.Fatal(err)
		}
		if marked, err := s.firstLimaMarker(row); marked || err != nil {
			t.Fatal("orphaned first-use marker", err)
		}
	}
}

func TestLimaWebOnlyAtomicSwitch(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("prior")
	sb.DirectoryMapsJSON = `[{"name":"test"}]`
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	switchToBrowser := func() error {
		return s.Store.changeSandboxMode(ctx, sb, ModeWebOnly, []string{"browser"})
	}
	check := func(mode string, features []string) *Sandbox {
		t.Helper()
		row, err := s.Store.GetSandbox(sb.ID)
		if err != nil || row.Mode != mode || row.CreatedAt != sb.CreatedAt || row.DirectoryMapsJSON != sb.DirectoryMapsJSON || row.RootPassword != sb.RootPassword {
			t.Fatal("damaged original record", err)
		}
		fs, err := s.sandboxFeatures(sb.ID)
		if err != nil || !slices.Equal(fs, features) {
			t.Fatal("mode and selections disagree", err)
		}
		return row
	}
	if _, err := s.Store.db.Exec(`CREATE TRIGGER fail_switch BEFORE INSERT ON settings
		WHEN NEW.key LIKE 'sandbox.features.%' BEGIN SELECT RAISE(ABORT,'test write failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := switchToBrowser(); err == nil {
		t.Fatal("committed mode without features")
	}
	check(ModeSandbox, featureNames)
	if _, err := s.Store.db.Exec("DROP TRIGGER fail_switch"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.db.Exec("UPDATE sandboxes SET status=? WHERE id=?", StatusRunning, sb.ID); err != nil {
		t.Fatal(err)
	}
	if err := switchToBrowser(); err == nil {
		t.Fatal("stale stop accepted")
	}
	check(ModeSandbox, featureNames)
	if err := s.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if err := switchToBrowser(); err != nil {
		t.Fatal(err)
	}
	web := check(ModeWebOnly, []string{"browser"})
	if usesLima {
		if err := s.Store.SaveSandbox(sb); err == nil {
			t.Fatal("stale background save reverted mode")
		}
		check(ModeWebOnly, []string{"browser"})
	}
	if fresh, err := s.firstLimaMarker(web); fresh || err != nil {
		t.Fatal("a converted VM was treated as a new one", err)
	}
	if err := switchToBrowser(); err == nil {
		t.Fatal("stale mode accepted")
	}
	if err := s.Store.changeSandboxMode(ctx, web, ModeSandbox, []string{"terminal", "browser"}); err != nil {
		t.Fatal(err)
	}
	check(ModeSandbox, []string{"terminal", "browser"})
}

func TestLimaWebOnlyNeverReplacesGuest(t *testing.T) {
	s := newV030Service(t)
	s.runtime = &Runtime{Paths: s.Paths, limaService: s}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sb := NewSandbox("first")
	key := firstLimaPrefix + sb.ID
	if fresh, err := s.firstLimaPending(sb); fresh || err != nil {
		t.Fatal("missing marker treated as a new VM", err)
	}
	if err := s.Store.SetSetting(key, proxyGeneration(sb)); err != nil {
		t.Fatal(err)
	}
	if fresh, err := s.firstLimaPending(sb); !fresh || err != nil {
		t.Fatal("new VM was rejected", err)
	}
	stale := *sb
	stale.CreatedAt += "-reused"
	if fresh, err := s.firstLimaPending(&stale); fresh || err == nil {
		t.Fatal("reused sandbox ID inherited its predecessor's marker")
	}
	for _, path := range []string{
		filepath.Join(home, ".lee-sandbox", "lima", sb.DistroName()),
		filepath.Join(home, ".lsv", sb.DistroName()),
		s.runtime.limaLeasePath(sb),
	} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		if fresh, err := s.firstLimaPending(sb); fresh || err == nil {
			t.Fatal("unverified directory or lease ignored")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLimaWebOnlyRetainsConvertedData(t *testing.T) {
	s := newV030Service(t)
	s.runtime = &Runtime{Paths: s.Paths, limaService: s}
	// A retained VM must not be touched by any browser-only action, even
	// when the caller explicitly disables backups or asks to rebuild it.
	sb := NewSandbox("retained")
	sb.Mode = ModeWebOnly
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if usesLima {
		root, err := os.MkdirTemp("/private/tmp", "lwr")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(root) })
		t.Setenv("HOME", root)
		dir, err := limaDir(sb)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "lima.yaml"), []byte("vmType: vz\n"), 0600); err != nil {
			t.Fatal(err)
		}
		lease, _, err := limaLeaseFor(dir, sb)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(s.Paths.RuntimeDir(sb.ID), 0700); err != nil {
			t.Fatal(err)
		}
		if err := writeJSONAtomic(s.runtime.limaLeasePath(sb), lease); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteWithOptions(ctx, sb.ID, DeleteOptions{Permanent: true}, nil); err == nil {
			t.Fatal("retained guest was deleted")
		}
		if _, err := s.runtime.limaPlacement(sb); err != nil {
			t.Fatal("retained guest identity lost", err)
		}
	}
	if _, err := s.Backup(ctx, sb.ID, nil); !errors.Is(err, errFullSandboxRequired) {
		t.Fatal("web-only backup tried to use a guest", err)
	}
	if err := s.RestoreBackup(ctx, sb.ID, "test", nil); !errors.Is(err, errFullSandboxRequired) {
		t.Fatal("web-only restore tried to use a guest", err)
	}
	if _, err := s.Rebuild(ctx, sb.ID, "", nil); !errors.Is(err, errFullSandboxRequired) {
		t.Fatal("web-only rebuild tried to use a guest", err)
	}
	if err := s.UninstallRuntime(ctx, sb.ID); !errors.Is(err, errFullSandboxRequired) {
		t.Fatal("web-only uninstall tried to use a guest", err)
	}
	if _, err := s.CloneSandbox(ctx, sb.ID, "clone", true, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("web-only clone tried to copy guest files", err)
	}
	if current, err := s.Store.GetSandbox(sb.ID); err != nil || !current.webOnly() || current.CreatedAt != sb.CreatedAt {
		t.Fatal("retained owner changed", err)
	}
}

func TestLimaWebOnlyRejectsActiveNetwork(t *testing.T) {
	if !usesLima && runtime.GOOS != "windows" {
		t.Skip("requires the Windows or macOS listener checks")
	}
	s := newV030Service(t)
	sb := NewSandbox("ports")
	p, err := s.Paths.AllocatePorts()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Paths.ReleasePorts(p)
	if err := s.Paths.savePorts(sb.ID, p); err != nil {
		t.Fatal(err)
	}
	if err := s.requireIdleBrowserNetwork(sb); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.VMSocks})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := s.requireIdleBrowserNetwork(sb); err == nil {
		t.Fatal("active guest proxy ignored")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Paths.BrowserDir(sb.ID), "host-xray-test.pid"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.requireIdleBrowserNetwork(sb); !errors.Is(err, ErrProxyIdentityUnknown) {
		t.Fatal("invalid identity accepted", err)
	}
}
