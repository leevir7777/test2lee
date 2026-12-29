package sbx

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func rebuild38Fixture(t *testing.T) (*Service, *Sandbox, string) {
	t.Helper()
	s, rows := storage33Fixture(t)
	sb := NewSandbox("rebuild-38")
	root := filepath.Join(s.Paths.Local, "WSL 存储")
	r34must(t, s.createSandboxRecord(WithWSLRoot(t.Context(), root), sb))
	leaf := wslInstanceDir(root, sb.ID)
	disk := filepath.Join(leaf, "ext4.vhdx")
	r34must(t, os.MkdirAll(leaf, 0700))
	r34must(t, os.WriteFile(disk, []byte("fixture only"), 0600))
	id, err := wslDirIdentity(leaf)
	r34must(t, err)
	*rows = []wsl2.Distro{{RegistrationID: "fixture", Name: sb.DistroName(), BasePath: leaf, Version: 2}}
	r34must(t, s.runtime.saveWSLPlacement(sb.ID, wslPlacement{Root: root, DirectoryID: id, RegistrationID: "fixture"}))
	s.runtime.stopFn = func(*Sandbox) error { t.Fatal("unexpected stop"); return nil }
	s.runtime.deleteHook = func(*Sandbox, bool) error { t.Fatal("unexpected removal"); return nil }
	s.runtime.createHook = func(context.Context, *Sandbox, Ports, io.Writer) error { t.Fatal("unexpected import"); return nil }
	t.Cleanup(func() {
		if raw, e := os.ReadFile(disk); e != nil || string(raw) != "fixture only" {
			t.Error("fixture disk changed")
		}
	})
	return s, sb, filepath.Join(s.Paths.Local, "rootfs.tar.gz")
}

func TestWSLRebuild38ImageGate(t *testing.T) {
	for _, kind := range []string{"missing", "truncated", "corrupt-source-with-cache", "vhdx", "part", "cancelled", "valid"} {
		t.Run(kind, func(t *testing.T) {
			s, sb, image := rebuild38Fixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			data := rootfs21Gzip(t, tarBytes())
			switch kind {
			case "missing":
			case "truncated":
				rootfs21Write(t, image, data[:len(data)-6])
			case "corrupt-source-with-cache":
				rootfs21Write(t, image, data)
				cached, err := PrepareImportTar(ctx, s.Paths, image, nil)
				r34must(t, err)
				rootfs21Write(t, cached+".part", tarBytes())
				data[len(data)-8] ^= 1
				rootfs21Write(t, image, data)
				defer func() {
					if !rootfsLooksComplete(cached) {
						t.Fatal("prior cache lost")
					}
				}()
			case "vhdx":
				image += ".vhdx"
				rootfs21Write(t, image, tarBytes())
			case "part":
				image += ".part"
				rootfs21Write(t, image, tarBytes())
			default:
				rootfs21Write(t, image, data)
			}
			t.Setenv("LEE_SANDBOX_ROOTFS", image)
			if kind == "cancelled" {
				cancel()
			}
			calls := 0
			old := rebuildBackupWorkspace
			t.Cleanup(func() { rebuildBackupWorkspace = old })
			rebuildBackupWorkspace = func(*Service, *Sandbox) (*BackupInfo, error) {
				calls++
				return nil, errors.New("controlled snapshot checkpoint")
			}
			_, err := s.Rebuild(ctx, sb.ID, "", nil)
			t.Logf("snapshot calls=%d, no real guest", calls)
			if kind == "valid" {
				if calls != 1 || err == nil || !strings.Contains(err.Error(), "controlled snapshot checkpoint") {
					t.Fatalf("valid image did not reach snapshot: %v", err)
				}
			} else if err == nil || calls != 0 || (kind == "cancelled" && !errors.Is(err, context.Canceled)) || (kind != "cancelled" && !strings.Contains(err.Error(), "rootfs")) {
				t.Fatalf("unusable image or cancelled operation reached safety snapshot: %v", err)
			}
		})
	}
}

func TestWSLRebuild38ImagePinned(t *testing.T) {
	for _, kind := range []string{"plain", "normalized"} {
		t.Run(kind, func(t *testing.T) {
			s, sb, image := rebuild38Fixture(t)
			ctx := t.Context()
			if kind == "plain" {
				image = strings.TrimSuffix(image, ".gz")
				rootfs21Write(t, image, tarBytes())
			} else {
				rootfs21Write(t, image, rootfs21Gzip(t, tarBytes()))
				cached, err := PrepareImportTar(ctx, s.Paths, image, nil)
				r34must(t, err)
				// Neither a damaged prior normalized file nor a partial
				// write is suitable for a destructive rebuild.
				rootfs21Write(t, cached, []byte("stale cache"))
				rootfs21Write(t, cached+".part", []byte("incomplete"))
			}
			t.Setenv("LEE_SANDBOX_ROOTFS", image)
			pin, err := s.runtime.prepareRebuildWSLImage(ctx, sb, nil)
			r34must(t, err)
			defer pin.file.Close()
			t.Setenv("LEE_SANDBOX_ROOTFS", filepath.Join(s.Paths.Local, "missing.tar"))
			r34must(t, s.runtime.rebuildWSLReady(ctx, sb, true, pin))
			if !rootfsLooksComplete(pin.path) || !strings.HasSuffix(pin.path, ".tar") {
				t.Fatal("verified tar not accessible for another reader")
			}
			if f, e := os.OpenFile(pin.path, os.O_WRONLY, 0); e == nil {
				f.Close()
				t.Fatal("writer opened the prepared image")
			}
			if e := os.Rename(pin.path, pin.path+".replaced"); e == nil {
				t.Fatal("prepared image could be replaced")
			}
			r34must(t, pin.file.Close())
			f, e := os.OpenFile(pin.path, os.O_WRONLY, 0)
			r34must(t, e)
			r34must(t, f.Close())
		})
	}
}

func TestWSLRebuild38StopAndUnregisterGates(t *testing.T) {
	for _, kind := range []string{"space-after-stage", "space-after-stop", "cancel-before-stop", "cancel-after-stop", "healthy"} {
		t.Run(kind, func(t *testing.T) {
			s, sb, image := rebuild38Fixture(t)
			rootfs21Write(t, image, rootfs21Gzip(t, tarBytes()))
			t.Setenv("LEE_SANDBOX_ROOTFS", image)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			pin, err := s.runtime.prepareRebuildWSLImage(ctx, sb, nil)
			r34must(t, err)
			defer pin.file.Close()
			fake := &p003FakeDeps{gone: true}
			deps := fake.deps()
			checks := 0
			deps.importReady = func(ctx context.Context) error {
				checks++
				if (kind == "space-after-stage" && checks == 1) || (kind == "space-after-stop" && checks == 2) {
					// Hit the real free-space check, without filling the drive.
					return s.runtime.checkRebuildWSLSpace(sb, true, math.MaxInt64)
				}
				if kind == "cancel-before-stop" {
					cancel()
					return nil
				}
				return s.runtime.rebuildWSLReady(ctx, sb, true, pin)
			}
			if kind == "cancel-after-stop" {
				deps.stageReady = func(string, BackupInfo) error {
					cancel()
					return nil
				}
			}
			report, err := runRebuild(ctx, p003Request(t.TempDir()), deps)
			stopped := p003HasCall(fake.calls, "stop")
			removed := p003HasCall(fake.calls, "deleteOld")
			t.Logf("mock stop=%t unregister=%t restarted=%t checks=%d", stopped, removed, report.OriginalRestarted, checks)
			if kind == "healthy" {
				if err != nil || checks != 2 || !stopped || !removed || !report.OldEntityGone {
					t.Fatalf("healthy fixture: %v, calls=%v", err, fake.calls)
				}
				return
			}
			wantStop := strings.HasSuffix(kind, "after-stop")
			if err == nil || removed || stopped != wantStop || report.OriginalRestarted != wantStop || fake.createCalls != 0 {
				t.Fatalf("unsafe transition: %v, calls=%v", err, fake.calls)
			}
			if strings.HasPrefix(kind, "space-") && !strings.Contains(err.Error(), "空间不足") {
				t.Fatalf("disk error not surfaced: %v", err)
			}
		})
	}
}

func TestWSLRebuild38ImportSpace(t *testing.T) {
	if wslImportSpace(512<<20) != minWSLFree || wslImportSpace(2<<30) != (2<<30)+(128<<20) {
		t.Fatal("import size does not include the minimum and padding")
	}
}
