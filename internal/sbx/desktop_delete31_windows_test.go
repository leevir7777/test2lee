//go:build windows

package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
)

// Synthetic Windows inventory only; no WMI provider, application, or distro.
func TestDesktopDelete31Inventory(t *testing.T) {
	for _, kind := range []string{"unused", "original", "other", "helper", "upgraded", "recycled", "gone", "unreadable", "query failed", "ambiguous", "old record", "no record", "same profile recycled", "wrong receipt", "damaged receipt", "unsafe path", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			s := newFeatureService(t)
			sb := newFeatureSandbox(t, s, "")
			p := Ports{BrowserSocks: 5501}
			profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
			if kind != "unused" {
				if err := os.MkdirAll(profile, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "unused" && kind != "no record" {
				if err := s.rememberDesktopStart(sb.ID, settingsForDesktop(sb, p), 32, 700); err != nil {
					t.Fatal(err)
				}
			}
			peer := &Service{Store: s.Store, Paths: s.Paths}
			const image = `C:\fixture\old-build\Claude.exe`
			row := winprocess.Command{ProcessId: 32, ExecutablePath: image, CommandLine: `"C:\fixture\old-build\Claude.exe" "--user-data-dir=` + profile + `" --test-only=DO-NOT-LOG`}
			live := proxyProcessProbe{Exists: true, Alive: true, CreatedOK: true, CreatedAtMS: 700, ExeOK: true, ExePath: image}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			active, allowed := false, false
			var rows []winprocess.Command
			var scanErr error
			switch kind {
			case "unused":
				allowed = true
			case "original", "other":
				live = proxyProcessProbe{}
				row.CommandLine = `"C:\fixture\old-build\Claude.exe"`
				if kind == "other" {
					row.CommandLine += ` "--user-data-dir=` + profile + `-other"`
				}
				rows = []winprocess.Command{row}
				allowed = true
			case "helper":
				live = proxyProcessProbe{}
				row.ProcessId++
				row.CommandLine += " --type=renderer"
				rows = []winprocess.Command{row}
				active = true
			case "upgraded", "no record":
				rows = []winprocess.Command{row}
				active = true
			case "recycled":
				live.CreatedAtMS++
				allowed = true
			case "gone":
				live = proxyProcessProbe{}
				allowed = true
			case "unreadable":
				live.CreatedOK = false
			case "query failed":
				live = proxyProcessProbe{}
				scanErr = errors.New("DO-NOT-LOG")
			case "same profile recycled":
				live.CreatedAtMS++
				rows = []winprocess.Command{row}
				active = true
			case "old record":
				live.ExeOK = false
			case "ambiguous": // A receipt alone cannot prove that the profile was released.
			case "wrong receipt", "damaged receipt":
				raw := `{"sandbox":"another","pid":32,"created_ms":700}`
				if kind == "damaged receipt" {
					raw = "{"
				}
				if err := s.Store.SetSetting(desktopStartKey(sb.ID), raw); err != nil {
					t.Fatal(err)
				}
			case "unsafe path":
				if err := os.WriteFile(filepath.Join(profile, "roaming"), []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			}
			if err := s.Store.SetSetting(prefsKey, `{"language":"en-US"}`); err != nil {
				t.Fatal(err)
			}
			err := peer.checkDesktopDelete(ctx, sb.ID, func(_ context.Context, got string) ([]winprocess.Command, error) {
				if got != profile || kind == "unused" {
					t.Fatal("wrong lookup scope")
				}
				return rows, scanErr
			}, func(pid int) proxyProcessProbe {
				if pid != 32 || kind == "unused" || kind == "no record" || kind == "wrong receipt" {
					t.Fatal("wrong PID queried")
				}
				return live
			})
			if kind == "cancelled" {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("lost cancellation")
				}
				return
			}
			if (err == nil) != allowed {
				t.Fatal("wrong delete decision")
			}
			if err != nil && (!errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), profile) || strings.Contains(err.Error(), "DO-NOT-LOG") ||
				!strings.Contains(err.Error(), "Deletion cancelled") || strings.Contains(err.Error(), "is running") != active) {
				t.Fatal("wrong advice or privacy leak")
			}
		})
	}
}

func TestDesktopDelete31ProfileSwitches(t *testing.T) {
	const profile = `C:\fixture path\sbx_example\claude-desktop-managed\user-data`
	for _, prefix := range []string{"--user-data-dir=", "--user-data-dir ", "/USER-DATA-DIR=", "-user-data-dir="} {
		command := `"Claude.exe" --type=utility ` + prefix + `"` + profile + `"`
		if !desktopDeleteProfileMatch(command, profile) || desktopDeleteProfileMatch(command, profile+"-peer") {
			t.Fatal("managed window match is not exact")
		}
	}
}

func TestDesktopDelete31EntryPoints(t *testing.T) {
	for _, kind := range []string{"ordinary", "permanent", "batch", "cross service", "during backup", "launch lock"} {
		t.Run(kind, func(t *testing.T) {
			s := newFeatureService(t)
			p107Runtime(s, func(string) (bool, error) { return true, nil }, func(string) (bool, error) { return false, nil }, func(*Sandbox, bool) error { t.Fatal("runtime delete invoked"); return nil })
			sb, ports := seedDeleteFixture(t, s, "test-desktop")
			backups := installDeleteBackupSeam(t, s)
			wantBackups := int32(0)
			switch kind {
			case "ordinary", "permanent", "batch":
				sess := s.reserveDesktop(sb.ID, "")
				if kind == "permanent" {
					sess.State = DesktopStateRunning
				}
				if kind == "batch" {
					sess.State = DesktopStateStopping
				}
			case "cross service":
				other := &Service{Store: s.Store, Paths: s.Paths}
				if err := other.Store.SetSetting(desktopStartKey(sb.ID), "{"); err != nil {
					t.Fatal(err)
				}
			case "during backup":
				wantBackups = 1
				deleteBackupWorkspace = func(svc *Service, box *Sandbox) (*BackupInfo, error) {
					atomic.AddInt32(backups, 1)
					svc.reserveDesktop(box.ID, "")
					return &BackupInfo{ID: "fixture"}, nil
				}
			case "launch lock":
				peer := &Service{Store: s.Store, Paths: s.Paths}
				unlock, err := peer.acquireSandboxOpLock(sb.ID, "claude-desktop", "")
				if err != nil {
					t.Fatal(err)
				}
				defer unlock()
			}
			var err error
			switch kind {
			case "batch":
				result := s.BatchAction(t.Context(), []string{sb.ID}, "delete")
				if len(result) != 1 || result[0].OK || !strings.Contains(result[0].Error, "Claude Desktop") {
					t.Fatal("batch did not preserve the busy sandbox")
				}
				err = errors.New(result[0].Error)
			case "permanent":
				err = s.DeleteWithOptions(t.Context(), sb.ID, DeleteOptions{Permanent: true}, nil)
			default:
				err = s.Delete(t.Context(), sb.ID, nil)
			}
			if err == nil || (kind != "launch lock" && !strings.Contains(err.Error(), "Claude Desktop")) || atomic.LoadInt32(backups) != wantBackups {
				t.Fatal("guard missing at deletion boundary")
			}
			assertDeleteArtifactsRetained(t, s, sb, ports)
			if sess := s.desktops[sb.ID]; sess != nil {
				select {
				case <-sess.done:
					t.Fatal("client touched")
				default:
				}
			}
		})
	}
}

func TestDesktopDelete31MixedBatch(t *testing.T) {
	s := newFeatureService(t)
	t.Setenv("LEE_SANDBOX_HOST_SSH", filepath.Join(s.Paths.Local, "test-ssh"))
	protected, ports := seedDeleteFixture(t, s, "mixed-desktop")
	peer := NewSandbox("peer")
	peer.Status = StatusStopped
	if err := s.Store.CreateSandbox(peer); err != nil {
		t.Fatal(err)
	}
	s.reserveDesktop(protected.ID, "")
	absent := func(string) (bool, error) { return false, nil }
	removed := 0
	rt := p107Runtime(s, absent, absent, func(candidate *Sandbox, _ bool) error {
		if candidate.ID != peer.ID {
			t.Fatal("protected sandbox deleted")
		}
		removed++
		return nil
	})
	rt.unregisterFn = func(string) error { t.Fatal("unexpected unregister"); return nil }
	got := s.BatchAction(t.Context(), []string{protected.ID, peer.ID}, "delete")
	if len(got) != 2 || got[0].OK || !strings.Contains(got[0].Error, "Claude Desktop") || !got[1].OK || removed != 1 {
		t.Fatal("unrelated sandbox blocked in mixed batch")
	}
	assertDeleteArtifactsRetained(t, s, protected, ports)
}
