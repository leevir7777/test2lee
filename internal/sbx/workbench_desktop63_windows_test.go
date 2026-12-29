//go:build windows

package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func TestWorkbenchExitInventory63(t *testing.T) {
	for _, test := range []string{"live", "prior-workbench", "recycled", "exited", "other-profile", "drain", "changed", "inaccessible", "mismatched", "scan-error", "main-without-record", "cancel"} {
		t.Run(test, func(t *testing.T) {
			s := newFeatureService(t)
			box := newFeatureSandbox(t, s, "")
			profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(box.ID)), "user-data")
			if err := os.MkdirAll(profile, 0700); err != nil {
				t.Fatal(err)
			}
			if test != "main-without-record" {
				if err := s.rememberDesktopStart(box.ID, &desktopLaunchSettings{lang: "en-US", socks: 12345}, 40, 90); err != nil {
					t.Fatal(err)
				}
			}
			if test == "live" || test == "mismatched" {
				sess := s.reserveDesktop(box.ID, "")
				sess.State, sess.PID, sess.StartedMS, sess.Profile = DesktopStateRunning, 40, 90, profile
				if test == "mismatched" {
					sess.StartedMS++
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var scans, checks int
			row := winprocess.Command{ProcessId: 50, ExecutablePath: "C:\\test\\Claude.exe", CommandLine: "Claude.exe \"--user-data-dir=" + profile + "\""}
			wantTarget := test == "live" || test == "prior-workbench"
			wantBlock := test == "changed" || test == "inaccessible" || test == "mismatched" || test == "scan-error" || test == "main-without-record"
			got, err := s.inspectExitDesktop(ctx, box, func(pid int) int64 {
				if pid != 40 {
					t.Fatal("other pid")
				}
				switch test {
				case "recycled":
					return 99
				case "inaccessible":
					return -1
				case "live", "prior-workbench", "changed", "cancel":
					return 90
				}
				return 0
			}, func(ctx context.Context, dir string) ([]winprocess.Command, error) {
				scans++
				if dir != profile {
					t.Fatal("other profile")
				}
				switch test {
				case "other-profile":
					row.CommandLine = strings.Replace(row.CommandLine, profile, profile+"-other", 1)
					return []winprocess.Command{row}, nil
				case "main-without-record":
					return []winprocess.Command{row}, nil
				case "drain":
					if scans == 1 {
						row.CommandLine += " --type=renderer"
						return []winprocess.Command{row}, nil
					}
				case "scan-error":
					return nil, errors.New("DO_NOT_DISPLAY")
				}
				return nil, nil
			}, func(rec desktopStartRecord) (string, error) {
				checks++
				if rec.PID != 40 || rec.Sandbox != box.ID {
					t.Fatal("mixed receipt")
				}
				if test == "changed" {
					return "", errDesktopMainChanged
				}
				if test == "cancel" {
					cancel()
				}
				return row.ExecutablePath, nil
			})
			if test == "cancel" {
				if got != nil || !errors.Is(err, context.Canceled) {
					t.Fatal("lost cancellation")
				}
				return
			}
			if wantBlock != errors.Is(err, ErrWorkbenchDesktopUnverified) || (got != nil) != wantTarget || (!wantBlock && err != nil) {
				t.Fatal(test, err)
			}
			if err != nil && (strings.Contains(err.Error(), "DO_NOT_DISPLAY") || !strings.Contains(err.Error(), box.Name)) {
				t.Fatal("wrong notice")
			}
			if wantTarget && (checks != 1 || scans != 0) || test == "drain" && scans != 3 || test == "recycled" && checks != 0 {
				t.Fatal("wrong target handling", scans, checks)
			}
		})
	}
}

func TestWorkbenchExitPeerLock63(t *testing.T) {
	s := newFeatureService(t)
	a := newFeatureSandbox(t, s, "")
	b := NewSandbox("second")
	if err := s.Store.CreateSandbox(b); err != nil {
		t.Fatal(err)
	}
	s.runtime = &Runtime{Paths: s.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) { return nil, nil }}
	srv := NewServer(s)
	unlock, err := s.acquireSandboxOpLock(b.ID, "claude-desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ExitWorkbenchWithDesktop(t.Context(), nil, func(string) bool { t.Fatal("prompt while peer busy"); return false }); !errors.Is(err, ErrSandboxOpBusy) || srv.workbenchExiting.Load() {
		t.Fatal("busy retry", err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	if err := srv.ExitWorkbench(t.Context()); err != nil {
		t.Fatal("failed retry", err)
	}
	if _, err := s.Store.GetSandbox(a.ID); err != nil {
		t.Fatal("lost peer")
	}
}
