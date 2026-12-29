package main

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

func noSetupWork(t *testing.T, dir string) {
	t.Helper()
	if found, err := filepath.Glob(filepath.Join(filepath.Dir(dir), ".lee-setup-*")); err != nil || len(found) != 0 {
		t.Fatalf("unexpected work directories: %q %v", found, err)
	}
}

func TestCleanupPrevious(t *testing.T) {
	for _, scenario := range []string{"clean", "reinstall", "keep", "edited", "uninstaller", "missing-receipt", "missing-registration", "invalid-receipt", "hardlink", "added", "changed", "substitution", "locked", "commit-failure", "integration-failure", "restore-failure", "cleanup-failure", "prior-work", "file-stream", "dir-stream"} {
		t.Run(scenario, func(t *testing.T) {
			s, m, templates := setup38(t)
			s.cleanPrevious = true
			apply38(t, s, m, templates)
			noSetupWork(t, s.dir)
			next := s
			next.previous, next.priorVersion = s.dir, s.version
			if scenario != "reinstall" {
				next.plugin, next.version = filepath.Join(filepath.Dir(s.plugin), "upgrade"), "second"
				fixture(t, filepath.Join(next.plugin, "payload"), next.version, true)
				next.running = filepath.Join(next.plugin, "payload", uninstaller)
			}
			fault := errors.New("synthetic failure")
			switch scenario {
			case "keep":
				next.cleanPrevious, next.writeReceipt = false, true
			case "edited":
				put(t, s.dir, "sandbox.cmd", "custom")
			case "uninstaller":
				put(t, s.dir, uninstaller, "foreign")
			case "missing-receipt":
				delete(m.values, releaseReceipt)
			case "invalid-receipt":
				m.values[releaseReceipt] = str("unrelated")
			case "missing-registration":
				delete(m.values, "Publisher")
			case "hardlink":
				if err := os.Link(filepath.Join(s.dir, "LICENSE.txt"), filepath.Join(s.plugin, "linked")); err != nil {
					t.Fatal(err)
				}
			case "file-stream", "dir-stream":
				name := "sandbox.cmd:notes"
				if scenario == "dir-stream" {
					name = "runtime-assets:notes"
				}
				put(t, s.dir, name, "notes")
			case "integration-failure":
				m.before = func(name string) error {
					if name == "DisplayVersion" {
						return fault
					}
					return nil
				}
			case "prior-work":
				other := filepath.Join(filepath.Dir(s.dir), ".lee-setup-123", "previous")
				fixture(t, other, "other", false)
				defer assertData(t, other, uninstaller, "Synthetic uninstaller other")
			}
			before := maps.Clone(m.values)
			rename := func(src, dst string) error {
				if filepath.Base(src) == "next" && (scenario == "commit-failure" || scenario == "restore-failure") ||
					filepath.Base(src) == "previous" && scenario == "restore-failure" {
					return fault
				}
				if err := move(src, dst); err != nil {
					return err
				}
				if filepath.Base(dst) == "previous" {
					switch scenario {
					case "added":
						put(t, dst, "personal.txt", "keep")
					case "changed":
						put(t, dst, uninstaller, "edited after move")
					case "substitution":
						if err := move(filepath.Join(dst, uninstaller), filepath.Join(s.plugin, "saved")); err != nil {
							t.Fatal(err)
						}
						put(t, dst, uninstaller, "Synthetic uninstaller first")
					case "locked":
						f, err := os.Open(filepath.Join(dst, "sandbox.exe"))
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = f.Close() })
					}
				}
				return nil
			}
			marked := 0
			backup, _, err := next.execute(m, templates, rename, func(f *os.File, remove bool) error {
				if remove {
					marked++
					if scenario == "cleanup-failure" && marked == 3 {
						return fault
					}
				}
				return disposition(f, remove)
			})
			if scenario == "commit-failure" || scenario == "integration-failure" || scenario == "restore-failure" {
				if !errors.Is(err, fault) || !maps.Equal(before, m.values) || marked != 0 {
					t.Fatalf("failed upgrade: %v", err)
				}
				if scenario == "restore-failure" {
					if !errors.Is(err, errRecovery) || backup == "" {
						t.Fatal("missing recovery path", err)
					}
					if _, err := inspect(backup, s.version, true); err != nil {
						t.Fatal(err)
					}
				} else {
					noSetupWork(t, s.dir)
					if _, err := inspect(s.dir, s.version, true); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			if err != nil || m.values["DisplayVersion"] != str(next.version) {
				t.Fatal("upgrade failed", err)
			}
			if _, err := inspect(next.dir, next.version, true); err != nil {
				t.Fatal(err)
			}
			if scenario == "clean" || scenario == "reinstall" || scenario == "prior-work" {
				if backup != "" || marked == 0 {
					t.Fatalf("unexpected retention: %s", backup)
				}
				if scenario != "prior-work" {
					noSetupWork(t, s.dir)
				}
				apply38(t, uninstall38(next), m, nil)
				if m.values[releaseReceipt].kind != 0 {
					t.Fatal("receipt left behind")
				}
				return
			}
			if backup == "" || marked > 0 && scenario != "cleanup-failure" {
				t.Fatalf("unsafe cleanup: backup=%q marked=%d", backup, marked)
			}
			assertData(t, backup, "LeeSandbox.exe", "Synthetic data first LeeSandbox.exe")
			switch scenario {
			case "edited":
				assertData(t, backup, "sandbox.cmd", "custom")
			case "uninstaller":
				assertData(t, backup, uninstaller, "foreign")
			case "changed":
				assertData(t, backup, uninstaller, "edited after move")
			case "added":
				assertData(t, backup, "personal.txt", "keep")
			case "invalid-receipt":
				if m.values[releaseReceipt] != str("unrelated") {
					t.Fatal("unknown registry value overwritten")
				}
			case "cleanup-failure":
				if marked != 3 {
					t.Fatal("did not exercise cleanup rollback")
				}
				if _, err := inspect(backup, s.version, true); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestCleanupLegacyRelease(t *testing.T) {
	for _, v := range []string{"61", "62"} {
		t.Run(v, func(t *testing.T) {
			src := os.Getenv("LEE_TEST_LEGACY_" + v)
			if src == "" {
				t.Skip("set the directory containing an extracted NSIS payload")
			}
			s, m, templates := setup38(t)
			s.version, s.plugin = "0.2.34-test."+v, src
			apply38(t, s, m, templates)
			if m.values[releaseReceipt].kind != 0 {
				t.Fatal("legacy setup wrote a receipt")
			}
			next := s
			next.previous, next.priorVersion, next.cleanPrevious = s.dir, s.version, true
			next.plugin, next.version = os.Getenv("LEE_TEST_UPGRADE"), os.Getenv("LEE_TEST_UPGRADE_VERSION")
			if next.plugin == "" {
				next.plugin, next.version = os.Getenv("LEE_TEST_LEGACY_62"), "0.2.34-test.62"
			}
			if backup, _, err := next.execute(m, templates, move, disposition); err != nil || backup != "" {
				t.Fatalf("upgrade left backup %q: %v", backup, err)
			}
			noSetupWork(t, s.dir)
			if _, err := inspect(s.dir, next.version, true); err != nil {
				t.Fatal(err)
			}
			t.Logf("verified %s to %s with extracted NSIS uninstallers, no payload execution", s.version, next.version)
		})
	}
}
