package main

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestSbxInstaller37Removal(t *testing.T) {
	for _, scenario := range []string{"complete", "busy", "foreign-uninstaller", "original-path", "unknown", "altered", "hardlink", "cancel-after-three", "cancel-failure", "commit-incomplete", "new-file", "recreated"} {
		t.Run(scenario, func(t *testing.T) {
			base := t.TempDir()
			dst, runner := filepath.Join(base, "Lee Sandbox"), filepath.Join(base, "copy.exe")
			fixture(t, dst, "new", true)
			put(t, base, "copy.exe", "Synthetic uninstaller new")
			initial, err := inspect(dst, "new", true)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "busy":
				f, err := os.Open(filepath.Join(dst, optionalCore))
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
			case "unknown":
				put(t, dst, "personal.txt", "keep")
			case "altered":
				put(t, dst, "sandbox.cmd", "custom")
			case "foreign-uninstaller":
				put(t, dst, uninstaller, "Synthetic uninstaller old")
			case "original-path":
				runner = filepath.Join(dst, uninstaller)
			case "hardlink":
				if err := os.Link(filepath.Join(dst, "sandbox.cmd"), filepath.Join(base, "other.cmd")); err != nil {
					t.Fatal(err)
				}
			}
			fault := errors.New("simulated disposition failure")
			marked, undone := 0, 0
			err = removeInstalled(dst, runner, func(f *os.File, on bool) error {
				if on {
					if marked == 3 && (scenario == "cancel-after-three" || scenario == "cancel-failure") {
						return fault
					}
					if marked == 0 && scenario == "new-file" {
						put(t, dst, "runtime-assets/personal.txt", "keep")
					}
					if marked == 0 && scenario == "recreated" {
						if err := move(dst, filepath.Join(base, "unexpected")); err == nil {
							t.Fatal("program directory was not pinned")
						}
						if err := move(filepath.Join(dst, "update-manifest.json"), filepath.Join(base, "replaced")); err == nil {
							t.Fatal("last program file was not pinned")
						}
						return fault
					}
					marked++
					if scenario == "commit-incomplete" && marked == len(initial) {
						return nil // simulate a disposition accepted but not committed
					}
				} else {
					if scenario == "cancel-failure" && undone == 0 {
						undone++
						return fault
					}
					undone++
				}
				return disposition(f, on)
			})
			switch scenario {
			case "complete", "new-file":
				if err != nil || marked != len(initial) {
					t.Fatalf("removal: %v, marked=%d", err, marked)
				}
				if scenario == "new-file" {
					assertData(t, dst, "runtime-assets/personal.txt", "keep")
				} else if _, err := os.Stat(dst); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("empty private program directory remains: %v", err)
				}
				return
			case "cancel-failure":
				if !errors.Is(err, errRemovalIncomplete) || !errors.Is(err, fault) || undone != 3 {
					t.Fatalf("rollback failed without correct warning: %v", err)
				}
				return
			case "commit-incomplete":
				if !errors.Is(err, errRemovalIncomplete) || marked != len(initial) {
					t.Fatalf("incomplete commit misreported: %v", err)
				}
				return
			case "cancel-after-three":
				if !errors.Is(err, fault) || errors.Is(err, errRemovalIncomplete) || undone != 3 {
					t.Fatalf("cancellation: %v undone=%d", err, undone)
				}
			case "recreated":
				if !errors.Is(err, fault) || marked != 0 {
					t.Fatalf("precommit failure: %v", err)
				}
			default:
				if err == nil || marked != 0 || scenario == "busy" && !errors.Is(err, errBusy) {
					t.Fatalf("failure before commit: %v marked=%d", err, marked)
				}
			}
			if scenario == "unknown" {
				assertData(t, dst, "personal.txt", "keep")
			}
			if scenario == "foreign-uninstaller" {
				assertData(t, dst, uninstaller, "Synthetic uninstaller old")
				delete(initial, uninstaller)
			}
			if scenario == "altered" {
				assertData(t, dst, "sandbox.cmd", "custom")
				delete(initial, "sandbox.cmd")
			}
			for name, want := range initial {
				now, err := fileEntry(dst, name)
				if err != nil || now != want {
					t.Fatalf("program changed after failure: %s %v", name, err)
				}
			}
		})
	}
}

// Copy only files in a verified portable package. NSIS generates an
// uninstaller after extraction, represented by an inert marker for this test.
func stage37(t *testing.T, dir, src, version string) map[string]entry {
	t.Helper()
	files, err := inspect(src, version, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "runtime-assets"), 0700); err != nil {
		t.Fatal(err)
	}
	created := map[string]fs.FileInfo{}
	for _, item := range files {
		if err := copyOne(src, dir, item, created); err != nil {
			t.Fatal(err)
		}
	}
	put(t, dir, uninstaller, "uninstaller marker "+version)
	files, err = inspect(dir, version, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("release=%s verified=%d files plus inert uninstall marker", version, len(files)-1)
	return files
}

func TestSbxInstaller37FileLifecycle(t *testing.T) {
	from, to := os.Getenv("LEE_TEST37_PRIOR"), os.Getenv("LEE_TEST30_PAYLOAD")
	old, current := os.Getenv("LEE_TEST37_PRIOR_VERSION"), os.Getenv("LEE_TEST30_VERSION")
	if from == "" || to == "" || old == "" || current == "" {
		t.Skip("two explicitly selected portable packages required")
	}
	base := t.TempDir()
	local := filepath.Join(base, "local")
	app := filepath.Join(local, "Programs", "安装 · Lee Sandbox")
	prev, next := filepath.Join(base, "before", "payload"), filepath.Join(base, "after", "payload")
	initial := stage37(t, prev, from, old)
	release := stage37(t, next, to, current)
	data := []string{"local/LeeSandbox/clients/profile", "local/LeeSandbox/wsl/disk.fixture", "roam/lee-sandbox/state.db", "roam/lee-sandbox/updates/backup", "project/用户文档.txt"}
	for i, path := range data {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(base, path)), 0700); err != nil {
			t.Fatal(err)
		}
		put(t, base, path, "synthetic user content "+strconv.Itoa(i))
	}
	verify := func(dir, version string, expected map[string]entry) {
		t.Helper()
		got, err := inspect(dir, version, true)
		if err != nil || !maps.Equal(got, expected) {
			t.Fatalf("installed or backed-up release mismatch for %s: %v", version, err)
		}
		for i, name := range data {
			assertData(t, base, name, "synthetic user content "+strconv.Itoa(i))
		}
	}
	shell := &simulatedShell{values: map[string]setting{pathKey: str("retained-user-path")}}
	originalShell := maps.Clone(shell.values)
	templates := map[string]setting{"app": {kind: linkKind, text: "inert app marker"}, "remove": {kind: linkKind, text: "inert uninstall marker"}}
	first := setup{plugin: filepath.Dir(prev), dir: app, version: old, path: true, desktop: true}
	if backup, _, err := first.execute(shell, templates, move, disposition); err != nil || backup != "" {
		t.Fatalf("first installation: %v", err)
	}
	verify(app, old, initial)
	first.previous, first.priorVersion = app, old
	reinstall, _, err := first.execute(shell, templates, move, disposition)
	if err != nil || reinstall == "" {
		t.Fatalf("repeat installation: %v", err)
	}
	verify(reinstall, old, initial)
	verify(app, old, initial)
	t.Log("first installation and same-version installation verified incl. previous copy")
	fault := errors.New("injected second rename failure")
	upgrade := first
	upgrade.plugin, upgrade.version, upgrade.running = filepath.Dir(next), current, filepath.Join(next, uninstaller)
	priorShell := maps.Clone(shell.values)
	failedBackup, _, err := upgrade.execute(shell, templates, func(src, dst string) error {
		if filepath.Base(src) == "next" {
			return fault
		}
		return move(src, dst)
	}, disposition)
	if !errors.Is(err, fault) || failedBackup != "" || !maps.Equal(priorShell, shell.values) {
		t.Fatalf("interrupted upgrade: %v", err)
	}
	verify(app, old, initial)
	t.Log("failed upgrade after original directory moved: all prior hashes restored")
	retained, _, err := upgrade.execute(shell, templates, move, disposition)
	if err != nil || retained == "" {
		t.Fatalf("upgrade: %v", err)
	}
	verify(retained, old, initial)
	verify(app, current, release)
	t.Log("upgrade verified, old version backup intact")
	// Use an earlier displayed version, as for an in-app update. The active
	// uninstaller must still match its own running copy byte-for-byte.
	action := uninstall38(upgrade)
	action.version = old
	installedShell := maps.Clone(shell.values)
	lock, err := os.Open(filepath.Join(app, "sandbox.exe"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = action.execute(shell, templates, move, disposition)
	_ = lock.Close()
	if !errors.Is(err, errBusy) || !maps.Equal(installedShell, shell.values) {
		t.Fatalf("busy uninstall: %v", err)
	}
	verify(app, current, release)
	if _, _, err := action.execute(shell, templates, move, disposition); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(originalShell, shell.values) {
		t.Fatal("simulated user state changed by uninstall")
	}
	if _, err := os.Stat(app); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("uninstall: %v", err)
	}
	verify(retained, old, initial)
	t.Log("busy uninstall preserved every program file; normal uninstall removed program only")
	upgrade.previous, upgrade.priorVersion = "", ""
	if backup, _, err := upgrade.execute(shell, templates, move, disposition); err != nil || backup != "" || !maps.Equal(installedShell, shell.values) {
		t.Fatalf("reinstallation: %v", err)
	}
	verify(app, current, release)
	verify(reinstall, old, initial)
	verify(retained, old, initial)
	t.Logf("reinstalled: both earlier backups and %d synthetic user files intact; simulated PATH, links and registration matched. No registry, shell, GUI, CLI or WSL invocation", len(data))
}
