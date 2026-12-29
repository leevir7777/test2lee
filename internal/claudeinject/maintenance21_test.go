package claudeinject

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestMaintenance21LaunchGate(t *testing.T) {
	i, opts := repairFixture(t)
	launchA, err := i.AcquireLaunchLock()
	if err != nil {
		t.Fatal(err)
	}
	defer launchA()
	launchB, err := i.AcquireLaunchLock()
	if err != nil {
		t.Fatal("independent sandbox launch blocked another launch")
	}
	defer launchB()
	opts.ForceStop = true
	listRunningClaudeProcessesFn = func(string) ([]RunningClaudeProcess, error) {
		t.Fatal("repair enumerated processes while launch held the install gate")
		return nil, nil
	}
	for _, release := range []func(){launchA, launchB} {
		r, err := i.RepairLegacyInstallWithOptions(opts)
		if !errors.Is(err, ErrInstallBusy) || r.Changed || len(r.Backups) > 0 || r.Audit != nil {
			t.Fatalf("maintenance admitted during concurrent startup: %v", err)
		}
		if _, err := os.Stat(opts.BackupRoot); !os.IsNotExist(err) {
			t.Fatal("blocked repair created backups")
		}
		release()
	}
	listRunningClaudeProcessesFn = func(string) ([]RunningClaudeProcess, error) { return nil, nil }
	writes := 0
	atomicCopyFileFn = func(src, dst string, perm os.FileMode, expected string) error {
		writes++
		if unlock, err := i.AcquireLaunchLock(); !errors.Is(err, ErrInstallBusy) {
			if unlock != nil {
				unlock()
			}
			t.Fatal("a new launch entered during a repair")
		}
		return atomicCopyFile(src, dst, perm, expected)
	}
	r, err := i.RepairLegacyInstallWithOptions(opts)
	if err != nil || r.Error != "" || !r.Changed || writes != 2 {
		t.Fatalf("gate was not released after launch: %v", err)
	}
	unlock, err := i.AcquireLaunchLock()
	if err != nil {
		t.Fatal("launch gate was not released after repair")
	}
	unlock()
}

func TestMaintenance21CrossProcess(t *testing.T) {
	args := []string{"-test.run=^TestMaintenance21CrossProcess$", "--", "gate-check"}
	if slices.Equal(os.Args[1:], args) {
		root := os.Getenv("LOCALAPPDATA")
		if !filepath.IsAbs(root) || filepath.Base(root) != "isolated-gate-test" {
			t.Fatal("missing private test directory")
		}
		inst := &DesktopInstall{Exe: filepath.Join(root, "test-install", "claude.exe")}
		for _, exclusive := range []bool{false, true} {
			if unlock, err := inst.lockInstall(exclusive); !errors.Is(err, ErrInstallBusy) {
				if unlock != nil {
					unlock()
				}
				t.Fatal("another process entered the locked installation")
			}
		}
		other := &DesktopInstall{Exe: filepath.Join(root, "test-install-other", "claude.exe")}
		unlock, err := other.AcquireLaunchLock()
		if err != nil {
			t.Fatal("blocked a different installation")
		}
		unlock()
		return
	}
	root := filepath.Join(t.TempDir(), "isolated-gate-test")
	t.Setenv("LOCALAPPDATA", root)
	inst := &DesktopInstall{Exe: filepath.Join(root, "test-install", "claude.exe")}
	unlock, err := inst.lockInstall(true)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Run this same test image, never the inventory path or an external shell.
	cmd := exec.Command(self, args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cross-process check: %v %s", err, output)
	}
}
