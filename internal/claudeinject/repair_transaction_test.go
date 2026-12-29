package claudeinject

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Inert fixtures only. The executable sample is a short manifest, not a PE;
// the process inventory and stop operation are both private test doubles.
func repairFixture(t *testing.T) (*DesktopInstall, RepairOptions) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("LOCALAPPDATA", root)
	dir := filepath.Join(root, "app-fixture")
	res := filepath.Join(dir, "resources")
	if err := os.MkdirAll(res, 0700); err != nil {
		t.Fatal(err)
	}
	inst := &DesktopInstall{Exe: filepath.Join(dir, "claude.exe"), ResourcesDir: res, Asar: DefaultASAR(res), Version: "fixture"}
	clean := testASAR(t)
	header, err := headerJSONSHA256(clean)
	if err != nil {
		t.Fatal(err)
	}
	script, err := Script("cs.cjs")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureExeWithASARHash(t, inst.Exe+".orig", header); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		inst.Exe: []byte("invalid old fixture"), inst.Asar.Asar: []byte("old resource fixture"),
		inst.Asar.Upstream: clean, filepath.Join(res, "cs.cjs"): []byte(script),
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	original, err := sha256File(inst.Exe + ".orig")
	if err != nil {
		t.Fatal(err)
	}
	inspect, list, stop, copyFile := exeSignatureInspector, listRunningClaudeProcessesFn, stopInstalledProcessesFn, atomicCopyFileFn
	t.Cleanup(func() {
		exeSignatureInspector, listRunningClaudeProcessesFn, stopInstalledProcessesFn, atomicCopyFileFn = inspect, list, stop, copyFile
	})
	exeSignatureInspector = func(path string) ExeSignatureInfo {
		h, err := sha256File(path)
		return ExeSignatureInfo{Valid: err == nil && h == original}
	}
	listRunningClaudeProcessesFn = func(string) ([]RunningClaudeProcess, error) { return nil, nil }
	stopInstalledProcessesFn = func(string, []RunningClaudeProcess, time.Time, *DesktopExitReport) ([]int, error) {
		t.Fatal("unexpected force stop")
		return nil, errors.New("unexpected force stop")
	}
	return inst, RepairOptions{BackupRoot: filepath.Join(root, "backups"), ExpectedASARSHA256: sha256Bytes(clean)}
}

func assertPreRepairBytes(t *testing.T, receipt *RepairReceipt) {
	t.Helper()
	if receipt.Changed {
		t.Fatal("receipt says installation changed after full rollback")
	}
	for _, f := range []FileAudit{receipt.Audit.AppASAR, receipt.Audit.Exe} {
		if err := verifyRepairFile(f.Path, f.SHA256); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRepairForceStopBoundaries(t *testing.T) {
	for _, mode := range []string{"one exact match", "dry run", "restarted", "no verified backup", "unreadable path", "inventory error", "backup path inside install", "foreign ASAR", "staged copy", "no version contract"} {
		t.Run(mode, func(t *testing.T) {
			i, opts := repairFixture(t)
			opts.ForceStop = true
			queries, stops := 0, 0
			process := RunningClaudeProcess{PID: 1234, Name: "claude.exe", Path: i.Exe}
			sibling := RunningClaudeProcess{PID: 1235, Name: "claude.exe", Path: filepath.Join(filepath.Dir(i.Exe)+"-other", "claude.exe")}
			switch mode {
			case "dry run":
				opts.DryRun = true
			case "no verified backup":
				if err := os.WriteFile(i.Exe+".orig", []byte("changed backup"), 0600); err != nil {
					t.Fatal(err)
				}
			case "unreadable path":
				sibling.Path = ""
			case "backup path inside install":
				opts.BackupRoot = filepath.Join(i.ResourcesDir, "backups")
			case "foreign ASAR":
				i.Asar.Asar = filepath.Join(opts.BackupRoot, "app.asar")
			case "staged copy":
				i.Staged = true
			case "no version contract":
				opts.ExpectedASARSHA256 = ""
			}
			listRunningClaudeProcessesFn = func(string) ([]RunningClaudeProcess, error) {
				queries++
				if mode == "inventory error" {
					return nil, errors.New("inventory unavailable")
				}
				if queries == 1 || mode == "restarted" {
					return []RunningClaudeProcess{process, sibling}, nil
				}
				return []RunningClaudeProcess{sibling}, nil
			}
			stopInstalledProcessesFn = func(path string, ps []RunningClaudeProcess, before time.Time, report *DesktopExitReport) ([]int, error) {
				stops++
				if path != i.Exe || !slices.Equal(ps, []RunningClaudeProcess{process}) || before.IsZero() {
					t.Fatal("unexpected stop target")
				}
				report.CloseRequestedPIDs = []int{process.PID}
				report.ExitedWithoutForcePIDs = []int{process.PID}
				return []int{process.PID}, nil
			}
			r, err := i.RepairLegacyInstallWithOptions(opts)
			switch mode {
			case "one exact match":
				if err != nil || r.Error != "" || !r.Changed || queries < 2 || stops != 1 || !slices.Equal(r.StoppedPIDs, []int{process.PID}) {
					t.Fatalf("force stop transaction: %v / %s", err, r.Error)
				}
			case "dry run":
				if err != nil || stops != 0 || queries != 0 || r.Changed || len(r.Actions) != 3 {
					t.Fatal("dry run changed state or did not plan expected steps")
				}
			case "restarted":
				if !errors.Is(err, ErrClaudeDesktopRunning) || stops != 1 || len(r.Backups) != 3 {
					t.Fatalf("restarted process did not block writes: %v", err)
				}
				assertPreRepairBytes(t, r)
			default:
				if err == nil || stops != 0 || r.Changed {
					t.Fatal("unsafe repair was not refused before force stop")
				}
			}
		})
	}
}

func TestRepairTransactionFailures(t *testing.T) {
	for _, mode := range []string{"source changed before copy", "wrong replacement bytes", "late script replacement", "missing ASAR then EXE failure", "rollback failure"} {
		t.Run(mode, func(t *testing.T) {
			i, opts := repairFixture(t)
			if mode == "missing ASAR then EXE failure" {
				if err := os.Remove(i.Asar.Asar); err != nil {
					t.Fatal(err)
				}
			}
			script := filepath.Join(i.ResourcesDir, "cs.cjs")
			atomicCopyFileFn = func(src, dst string, perm os.FileMode, expect string) error {
				switch {
				case mode == "source changed before copy" && src == i.Asar.Upstream:
					if err := os.WriteFile(src, []byte("unexpected source"), 0600); err != nil {
						t.Fatal(err)
					}
				case mode == "wrong replacement bytes" && src == i.Exe+".orig":
					return os.WriteFile(dst, []byte("unexpected output"), 0600)
				case mode == "late script replacement" && src == i.Exe+".orig":
					if err := os.WriteFile(script, []byte("other application"), 0600); err != nil {
						t.Fatal(err)
					}
				case (mode == "missing ASAR then EXE failure" || mode == "rollback failure") && src == i.Exe+".orig":
					return errors.New("copy failure")
				case mode == "rollback failure" && dst == i.Asar.Asar && src != i.Asar.Upstream:
					return errors.New("rollback blocked")
				}
				return atomicCopyFile(src, dst, perm, expect)
			}
			r, err := i.RepairLegacyInstallWithOptions(opts)
			if err != nil || r.Error == "" {
				t.Fatalf("expected explicit failure in receipt: %v", err)
			}
			if mode == "rollback failure" {
				if !r.Changed || !strings.Contains(r.Error, "rollback_app_asar: rollback blocked") || len(r.Backups) != 3 {
					t.Fatal("rollback failure or retained backups omitted")
				}
				return
			}
			assertPreRepairBytes(t, r)
			if mode == "late script replacement" {
				if err := verifyRepairFile(script, sha256Bytes([]byte("other application"))); err != nil {
					t.Fatal("removed a third-party file")
				}
			}
		})
	}
}
