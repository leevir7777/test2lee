//go:build windows

package claudeinject

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Opt in with an offline fixture directory containing an archived dirty
// install and a separate original. Do not locate, start, or query the user's
// installation. Only private copies below t.TempDir are passed to repair.
func TestOfflineSignedRepair(t *testing.T) {
	root := os.Getenv("LEE_CLAUDE_REPAIR_FIXTURE")
	if root == "" {
		t.Skip("set LEE_CLAUDE_REPAIR_FIXTURE to the offline snapshot directory")
	}
	temp := t.TempDir()
	t.Setenv("LOCALAPPDATA", temp)
	installDir := filepath.Join(temp, "app-4.23118.1")
	resources := filepath.Join(installDir, "resources")
	archive := filepath.Join(root, "original-before-repair")
	original := filepath.Join(root, "vendor", "claude.exe")
	copyFixture := func(src, dst string) {
		t.Helper()
		if err := copyFile(src, dst, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"claude.exe", "resources/app.asar", "resources/app.asar.upstream", "resources/cs.cjs"} {
		copyFixture(filepath.Join(archive, name), filepath.Join(installDir, name))
	}
	copyFixture(original, filepath.Join(installDir, "claude.exe.orig"))
	install, err := newInstall(filepath.Join(installDir, "claude.exe"), resources)
	if err != nil {
		t.Fatal(err)
	}
	oldList := listRunningClaudeProcessesFn
	listRunningClaudeProcessesFn = func(string) ([]RunningClaudeProcess, error) { return nil, nil }
	t.Cleanup(func() { listRunningClaudeProcessesFn = oldList })
	other := filepath.Join(temp, "wintrust.dll")
	copyFixture(filepath.Join(os.Getenv("SystemRoot"), "System32", "wintrust.dll"), other)
	if info := InspectExeSignature(other); info.Valid || info.Status != "UnexpectedPublisher" {
		t.Fatalf("different signed publisher status: %s", info.Status)
	}
	t.Log("Microsoft-signed control rejected as UnexpectedPublisher")
	options := RepairOptions{BackupRoot: filepath.Join(temp, "receipts")}
	// Once the ASAR has been restored, simulate an EXE replacement failure.
	// The operation must compensate the ASAR and preserve all archived bytes.
	copyFn := atomicCopyFileFn
	t.Cleanup(func() { atomicCopyFileFn = copyFn })
	atomicCopyFileFn = func(src, dst string, perm os.FileMode, expected string) error {
		if src == install.Exe+".orig" {
			return errors.New("simulated replacement error")
		}
		return copyFn(src, dst, perm, expected)
	}
	failed, err := install.RepairLegacyInstallWithOptions(options)
	atomicCopyFileFn = copyFn
	if err != nil || failed.Error != "restore_claude_exe: simulated replacement error" ||
		len(failed.Actions) < 3 || failed.Actions[0].Status != "restored" {
		t.Fatal("could not exercise real snapshot rollback")
	}
	assertPreRepairBytes(t, failed)
	if err := verifyRepairFile(failed.Audit.CSCjs.Path, failed.Audit.CSCjs.SHA256); err != nil {
		t.Fatal("failed repair changed the existing script")
	}
	t.Log("offline dirty snapshot: simulated EXE replacement failure after ASAR restore; original EXE, ASAR and script hashes verified")
	receipt, err := install.RepairLegacyInstallWithOptions(options)
	if err != nil {
		t.Fatalf("repair refused: %v", err)
	}
	if receipt.Error != "" || !receipt.Changed || !receipt.Audit.ExeRepairable || !receipt.Audit.ASARRepairable ||
		len(receipt.Backups) < 2 || len(receipt.Backups) != len(receipt.Actions) {
		t.Fatalf("dirty snapshot repair failed: %s", receipt.Error)
	}
	for _, a := range receipt.Actions {
		if digest, err := sha256File(a.BackupPath); err != nil || digest != a.BeforeSHA256 {
			t.Fatalf("%s backup integrity failed", a.Type)
		}
	}
	if info := InspectExeSignature(install.Exe); !info.Valid {
		t.Fatalf("restored executable trust status: %s", info.Status)
	}
	if hash, err := sha256File(install.Exe); err != nil || hash != receipt.Audit.ExeOrig.SHA256 {
		t.Fatal("executable differs from signed original")
	}
	if hash, err := sha256File(install.Asar.Asar); err != nil || hash != expectedSourceASAR(install.Version) {
		t.Fatal("restored ASAR differs from version contract")
	}
	if receipt.Audit.CSCjsRemovable {
		if _, err := os.Stat(receipt.Audit.CSCjs.Path); !os.IsNotExist(err) {
			t.Fatal("legacy script still present")
		}
	} else if err := verifyRepairFile(receipt.Audit.CSCjs.Path, receipt.Audit.CSCjs.SHA256); err != nil {
		t.Fatal("non-matching script was modified")
	} else {
		t.Log("non-matching script preserved byte-for-byte")
	}
	t.Logf("offline %s: %s -> Valid (Anthropic, PBC), ASAR contract matched, %d backups verified, exact script removed=%t",
		install.Version, receipt.Audit.ExeSignatureStatus, len(receipt.Backups), receipt.Audit.CSCjsRemovable)
	rerun, err := install.RepairLegacyInstallWithOptions(options)
	if err != nil || rerun.Error != "" || rerun.Changed || len(rerun.Actions) != 0 {
		t.Fatal("repeat repair was not idempotent")
	}
	t.Log("repeat repair made no changes")
}
