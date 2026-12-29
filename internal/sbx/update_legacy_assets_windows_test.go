//go:build windows

package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeNSISRegistry struct {
	loc            string
	displayVersion string
	setErr         error
	closed         bool
}

func (f *fakeNSISRegistry) GetStringValue(name string) (string, uint32, error) {
	if name == "InstallLocation" {
		return f.loc, 1, nil
	}
	return "", 0, nil
}

func (f *fakeNSISRegistry) SetStringValue(name, value string) error {
	if name == "DisplayVersion" {
		f.displayVersion = value
	}
	return f.setErr
}

func (f *fakeNSISRegistry) Close() error {
	f.closed = true
	return nil
}

func injectNSISRegistry(t *testing.T, f *fakeNSISRegistry) {
	t.Helper()
	old := openNSISUninstallKey
	openNSISUninstallKey = func() (nsisRegistryKey, error) { return f, nil }
	t.Cleanup(func() { openNSISUninstallKey = old })
}

func writeNSISBackupAsset(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

// R32-04: a registry InstallLocation mismatch after file restore must return
// restored=true together with a non-nil error; the caller must not record a
// success event or publish ready OK.
func TestRestoreNSISRegistryLocationMismatchPropagatesError(t *testing.T) {
	oldVer := BuildVersion
	BuildVersion = "0.2.32-test"
	t.Cleanup(func() { BuildVersion = oldVer })

	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	backupApp := filepath.Join(root, "backups", "op-x", "app")
	writeNSISBackupAsset(t, backupApp, "Uninstall.exe", "old-uninstaller")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// No Uninstall.exe in the candidate yet, so the restore copies.
	fakeReg := &fakeNSISRegistry{loc: filepath.Join(root, "some-other-install")}
	injectNSISRegistry(t, fakeReg)

	s := &Service{Paths: Paths{Roaming: root}}
	restored, err := s.restoreLegacyNSISAssets(
		appDir, filepath.Join(root, "backups"), "op-x", "", "0.2.30")
	if err == nil {
		t.Fatal("InstallLocation mismatch must return an error")
	}
	if !restored {
		t.Fatalf("files were copied before registry failure; restored=%v", restored)
	}
	if !strings.Contains(err.Error(), "different installation") {
		t.Fatalf("unexpected error: %v", err)
	}
	if fakeReg.displayVersion != "" {
		t.Fatalf("DisplayVersion must not be written on location mismatch, got %q", fakeReg.displayVersion)
	}
	if !fakeReg.closed {
		t.Fatal("registry key must be closed")
	}
}

// R32-04: assets the candidate already ships must not be overwritten; missing
// companions are still copied and the registry version is reconciled.
func TestRestoreNSISOnlyFillsMissingAndKeepsCandidateAssets(t *testing.T) {
	oldVer := BuildVersion
	BuildVersion = "0.2.32-test"
	t.Cleanup(func() { BuildVersion = oldVer })

	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	candidateExe := []byte("new-candidate-uninstaller")
	if err := os.WriteFile(filepath.Join(appDir, "Uninstall.exe"), candidateExe, 0o755); err != nil {
		t.Fatal(err)
	}

	backupApp := filepath.Join(root, "backups", "op-x", "app")
	writeNSISBackupAsset(t, backupApp, "Uninstall.exe", "old-uninstaller")
	writeNSISBackupAsset(t, backupApp, "Uninstall.dat", "old-dat")

	fakeReg := &fakeNSISRegistry{loc: appDir}
	injectNSISRegistry(t, fakeReg)

	s := &Service{Paths: Paths{Roaming: root}}
	restored, err := s.restoreLegacyNSISAssets(
		appDir, filepath.Join(root, "backups"), "op-x", "", "0.2.30")
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !restored {
		t.Fatal("missing Uninstall.dat should be copied, restored=false")
	}

	gotExe, err := os.ReadFile(filepath.Join(appDir, "Uninstall.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotExe) != string(candidateExe) {
		t.Fatalf("candidate Uninstall.exe was overwritten: %q", gotExe)
	}
	gotDat, err := os.ReadFile(filepath.Join(appDir, "Uninstall.dat"))
	if err != nil || string(gotDat) != "old-dat" {
		t.Fatalf("missing companion should be copied, dat=%q err=%v", gotDat, err)
	}
	if fakeReg.displayVersion != BuildVersion {
		t.Fatalf("DisplayVersion=%q want %q", fakeReg.displayVersion, BuildVersion)
	}
}

// R32-03: a foreign job's backup must not be restored even when it is the
// only directory that contains an uninstaller.
func TestRestoreNSISDoesNotUseForeignJobBackup(t *testing.T) {
	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	backupApp := filepath.Join(root, "backups", "op-other", "app")
	writeNSISBackupAsset(t, backupApp, "Uninstall.exe", "old")
	writeLegacyBackup(t, filepath.Join(root, "backups", "op-other"), "0.2.30", "op-other", "", "", "")

	fakeReg := &fakeNSISRegistry{loc: appDir}
	injectNSISRegistry(t, fakeReg)

	s := &Service{Paths: Paths{Roaming: root}}
	restored, err := s.restoreLegacyNSISAssets(
		appDir, filepath.Join(root, "backups"), "op-current", "", "0.2.30")
	if err != nil {
		t.Fatalf("unbound backup must be skipped without error, got %v", err)
	}
	if restored {
		t.Fatal("foreign job backup must not restore assets")
	}
	if _, statErr := os.Stat(filepath.Join(appDir, "Uninstall.exe")); !os.IsNotExist(statErr) {
		t.Fatal("no asset should have been copied from a foreign backup")
	}
}

func TestValidateNSISInstallLocation(t *testing.T) {
	if err := validateNSISInstallLocation(`C:\app`, `C:\app`); err != nil {
		t.Fatalf("same path should pass: %v", err)
	}
	if err := validateNSISInstallLocation(`C:\app`, `C:\other`); err == nil {
		t.Fatal("different InstallLocation must be rejected")
	}
	if err := validateNSISInstallLocation(`C:\app`, "  "); err != nil {
		t.Fatalf("empty location should be tolerated (portable tree): %v", err)
	}
}

// Registry write failure after copy must propagate as an error and not be
// swallowed into a success event.
func TestRestoreNSISRegistryWriteFailurePropagates(t *testing.T) {
	oldVer := BuildVersion
	BuildVersion = "0.2.32-test"
	t.Cleanup(func() { BuildVersion = oldVer })

	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	backupApp := filepath.Join(root, "backups", "op-x", "app")
	writeNSISBackupAsset(t, backupApp, "Uninstall.exe", "old")
	fakeReg := &fakeNSISRegistry{loc: appDir, setErr: errors.New("access denied")}
	injectNSISRegistry(t, fakeReg)

	s := &Service{Paths: Paths{Roaming: root}}
	restored, err := s.restoreLegacyNSISAssets(
		appDir, filepath.Join(root, "backups"), "op-x", "", "0.2.30")
	if err == nil || !restored {
		t.Fatalf("want restored=true and registry error, got restored=%v err=%v", restored, err)
	}
}
