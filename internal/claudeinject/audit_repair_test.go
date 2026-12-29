package claudeinject

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditAndRepairLegacyFixture(t *testing.T) {
	root := t.TempDir()
	t.Setenv("LOCALAPPDATA", root)
	oldLister := listRunningClaudeProcessesFn
	listRunningClaudeProcessesFn = func(string) ([]RunningClaudeProcess, error) { return nil, nil }
	t.Cleanup(func() { listRunningClaudeProcessesFn = oldLister })
	installRoot := filepath.Join(root, "app-1.2.3")
	resources := filepath.Join(installRoot, "resources")
	if err := os.MkdirAll(resources, 0o755); err != nil {
		t.Fatal(err)
	}

	originalASAR := testASAR(t)
	patchedASAR, err := PatchASAR(originalASAR, preloaderPath, injectionStub)
	if err != nil {
		t.Fatal(err)
	}
	originalHeader, err := headerJSONSHA256(originalASAR)
	if err != nil {
		t.Fatal(err)
	}
	patchedHeader, err := headerJSONSHA256(patchedASAR)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(resources, "app.asar"), patchedASAR, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resources, "app.asar.upstream"), originalASAR, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureExeWithASARHash(t, filepath.Join(installRoot, "claude.exe"), patchedHeader); err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureExeWithASARHash(t, filepath.Join(installRoot, "claude.exe.orig"), originalHeader); err != nil {
		t.Fatal(err)
	}
	csSource, err := Script("cs.cjs")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resources, "cs.cjs"), []byte(csSource), 0o644); err != nil {
		t.Fatal(err)
	}

	install := &DesktopInstall{
		Exe:          filepath.Join(installRoot, "claude.exe"),
		ResourcesDir: resources,
		Asar:         DefaultASAR(resources),
		Version:      "1.2.3",
	}
	originalExeHash, err := sha256File(filepath.Join(installRoot, "claude.exe.orig"))
	if err != nil {
		t.Fatal(err)
	}
	oldInspector := exeSignatureInspector
	exeSignatureInspector = func(path string) ExeSignatureInfo {
		hash, _ := sha256File(path)
		if hash == originalExeHash {
			return ExeSignatureInfo{Valid: true, Status: "Valid"}
		}
		return ExeSignatureInfo{Valid: false, Status: "HashMismatch", HashMismatch: true, Error: "digest mismatch"}
	}
	t.Cleanup(func() { exeSignatureInspector = oldInspector })

	expectedASARHash := sha256Bytes(originalASAR)
	audit := AuditInstallAt(install, AuditOptions{ExpectedASARSHA256: expectedASARHash})
	if !audit.LegacyCSCjs || !audit.CSCjsMatchesEmbedded {
		t.Fatalf("cs.cjs audit mismatch: %+v", audit.CSCjs)
	}
	if !audit.LegacyExeOrig || !audit.ExeOrigSignatureValid {
		t.Fatalf("exe.orig audit mismatch: %+v", audit.ExeOrig)
	}
	if !audit.LegacyAsarUpstream || !audit.UpstreamMatchesContract {
		t.Fatalf("upstream audit mismatch: %+v", audit.UpstreamASAR)
	}
	if !audit.ASARRepairable || !audit.ExeRepairable || !audit.CSCjsRemovable {
		t.Fatalf("expected all three repairs eligible: %+v", audit)
	}

	backupRoot := filepath.Join(root, "backups")
	receipt, err := install.RepairLegacyInstallWithOptions(RepairOptions{
		BackupRoot:         backupRoot,
		ExpectedASARSHA256: expectedASARHash,
	})
	if err != nil {
		t.Fatalf("RepairLegacyInstall: %v", err)
	}
	if receipt == nil || !receipt.Changed || len(receipt.Actions) != 3 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}

	restoredASAR, err := os.ReadFile(filepath.Join(resources, "app.asar"))
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredASAR) != string(originalASAR) {
		t.Error("app.asar was not restored from verified upstream")
	}
	restoredExeHash, err := sha256File(install.Exe)
	if err != nil {
		t.Fatal(err)
	}
	if restoredExeHash != originalExeHash {
		t.Error("claude.exe was not restored from verified backup")
	}
	if _, err := os.Stat(filepath.Join(resources, "cs.cjs")); !os.IsNotExist(err) {
		t.Errorf("matching cs.cjs should be removed, stat err=%v", err)
	}
	if len(receipt.Backups) != 3 {
		t.Fatalf("expected 3 backup files, got %d: %v", len(receipt.Backups), receipt.Backups)
	}
	for _, backup := range receipt.Backups {
		if _, err := os.Stat(backup); err != nil {
			t.Errorf("backup missing %s: %v", backup, err)
		}
	}
	receiptPath := filepath.Join(receipt.BackupRoot, "repair-receipt.json")
	if _, err := os.Stat(receiptPath); err != nil {
		t.Errorf("repair receipt missing: %v", err)
	}
}

func TestAuditDoesNotMarkUnsafeLegacyRepairs(t *testing.T) {
	root := t.TempDir()
	installRoot := filepath.Join(root, "app-1.2.3")
	resources := filepath.Join(installRoot, "resources")
	if err := os.MkdirAll(resources, 0o755); err != nil {
		t.Fatal(err)
	}
	originalASAR := testASAR(t)
	patchedASAR, err := PatchASAR(originalASAR, preloaderPath, injectionStub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resources, "app.asar"), patchedASAR, 0o644); err != nil {
		t.Fatal(err)
	}
	// Wrong upstream bytes: not the contract source.
	if err := os.WriteFile(filepath.Join(resources, "app.asar.upstream"), []byte("wrong upstream"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureExeWithASARHash(t, filepath.Join(installRoot, "claude.exe"), "1111111111111111111111111111111111111111111111111111111111111111"); err != nil {
		t.Fatal(err)
	}
	// Backup exe records a header that does not match the clean ASAR.
	if err := writeFixtureExeWithASARHash(t, filepath.Join(installRoot, "claude.exe.orig"), "2222222222222222222222222222222222222222222222222222222222222222"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resources, "cs.cjs"), []byte("not the embedded stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	oldInspector := exeSignatureInspector
	exeSignatureInspector = func(string) ExeSignatureInfo {
		return ExeSignatureInfo{Valid: true, Status: "Valid"}
	}
	t.Cleanup(func() { exeSignatureInspector = oldInspector })

	install := &DesktopInstall{
		Exe:          filepath.Join(installRoot, "claude.exe"),
		ResourcesDir: resources,
		Asar:         DefaultASAR(resources),
		Version:      "1.2.3",
	}
	audit := AuditInstallAt(install, AuditOptions{ExpectedASARSHA256: sha256Bytes(originalASAR)})
	if audit.ASARRepairable {
		t.Error("should not repair ASAR when upstream hash does not match")
	}
	if audit.ExeRepairable {
		t.Error("should not repair EXE when backup header does not match clean ASAR")
	}
	if audit.CSCjsRemovable {
		t.Error("should not remove a cs.cjs whose hash differs from embedded stub")
	}
}
