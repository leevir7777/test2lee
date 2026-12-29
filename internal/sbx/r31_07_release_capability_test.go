//go:build windows

package sbx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func createR3107Backup(t *testing.T, svc *Service, opID, version string) string {
	t.Helper()
	source := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(source, 0o755); err != nil {
		t.Fatal(err)
	}
	writeR0AppTree(t, source, version, "commit-"+opID)
	backup, err := CreateApplicationBackup(svc, opID, source, version, "commit-"+opID)
	if err != nil {
		t.Fatalf("CreateApplicationBackup: %v", err)
	}
	return backup
}

func TestR3107CapabilityProjectsCompatibleDBAndUntrustedApply(t *testing.T) {
	svc := newR0TestService(t)
	if err := svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}

	backup1 := createR3107Backup(t, svc, "op-apply", "0.2.31")
	snapshot, err := svc.CreateSwitchDBSnapshot("op-apply")
	if err != nil {
		t.Fatalf("CreateSwitchDBSnapshot: %v", err)
	}
	metaPath := filepath.Join(filepath.Dir(snapshot.SnapshotPath), "metadata.json")

	info := svc.LoadUpdateInfo()
	info.State = "staged"
	info.Trusted = true
	info.TrustReason = ""
	info.ApplyOpID = "op-apply"
	info.DBGenerationID = "gen-r3107"
	info.DBBackupPath = snapshot.SnapshotPath
	info.DBSnapshotMetaPath = metaPath
	if err := svc.saveUpdateInfo(info); err != nil {
		t.Fatalf("saveUpdateInfo: %v", err)
	}
	applyOp := &UpdateOperation{
		ID:                 "op-apply",
		BackupID:           filepath.Base(backup1),
		DBGenerationID:     "gen-r3107",
		DBBackupPath:       snapshot.SnapshotPath,
		DBSnapshotMetaPath: metaPath,
	}
	if err := svc.saveUpdateOp(applyOp); err != nil {
		t.Fatalf("saveUpdateOp: %v", err)
	}

	caps := svc.UpdateCapabilitiesForBackup(backup1)
	if !caps.Trusted {
		t.Fatal("trusted update should be projected as trusted")
	}
	if caps.CanApply != true {
		t.Fatalf("CanApply = false, reasons=%v; expected true for staged trusted update", caps.Reasons)
	}
	if caps.SelectedBackupID != filepath.Base(backup1) {
		t.Fatalf("SelectedBackupID = %q, want %q", caps.SelectedBackupID, filepath.Base(backup1))
	}
	if !caps.DBRestoreAllowed {
		t.Fatalf("DBRestoreAllowed = false, reason=%q; expected compatible snapshot", caps.DBRestoreReason)
	}
	if caps.CompatibleDBGeneration != "gen-r3107" {
		t.Fatalf("CompatibleDBGeneration = %q, want gen-r3107", caps.CompatibleDBGeneration)
	}

	// A backup from another update operation must not be paired with this
	// switch-time snapshot, even if both directories are valid app backups.
	backup2 := createR3107Backup(t, svc, "op-other", "0.2.30")
	mismatch := svc.UpdateCapabilitiesForBackup(backup2)
	if mismatch.DBRestoreAllowed {
		t.Fatalf("DBRestoreAllowed = true for mismatched backup, reason=%q", mismatch.DBRestoreReason)
	}
	if !strings.Contains(mismatch.DBRestoreReason, "不一致") {
		t.Fatalf("DBRestoreReason = %q, want operation mismatch", mismatch.DBRestoreReason)
	}

	invalid := svc.UpdateCapabilitiesForBackup("backup-does-not-exist")
	if invalid.DBRestoreAllowed {
		t.Fatal("invalid backup must not be DB-restore allowed")
	}
	if invalid.DBRestoreReason == "" {
		t.Fatal("invalid backup must provide a rejection reason")
	}

	// Untrusted release identity must fail closed at the capability layer.
	info = svc.LoadUpdateInfo()
	info.Trusted = false
	info.TrustStatus = "blocked"
	info.TrustReason = "test trust reason"
	if err := svc.saveUpdateInfo(info); err != nil {
		t.Fatal(err)
	}
	untrusted := svc.UpdateCapabilities()
	if untrusted.CanApply {
		t.Fatal("untrusted update must have CanApply=false")
	}
	if untrusted.TrustedReason != "test trust reason" {
		t.Fatalf("TrustedReason = %q, want test trust reason", untrusted.TrustedReason)
	}
}

func TestR3107CapabilityRejectsMissingSnapshotMetadata(t *testing.T) {
	svc := newR0TestService(t)
	if err := svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}
	backup := createR3107Backup(t, svc, "op-apply", "0.2.31")
	info := svc.LoadUpdateInfo()
	info.State = "staged"
	info.Trusted = true
	info.DBGenerationID = "gen-no-snapshot"
	if err := svc.saveUpdateInfo(info); err != nil {
		t.Fatal(err)
	}

	caps := svc.UpdateCapabilitiesForBackup(backup)
	if caps.DBRestoreAllowed {
		t.Fatal("missing snapshot metadata must not allow DB restore")
	}
	if caps.CompatibleDBGeneration != "" {
		t.Fatalf("CompatibleDBGeneration = %q, want empty when snapshot is unavailable", caps.CompatibleDBGeneration)
	}
	if caps.DBRestoreReason == "" {
		t.Fatal("missing snapshot must provide reason")
	}
}
