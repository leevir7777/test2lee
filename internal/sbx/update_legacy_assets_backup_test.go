package sbx

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeLegacyBackup creates a backup root with app/Uninstall.exe and an
// optional metadata.json. extraJSON, when non-empty, is merged into the
// metadata JSON (used to exercise legacy job_id fields).
func writeLegacyBackup(t *testing.T, root, version, opID, jobID, createdAt string, extraJSON string) string {
	t.Helper()
	app := filepath.Join(root, backupAppDirName)
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "Uninstall.exe"), []byte("uninstaller"), 0o755); err != nil {
		t.Fatal(err)
	}
	meta := BackupMetadata{
		Schema:      1,
		Version:     version,
		OperationID: opID,
		CreatedAt:   createdAt,
	}
	if extraJSON != "" {
		// Write the raw metadata so extra legacy fields (job_id) survive.
		raw := `{"schema":1,"version":"` + version + `","operation_id":"` + opID + `","created_at":"` + createdAt + `"` + extraJSON + `}`
		if err := os.WriteFile(filepath.Join(root, backupMetadataName), []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if err := writeBackupMetadata(root, &meta); err != nil {
		t.Fatal(err)
	}
	_ = jobID
	return app
}

func TestSelectLegacyNSISBackupBindsToCurrentJob(t *testing.T) {
	backups := t.TempDir()
	old := filepath.Join(backups, "0.2.29-old")
	cur := filepath.Join(backups, "0.2.30-cur")
	other := filepath.Join(backups, "0.2.28-other")
	base := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	writeLegacyBackup(t, old, "0.2.29", "op-old", "", base, "")
	writeLegacyBackup(t, cur, "0.2.30", "op-current", "", time.Now().UTC().Format(time.RFC3339Nano), "")
	writeLegacyBackup(t, other, "0.2.28", "op-other", "", base, "")

	appDir, root, err := selectLegacyNSISBackup(backups, "op-current", "", "0.2.30")
	if err != nil {
		t.Fatal(err)
	}
	if root != cur || appDir != filepath.Join(cur, backupAppDirName) {
		t.Fatalf("must select job-bound current backup, root=%s app=%s", root, appDir)
	}
}

func TestSelectLegacyNSISBackupDoesNotUseForeignJobWhenMultiple(t *testing.T) {
	backups := t.TempDir()
	writeLegacyBackup(t, filepath.Join(backups, "a"), "0.2.30", "op-a", "", "", "")
	writeLegacyBackup(t, filepath.Join(backups, "b"), "0.2.30", "op-b", "", "", "")

	appDir, root, err := selectLegacyNSISBackup(backups, "op-current", "", "0.2.30")
	if err != nil {
		t.Fatal(err)
	}
	if appDir != "" || root != "" {
		t.Fatalf("multiple foreign backups must not be guessed, got root=%s app=%s", root, appDir)
	}
}

func TestSelectLegacyNSISBackupUniqueLegacyFallback(t *testing.T) {
	backups := t.TempDir()
	legacy := filepath.Join(backups, "0.2.30-legacy")
	// No operation/job identity: the old 0.2.30 script layout.
	writeLegacyBackup(t, legacy, "0.2.30", "", "", "", "")

	appDir, root, err := selectLegacyNSISBackup(backups, "op-current", "", "0.2.30")
	if err != nil {
		t.Fatal(err)
	}
	if root != legacy {
		t.Fatalf("unique identity-less matching backup should be the fallback, got %q", root)
	}
	if _, err := os.Stat(filepath.Join(appDir, "Uninstall.exe")); err != nil {
		t.Fatal(err)
	}
}

func TestSelectLegacyNSISBackupUniqueFallbackRequiresVersionAgreement(t *testing.T) {
	backups := t.TempDir()
	legacy := filepath.Join(backups, "0.2.29-legacy")
	writeLegacyBackup(t, legacy, "0.2.29", "", "", "", "")

	// Job source is 0.2.30 but the only backup is 0.2.29 with no identity:
	// do not restore another version's installer.
	if _, root, err := selectLegacyNSISBackup(backups, "op-current", "", "0.2.30"); err != nil {
		t.Fatal(err)
	} else if root != "" {
		t.Fatalf("version mismatch must block unique fallback, got %q", root)
	}
}

func TestSelectLegacyNSISBackupPrefersJobBackupPath(t *testing.T) {
	backups := t.TempDir()
	other := filepath.Join(backups, "other")
	writeLegacyBackup(t, other, "0.2.30", "op-other", "", "", "")
	bound := filepath.Join(backups, "bound-path")
	writeLegacyBackup(t, bound, "0.2.30", "", "", "", "")

	appDir, root, err := selectLegacyNSISBackup(backups, "op-current", bound, "0.2.30")
	if err != nil {
		t.Fatal(err)
	}
	if root != bound || appDir != filepath.Join(bound, backupAppDirName) {
		t.Fatalf("durable job backup_path must win, root=%s app=%s", root, appDir)
	}
}

func TestSelectLegacyNSISBackupReadsJobIDField(t *testing.T) {
	backups := t.TempDir()
	dir := filepath.Join(backups, "jobid")
	// metadata carries job_id under a legacy key rather than operation_id.
	writeLegacyBackup(t, dir, "0.2.30", "", "op-job", "", `,"job_id":"op-job"`)

	appDir, root, err := selectLegacyNSISBackup(backups, "op-job", "", "0.2.30")
	if err != nil {
		t.Fatal(err)
	}
	if root != dir || appDir != filepath.Join(dir, backupAppDirName) {
		t.Fatalf("job_id metadata binding failed, root=%s", root)
	}
}

func TestSelectLegacyNSISBackupIgnoresDirsWithoutUninstaller(t *testing.T) {
	backups := t.TempDir()
	empty := filepath.Join(backups, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := selectLegacyNSISBackup(backups, "op-x", "", "0.2.30"); err != nil {
		t.Fatal(err)
	}
	// No eligible backup -> empty selection, not an error.
	appDir, root, err := selectLegacyNSISBackup(backups, "op-x", "", "0.2.30")
	if err != nil || appDir != "" || root != "" {
		t.Fatalf("expected empty selection, got app=%q root=%q err=%v", appDir, root, err)
	}
}
