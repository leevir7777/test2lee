//go:build windows

package sbx

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func r2RenderFunctionsScript(t *testing.T, svc *Service, name string) string {
	t.Helper()
	scriptPath := filepath.Join(t.TempDir(), name+".ps1")
	params := updateScriptParams{
		OpID:        "r2-" + name,
		Kind:        "apply",
		LogPath:     filepath.Join(t.TempDir(), "update.log"),
		JournalPath: filepath.Join(t.TempDir(), "journal.json"),
		DBPath:      svc.Paths.StateDB(),
	}
	if err := os.WriteFile(scriptPath, []byte("\ufeff"+renderUpdatePowerShell(params)), 0o700); err != nil {
		t.Fatal(err)
	}
	return scriptPath
}

func r2RunPowerShellBody(t *testing.T, scriptPath, body string) (string, error) {
	t.Helper()
	wrapper := filepath.Join(filepath.Dir(scriptPath), "wrapper.ps1")
	content := "$ErrorActionPreference = 'Stop'\n. '" + scriptPath + "'\n" + body
	if err := os.WriteFile(wrapper, []byte("\ufeff"+content), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("powershell.exe", "-NoProfile", "-File", wrapper)
	cmd.Env = append(os.Environ(), "LEE_SANDBOX_PS_FUNCTIONS_ONLY=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestR2DBRestorePolicyResolution(t *testing.T) {
	tests := []struct {
		name     string
		request  string
		opts     UpdateDBRestoreOptions
		expected string
		wantErr  bool
		warning  bool
	}{
		{name: "default preserve", request: "", expected: dbRestorePolicyPreserve},
		{name: "legacy alias", request: "restore_snapshot", opts: UpdateDBRestoreOptions{Confirmed: true}, expected: dbRestorePolicySnapshot},
		{name: "confirmed bool", request: dbRestorePolicySnapshot, opts: UpdateDBRestoreOptions{Confirmed: true}, expected: dbRestorePolicySnapshot},
		{name: "token matches", request: dbRestorePolicySnapshot, opts: UpdateDBRestoreOptions{ConfirmToken: "tok", ExpectedToken: "tok"}, expected: dbRestorePolicySnapshot},
		{name: "token mismatch rejected", request: dbRestorePolicySnapshot, opts: UpdateDBRestoreOptions{ConfirmToken: "wrong", ExpectedToken: "tok"}, wantErr: true},
		{name: "unconfirmed rejected", request: dbRestorePolicySnapshot, wantErr: true},
		{name: "env fallback degraded", request: dbRestorePolicySnapshot, opts: UpdateDBRestoreOptions{AllowEnvFallback: true}, expected: dbRestorePolicyPreserve, warning: true},
		{name: "unknown policy", request: "delete-everything", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy, restore, warning, err := resolveDBRestorePolicy(tc.request, tc.opts, true)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, policy=%q restore=%v warning=%q", policy, restore, warning)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if policy != tc.expected || restore != (policy == dbRestorePolicySnapshot) {
				t.Fatalf("unexpected decision: policy=%q restore=%v", policy, restore)
			}
			if tc.warning && warning == "" {
				t.Fatal("expected degradation warning")
			}
			if !tc.warning && warning != "" {
				t.Fatalf("unexpected warning: %q", warning)
			}
		})
	}
}

func TestR2RollbackPrepareRequiresConfirmationAndWiresSnapshot(t *testing.T) {
	// Use the legacy fixture format: strict v0.2.28+ manifest verification is
	// covered by R00/R04 tests, while this test focuses on DB policy wiring.
	fx := newFaultUpdateFixture(t, "0.2.26", "0.2.29-r2", false)
	if err := fx.svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}
	snapshotMeta, err := fx.svc.CreateSwitchDBSnapshot("apply-r2")
	if err != nil {
		t.Fatal(err)
	}
	snapshotPath := snapshotMeta.SnapshotPath
	metaPath := filepath.Join(filepath.Dir(snapshotPath), "metadata.json")
	info := fx.svc.LoadUpdateInfo()
	info.DBBackupPath = snapshotPath
	info.DBSnapshotMetaPath = metaPath
	info.DBMigrationVersion = "0.2.29-r2"
	info.DBDataScope = dbDataScopePreSwitch
	if err := fx.svc.saveUpdateInfo(info); err != nil {
		t.Fatal(err)
	}

	_, err = fx.svc.PrepareRollbackWithOptions(UpdateRollbackOptions{
		DBRestore: UpdateDBRestoreOptions{Policy: dbRestorePolicySnapshot},
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("unconfirmed restore must be rejected, got %v", err)
	}

	res, err := fx.svc.PrepareRollbackWithOptions(UpdateRollbackOptions{
		DBRestore: UpdateDBRestoreOptions{Policy: dbRestorePolicySnapshot, Confirmed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.DBRestoreConfirmed || res.DBRestorePolicy != dbRestorePolicySnapshot || res.DBSnapshotPath != snapshotPath {
		t.Fatalf("result not wired: %+v", res)
	}
	if res.DBMigrationVersion != "0.2.29-r2" || res.DBDataScope != dbDataScopePreSwitch {
		t.Fatalf("snapshot metadata missing in result: %+v", res)
	}
	op, err := fx.svc.loadUpdateOp(fx.svc.LoadUpdateInfo().RollbackOpID)
	if err != nil {
		t.Fatal(err)
	}
	if !op.DBRestoreConfirmed || !op.DBRestoreBeforeSwitch || op.DBRestorePolicy != dbRestorePolicySnapshot {
		t.Fatalf("journal policy not wired: %+v", op)
	}
	if op.DBBackupPath != snapshotPath || op.DBSnapshotMetaPath != metaPath {
		t.Fatalf("journal snapshot paths wrong: %+v", op)
	}
	t.Cleanup(func() { fx.svc.releaseUpdateLock(op.ID) })

	scriptRaw, err := os.ReadFile(res.ScriptPath)
	if err != nil {
		t.Fatal(err)
	}
	script := string(scriptRaw)
	for _, want := range []string{
		"$dbRestorePolicy = 'restore_pre_switch_snapshot'",
		// Legacy targets (<0.2.30) cannot follow active-db-pointer, so the
		// validated snapshot is materialized through the reversible legacy
		// journal instead of the old pre-switch restore block.
		"$restoreDbBeforeSwitch = $false",
		"$legacyMaterialize = $true",
		"$legacyBackupDir = ",
		"$legacySnapshotDir = ",
		"Invoke-LegacyCurrentDBMaterialization",
		"legacy-db-materialization-journal.json",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("generated rollback script missing %q", want)
		}
	}
	// The validated pre-switch snapshot path must still be plumbed as the
	// materialization source for an explicit snapshot policy.
	if !strings.Contains(script, "$dbBackup = '"+snapshotPath+"'") {
		t.Fatalf("generated rollback script does not wire verified snapshot %s", snapshotPath)
	}
}

func TestR2PowerShellRestoreMovesCurrentDBBeforeSnapshot(t *testing.T) {
	svc := newR0TestService(t)
	if err := svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}
	dbPath := svc.Paths.StateDB()
	if err := svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	snapshotDir := filepath.Join(t.TempDir(), "snapshot")
	if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snapshotPath := filepath.Join(snapshotDir, "state.db")
	if err := copyFile(dbPath, snapshotPath); err != nil {
		t.Fatal(err)
	}
	hash, size, err := hashFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(snapshotDir, "metadata.json")
	if err := writeJSONAtomic(metaPath, DBSnapshotMetadata{
		SchemaVersion: ExpectedDatabaseSchemaVersion,
		SnapshotPath:  snapshotPath,
		SHA256:        hash,
		SizeBytes:     size,
		QuickCheck:    "ok",
	}); err != nil {
		t.Fatal(err)
	}
	// Migration-after data: append bytes and create WAL/SHM companions.
	currentBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	currentBytes = append(currentBytes, []byte("MIGRATED-AFTER-SWITCH")...)
	if err := os.WriteFile(dbPath, currentBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"state.db-wal", "state.db-shm"} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(dbPath), name), []byte("wal-shm-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backupDir := filepath.Join(t.TempDir(), "post-migration-current-data")
	scriptPath := r2RenderFunctionsScript(t, svc, "restore")
	body := `$ok = Restore-DatabaseSnapshot $dbPath $snapshotPath 'r2-test' $metaPath $backupDir 'scope' '0.2.29'
if ($ok) { Write-Output 'RESULT=True' } else { Write-Output 'RESULT=False' }`
	body = strings.ReplaceAll(body, "$dbPath", quotePS(dbPath))
	body = strings.ReplaceAll(body, "$snapshotPath", quotePS(snapshotPath))
	body = strings.ReplaceAll(body, "$metaPath", quotePS(metaPath))
	body = strings.ReplaceAll(body, "$backupDir", quotePS(backupDir))
	out, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("restore script failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "RESULT=True") {
		t.Fatalf("restore did not succeed:\n%s", out)
	}
	restoredHash, _, err := hashFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if restoredHash != hash {
		t.Fatalf("current DB was not restored from snapshot")
	}
	for _, name := range []string{"state.db", "state.db-wal", "state.db-shm"} {
		if _, err := os.Stat(filepath.Join(backupDir, name)); err != nil {
			t.Fatalf("migrated current file %s not preserved: %v", name, err)
		}
	}
	manifest, err := os.ReadFile(filepath.Join(backupDir, "current-data-backup.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), "post-migration-current-data") || !strings.Contains(string(manifest), "0.2.29") {
		t.Fatalf("backup manifest missing scope/version: %s", manifest)
	}
}

func TestR2PowerShellFailedRestorePreservesCurrentDB(t *testing.T) {
	svc := newR0TestService(t)
	if err := svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}
	dbPath := svc.Paths.StateDB()
	if err := svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	snapshotPath := filepath.Join(t.TempDir(), "state.db")
	if err := copyFile(dbPath, snapshotPath); err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(t.TempDir(), "metadata.json")
	if err := writeJSONAtomic(metaPath, DBSnapshotMetadata{
		SchemaVersion: ExpectedDatabaseSchemaVersion,
		SnapshotPath:  snapshotPath,
		SHA256:        "0000000000000000000000000000000000000000000000000000000000000000",
		QuickCheck:    "ok",
	}); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(t.TempDir(), "should-not-exist")
	scriptPath := r2RenderFunctionsScript(t, svc, "failed-restore")
	body := `$ok = Restore-DatabaseSnapshot $dbPath $snapshotPath 'bad-hash' $metaPath $backupDir
if ($ok) { Write-Output 'RESULT=True' } else { Write-Output 'RESULT=False' }`
	body = strings.ReplaceAll(body, "$dbPath", quotePS(dbPath))
	body = strings.ReplaceAll(body, "$snapshotPath", quotePS(snapshotPath))
	body = strings.ReplaceAll(body, "$metaPath", quotePS(metaPath))
	body = strings.ReplaceAll(body, "$backupDir", quotePS(backupDir))
	out, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("function should return false rather than throw: %v\n%s", err, out)
	}
	if !strings.Contains(out, "RESULT=False") {
		t.Fatalf("expected false result:\n%s", out)
	}
	current, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(current) != string(original) {
		t.Fatal("current DB changed after failed pre-move verification")
	}
	if _, err := os.Stat(backupDir); !os.IsNotExist(err) {
		t.Fatalf("no move backup should be created before verification, stat err=%v", err)
	}
}

func TestR2PowerShellFailedPostMoveRestoreReversesCurrentDB(t *testing.T) {
	svc := newR0TestService(t)
	if err := svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}
	dbPath := svc.Paths.StateDB()
	if err := svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	snapshotDir := filepath.Join(t.TempDir(), "snapshot")
	if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snapshotPath := filepath.Join(snapshotDir, "state.db")
	if err := copyFile(dbPath, snapshotPath); err != nil {
		t.Fatal(err)
	}
	hash, size, err := hashFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(snapshotDir, "metadata.json")
	if err := writeJSONAtomic(metaPath, DBSnapshotMetadata{
		SchemaVersion: ExpectedDatabaseSchemaVersion,
		SnapshotPath:  snapshotPath,
		SHA256:        hash,
		SizeBytes:     size,
		QuickCheck:    "ok",
	}); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	original = append(original, []byte("MIGRATED-AFTER-SWITCH")...)
	if err := os.WriteFile(dbPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"state.db-wal", "state.db-shm"} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(dbPath), name), []byte("wal-shm-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backupDir := filepath.Join(t.TempDir(), "post-migration-current-data")
	scriptPath := r2RenderFunctionsScript(t, svc, "failed-post-move")
	body := `function global:Move-Item {
  [CmdletBinding()]
  param([string]$Path, [string]$LiteralPath, [string]$Destination, [switch]$Force)
  if ($LiteralPath) { $source = $LiteralPath } else { $source = $Path }
  if ($source -and "$source" -like '*.restore-*') { throw 'injected final snapshot replacement failure' }
  if ($LiteralPath) {
    Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force
  } else {
    Microsoft.PowerShell.Management\Move-Item -Path $Path -Destination $Destination -Force:$Force
  }
}
$ok = Restore-DatabaseSnapshot $dbPath $snapshotPath 'r2-post-move-failure' $metaPath $backupDir 'scope' '0.2.29'
Write-Output ("RESULT=" + $ok)
Write-Output ("STATUS=" + $script:lastDBRestore.status)
Write-Output ("ERROR=" + $script:lastDBRestore.error)
Write-Output ("PRESERVED=" + $script:lastDBRestore.preserved_current_db)
Write-Output ("BACKUP=" + $script:lastDBRestore.current_data_backup_dir)`
	body = strings.ReplaceAll(body, "$dbPath", quotePS(dbPath))
	body = strings.ReplaceAll(body, "$snapshotPath", quotePS(snapshotPath))
	body = strings.ReplaceAll(body, "$metaPath", quotePS(metaPath))
	body = strings.ReplaceAll(body, "$backupDir", quotePS(backupDir))
	out, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("function should reverse and return false rather than throw: %v\n%s", err, out)
	}
	for _, want := range []string{"RESULT=False", "STATUS=failed", "PRESERVED=True"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s", want, out)
		}
	}
	current, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(current) != string(original) {
		t.Fatal("current migrated DB was not reverse-restored after failed snapshot replacement")
	}
	for _, name := range []string{"state.db-wal", "state.db-shm"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(dbPath), name)); err != nil {
			t.Fatalf("companion file %s was not reverse-restored: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(backupDir, "current-data-backup.json")); err != nil {
		t.Fatalf("move journal/manifest should remain in independent backup dir: %v", err)
	}
}

func TestR2SetPhaseExpectedRevisionCAS(t *testing.T) {
	svc := newR0TestService(t)
	op := newUpdateOperation("apply", "0.2.29-r2", BuildVersion, "")
	op.Phase = "staged"
	op.Revision = 1
	if err := svc.saveUpdateOp(op); err != nil {
		t.Fatal(err)
	}
	scriptPath := r2RenderFunctionsScript(t, svc, "cas")
	body := `try {
  Set-Phase 'committed' '' 99
  Write-Output 'UNEXPECTED_SUCCESS'
} catch {
  Write-Output ('CONFLICT:' + $_.Exception.Message)
}`
	out, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("CAS failure is caught by wrapper: %v\n%s", err, out)
	}
	if !strings.Contains(out, "CONFLICT") {
		t.Fatalf("expected revision conflict:\n%s", out)
	}
	loaded, err := svc.loadUpdateOp(op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Phase != "staged" || loaded.Revision != 1 || loaded.Committed {
		t.Fatalf("stale CAS wrote journal: phase=%s revision=%d committed=%v", loaded.Phase, loaded.Revision, loaded.Committed)
	}
}

func TestR2LaunchConcurrentCASStartsOneScript(t *testing.T) {
	svc := newR0TestService(t)
	info := UpdateInfo{LatestVersion: "0.2.29-r2", State: "staged"}
	op := newUpdateOperation("apply", "0.2.29-r2", BuildVersion, "")
	op.Phase = "staged"
	if err := svc.saveUpdateOp(op); err != nil {
		t.Fatal(err)
	}
	info.ApplyOpID = op.ID
	info.OperationID = op.ID
	if err := svc.saveUpdateInfo(info); err != nil {
		t.Fatal(err)
	}
	scriptDir := svc.updateDir(info.LatestVersion)
	if err := os.MkdirAll(scriptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(scriptDir, "apply-update.ps1")
	if err := os.WriteFile(scriptPath, []byte("exit 0"), 0o700); err != nil {
		t.Fatal(err)
	}

	var starts int32
	oldStart := startUpdateScriptProcess
	starter := launch38Starter(t, svc, "ready")
	startUpdateScriptProcess = func(path string) (*exec.Cmd, error) {
		atomic.AddInt32(&starts, 1)
		return starter(path)
	}
	t.Cleanup(func() { startUpdateScriptProcess = oldStart })

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- svc.LaunchUpdateScript()
		}()
	}
	wg.Wait()
	close(errs)
	var success, conflict int
	for err := range errs {
		if err == nil {
			success++
		} else if errors.Is(err, ErrUpdateAlreadyRunning) {
			conflict++
		} else {
			t.Fatalf("unexpected launch error: %v", err)
		}
	}
	if success != 1 || conflict != 1 || atomic.LoadInt32(&starts) != 1 {
		t.Fatalf("concurrent launch counts success=%d conflict=%d starts=%d", success, conflict, starts)
	}
	loaded, err := svc.loadUpdateOp(op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Phase != "waiting_exit" || loaded.Revision != 2 {
		t.Fatalf("claim and handoff not persisted: phase=%s revision=%d", loaded.Phase, loaded.Revision)
	}
}

func TestR2ConcurrentRollbackClaimOnlyOneTakesOver(t *testing.T) {
	svc := newR0TestService(t)
	op := newUpdateOperation("rollback", "0.2.28", BuildVersion, "")
	// Simulate the old process having exited and the rollback script being
	// ready to claim the switch. The durable journal revision is the CAS
	// boundary; two concurrent callers must not both start a script.
	op.Phase = "staged"
	op.Revision = 4
	if err := svc.saveUpdateOp(op); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.claimUpdateLaunch(op)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	won, conflict := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			won++
		case errors.Is(err, ErrUpdateAlreadyRunning):
			conflict++
		default:
			t.Fatalf("unexpected claim error: %v", err)
		}
	}
	if won != 1 || conflict != 1 {
		t.Fatalf("rollback claim counts won=%d conflict=%d", won, conflict)
	}
	loaded, err := svc.loadUpdateOp(op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Phase != "launching" || loaded.Revision != 5 {
		t.Fatalf("claimed phase wrong: %s rev=%d", loaded.Phase, loaded.Revision)
	}
}

func TestR2RenewUpdateLockAtomicReplacesExisting(t *testing.T) {
	svc := newR0TestService(t)
	op := newUpdateOperation("apply", "0.2.29-r2", BuildVersion, "")
	op.Phase = "waiting_exit"
	if err := svc.acquireUpdateLock(op); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.releaseUpdateLock(op.ID) })
	before, err := os.ReadFile(svc.updateLockPath())
	if err != nil {
		t.Fatal(err)
	}
	var expiredMeta updateLockRecord
	if err := json.Unmarshal(before, &expiredMeta); err != nil {
		t.Fatal(err)
	}
	expiredMeta.ExpiresAt = "2000-01-01T00:00:00Z"
	if err := replaceUpdateLock(svc.updateLockPath(), expiredMeta); err != nil {
		t.Fatal(err)
	}
	expiredRaw, err := os.ReadFile(svc.updateLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RenewUpdateLock(op.ID, op.LeaseID); err != nil {
		t.Fatalf("same owner renewal failed: %v", err)
	}
	after, err := os.ReadFile(svc.updateLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(expiredRaw) == string(after) {
		t.Fatal("renewal did not atomically rewrite expired lock")
	}
	if err := svc.RenewUpdateLock(op.ID, "other-lease"); err == nil || !strings.Contains(err.Error(), "租约") {
		t.Fatalf("wrong lease should be rejected, got %v", err)
	}
	if err := svc.RenewUpdateLock("other-op", op.LeaseID); err == nil || !strings.Contains(err.Error(), "不属于当前操作") {
		t.Fatalf("wrong operation owner should be rejected, got %v", err)
	}
}

func TestR2StrictReadyRejectsFalseOKAndLegacyRecoveryDegraded(t *testing.T) {
	svc := newR0TestService(t)
	scriptPath := r2RenderFunctionsScript(t, svc, "ready")
	body := `$st = [pscustomobject]@{ ok=$false; pid=$PID; version='0.2.29'; build_info_ok=$true; db_ok=$true; migration_ok=$true; assets_ok=$true }
$err = Check-ReadyStatus $st $PID '0.2.29' '' '' '' $true
Write-Output ("OKFALSE=" + $err)`
	out, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("strict status check threw: %v\n%s", err, out)
	}
	if !strings.Contains(out, "ok=false") {
		t.Fatalf("expected ok=false rejection, got:\n%s", out)
	}

	appDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(appDir, "build-info.json"), []byte(`{"version":"0.2.29","git_commit":"abc"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	proc := "[pscustomobject]@{ HasExited=$false; Id=$PID }"
	body = `$proc = ` + proc + `
$err = Wait-RecoveryHealth $proc ` + quotePS(appDir) + ` ` + quotePS(filepath.Join(t.TempDir(), "missing-ready.json")) + ` 'token' 80 '0.2.29' 'abc' 'op' $true $false
Write-Output ("STRICT=" + $err)`
	out, err = r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("strict recovery wait threw: %v\n%s", err, out)
	}
	if !strings.Contains(out, "strict recovery") {
		t.Fatalf("current version process-only fallback must fail, got:\n%s", out)
	}

	body = `$proc = ` + proc + `
$err = Wait-RecoveryHealth $proc ` + quotePS(appDir) + ` ` + quotePS(filepath.Join(t.TempDir(), "missing-ready.json")) + ` 'token' 80 '0.2.28' '' 'op' $false $true
Write-Output ("LEGACY_ERR=[" + $err + "] DEGRADED=" + $script:recoveryLegacyDegraded)`
	out, err = r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("legacy recovery wait threw: %v\n%s", err, out)
	}
	if !strings.Contains(out, "LEGACY_ERR=[]") || !strings.Contains(out, "DEGRADED=True") {
		t.Fatalf("legacy target should degrade explicitly, got:\n%s", out)
	}
}

func TestR2PowerShellQuarantinesLockedCandidateBeforeDirectoryRestore(t *testing.T) {
	root := t.TempDir()
	app1 := filepath.Join(root, "locked-app")
	old1 := filepath.Join(root, "locked-old")
	swap1 := filepath.Join(root, "locked-swap")
	app2 := filepath.Join(root, "clean-app")
	old2 := filepath.Join(root, "clean-old")
	swap2 := filepath.Join(root, "clean-swap")
	for _, dir := range []string{app1, old1, swap1, app2, old2, swap2} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(filepath.Join(app1, "LeeSandbox.exe"), "candidate-1")
	writeTestFile(filepath.Join(app1, "candidate.txt"), "still-locked")
	writeTestFile(filepath.Join(old1, "LeeSandbox.exe"), "old-1")
	writeTestFile(filepath.Join(app2, "LeeSandbox.exe"), "candidate-2")
	writeTestFile(filepath.Join(old2, "LeeSandbox.exe"), "old-2")

	svc := newR0TestService(t)
	scriptPath := r2RenderFunctionsScript(t, svc, "restore-dir")
	scriptRaw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Restore-PreviousAppDirectory", "failed-candidate-", "recovery launcher missing"} {
		if !strings.Contains(string(scriptRaw), want) {
			t.Fatalf("rendered script missing %q", want)
		}
	}

	body := `function global:Remove-Item {
  [CmdletBinding()]
  param([string]$LiteralPath, [switch]$Recurse, [switch]$Force)
  if ($LiteralPath -eq __APP1__) { throw 'injected locked candidate file' }
  Microsoft.PowerShell.Management\Remove-Item -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force -ErrorAction Stop
}
$err1 = Restore-PreviousAppDirectory __APP1__ __OLD1__ __SWAP1__ 'LeeSandbox.exe'
$err2 = Restore-PreviousAppDirectory __APP2__ __OLD2__ __SWAP2__ 'LeeSandbox.exe'
Write-Output ("ERR1=[" + $err1 + "]")
Write-Output ("ERR2=[" + $err2 + "]")`
	replacer := strings.NewReplacer(
		"__APP1__", quotePS(app1),
		"__OLD1__", quotePS(old1),
		"__SWAP1__", quotePS(swap1),
		"__APP2__", quotePS(app2),
		"__OLD2__", quotePS(old2),
		"__SWAP2__", quotePS(swap2),
	)
	out, err := r2RunPowerShellBody(t, scriptPath, replacer.Replace(body))
	if err != nil {
		t.Fatalf("directory restore function threw: %v\n%s", err, out)
	}
	if !strings.Contains(out, "ERR1=[]") || !strings.Contains(out, "ERR2=[]") {
		t.Fatalf("unexpected restore errors:\n%s", out)
	}

	got1, err := os.ReadFile(filepath.Join(app1, "LeeSandbox.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got1) != "old-1" {
		t.Fatalf("locked scenario restored launcher content = %q", got1)
	}
	if _, err := os.Stat(filepath.Join(app1, "old")); !os.IsNotExist(err) {
		t.Fatalf("old directory was nested inside app: %v", err)
	}
	quarantined, err := filepath.Glob(filepath.Join(swap1, "failed-candidate-*", "candidate.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(quarantined) != 1 {
		t.Fatalf("expected one quarantined candidate tree, got %v", quarantined)
	}

	got2, err := os.ReadFile(filepath.Join(app2, "LeeSandbox.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got2) != "old-2" {
		t.Fatalf("clean scenario restored launcher content = %q", got2)
	}
	if _, err := os.Stat(filepath.Join(app2, "old")); !os.IsNotExist(err) {
		t.Fatalf("clean old directory was nested: %v", err)
	}
}
