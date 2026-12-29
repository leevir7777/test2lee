//go:build windows

package sbx

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestR2LegacyReadyZeroPIDFileAndHTTPIdentity(t *testing.T) {
	svc := newR0TestService(t)
	scriptPath := r2RenderFunctionsScript(t, svc, "legacy-pid")
	body := `$rf = [pscustomobject]@{ pid=0; url='http://127.0.0.1:18080/api/update/ready'; token='tok'; operation_id=''; nonce='' }
$fileErr = Test-ReadyFileIdentity $rf 123 'op' '' $true $true
Write-Output ("LEGACY_FILE=[" + $fileErr + "]")
$st = [pscustomobject]@{ ok=$true; pid=0; version='0.2.28'; git_commit='oldcommit'; db_ok=$true; db_ready=$true; migration_ok=$true; assets_ok=$true }
$statusErr = Check-ReadyStatus $st 123 '0.2.28' 'oldcommit' 'op' '' $true $true
Write-Output ("LEGACY_HTTP=[" + $statusErr + "]")
$badPid = [pscustomobject]@{ pid=999; url='http://127.0.0.1:18080/api/update/ready'; token='tok' }
$badErr = Test-ReadyFileIdentity $badPid 123 'op' '' $true $true
Write-Output ("WRONG_PID=[" + $badErr + "]")
$rootLegacy = [pscustomobject]@{ pid=0; url='http://127.0.0.1:18080'; token='tok'; operation_id=''; nonce='' }
$rootLegacyErr = Test-ReadyFileIdentity $rootLegacy 123 'op' '' $true $true
Write-Output ("LEGACY_ROOT=[" + $rootLegacyErr + "]")
$rootStrict = [pscustomobject]@{ pid=123; url='http://127.0.0.1:18080'; token='tok'; operation_id='op'; nonce='' }
$rootStrictErr = Test-ReadyFileIdentity $rootStrict 123 'op' '' $true $false
Write-Output ("STRICT_ROOT=[" + $rootStrictErr + "]")
$resolvedRoot = Resolve-ReadyHttpUrl 'http://127.0.0.1:18080' $true
Write-Output ("RESOLVED_ROOT=[" + $resolvedRoot + "]")
$strictErr = Check-ReadyStatus $st 123 '0.2.29' 'oldcommit' 'op' 'nonce' $true $false
Write-Output ("STRICT_ZERO_PID=[" + $strictErr + "]")`
	out, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("legacy ready policy script failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"LEGACY_FILE=[]",
		"LEGACY_HTTP=[]",
		"WRONG_PID=[ready file PID mismatch",
		"LEGACY_ROOT=[]",
		"STRICT_ROOT=[ready URL path is not fixed endpoint",
		"RESOLVED_ROOT=[http://127.0.0.1:18080/api/update/ready]",
		"STRICT_ZERO_PID=[ready PID mismatch",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s", want, out)
		}
	}
}

func TestR2LegacyZeroPIDRollbackCommits(t *testing.T) {
	oldVersion, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.29"
	BuildCommit = "source-commit-0229"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVersion, oldCommit })

	fx := newFaultUpdateFixture(t, "0.2.29", "0.2.30", false)
	backupDir := filepath.Join(fx.roamingDir, "updates", "backups", "0.2.29")
	if err := os.WriteFile(filepath.Join(backupDir, ".lee-version"), []byte("0.2.28"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, backupDir, "0.2.28")
	setFaultBuildCommit(t, backupDir, "oldcommit")
	readyExe := filepath.Join(fx.root, "legacy-zero-ready.exe")
	buildP0ReadyExe(t, readyExe)
	if err := copyFaultFile(readyExe, filepath.Join(backupDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	writeP0RuntimeAssets(t, backupDir, readyExe)
	writeP0ManifestFiles(t, backupDir, "0.2.28", "oldcommit")

	t.Setenv("P0_READY_MODE", "ok")
	t.Setenv("P0_LEGACY_ZERO_PID", "1")

	res, err := fx.svc.PrepareRollback()
	if err != nil {
		t.Fatal(err)
	}
	code, out := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultRollbackLogPath(fx))
	if code != 0 {
		t.Fatalf("legacy rollback should commit, code=%d output:\n%s", code, out)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.28" {
		t.Fatalf("restored version=%q want 0.2.28", got)
	}
	info := fx.svc.LoadUpdateInfo()
	op, err := fx.svc.loadUpdateOp(info.RollbackOpID)
	if err != nil {
		t.Fatal(err)
	}
	if !op.Committed || op.Phase != "committed" {
		t.Fatalf("legacy rollback operation not committed: %+v", op)
	}
}

func TestR2RollbackFailureRecoveryUsesSourceVersionAndCommit(t *testing.T) {
	oldVersion, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.29"
	BuildCommit = "source-commit-0229"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVersion, oldCommit })
	oldHealthWait := updateCandidateHealthWait
	t.Cleanup(func() { updateCandidateHealthWait = oldHealthWait })

	fx := newFaultUpdateFixture(t, "0.2.29", "0.2.30", false)
	updateCandidateHealthWait = 10 * time.Second
	backupDir := filepath.Join(fx.roamingDir, "updates", "backups", "0.2.29")
	if err := os.WriteFile(filepath.Join(backupDir, ".lee-version"), []byte("0.2.28"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, backupDir, "0.2.28")
	setFaultBuildCommit(t, backupDir, "oldcommit")
	readyExe := filepath.Join(fx.root, "rollback-recovery-ready.exe")
	buildP0ReadyExe(t, readyExe)
	if err := copyFaultFile(readyExe, filepath.Join(backupDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "ready-mode.txt"), []byte("notready"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeP0RuntimeAssets(t, backupDir, readyExe)
	writeP0ManifestFiles(t, backupDir, "0.2.28", "oldcommit")

	// The restored source tree is a strict 0.2.29 ready process and must not
	// inherit the target-only ready-mode file.
	if err := copyFaultFile(readyExe, fx.oldExe); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, fx.appDir, "0.2.29")
	setFaultBuildCommit(t, fx.appDir, "source-commit-0229")
	writeP0RuntimeAssets(t, fx.appDir, readyExe)

	res, err := fx.svc.PrepareRollback()
	if err != nil {
		t.Fatal(err)
	}
	code, out := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultRollbackLogPath(fx))
	if code == 0 {
		t.Fatalf("target rollback failure should still exit non-zero after recovery:\n%s", out)
	}
	if !strings.Contains(out, "recovery health check passed") {
		t.Fatalf("source recovery health did not pass:\n%s", out)
	}
	if strings.Contains(out, "recovery health check failed") {
		t.Fatalf("recovery health unexpectedly failed:\n%s", out)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.29" {
		t.Fatalf("source version after recovery=%q want 0.2.29", got)
	}
	if pid := waitFaultPIDFile(t, fx.pidFile); pid == 0 || !processAlive(pid) {
		t.Fatal("recovered source process was not alive")
	}
	info := fx.svc.LoadUpdateInfo()
	op, err := fx.svc.loadUpdateOp(info.RollbackOpID)
	if err != nil {
		t.Fatal(err)
	}
	if op.SourceVersion != "0.2.29" || op.SourceCommit != "source-commit-0229" {
		t.Fatalf("source identity not persisted: version=%q commit=%q", op.SourceVersion, op.SourceCommit)
	}
}

func TestR2WaitingExitAbortPersistsFailedJournal(t *testing.T) {
	tests := []struct {
		name        string
		foreignLock bool
		wantReason  string
	}{
		{name: "old-process-timeout", wantReason: "old process still running after wait timeout"},
		{name: "foreign-live-owner", foreignLock: true, wantReason: "another update/rollback is running"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			scriptPath := filepath.Join(root, "abort.ps1")
			journalPath := filepath.Join(root, "operation.json")
			logPath := filepath.Join(root, "update.log")
			lockPath := filepath.Join(root, "update.lock")
			params := updateScriptParams{
				OpID:           "op-abort-" + tc.name,
				Kind:           "apply",
				TargetVersion:  "0.2.29",
				ExpectedCommit: "target-commit",
				SourceVersion:  BuildVersion,
				SourceCommit:   BuildCommit,
				AppDir:         filepath.Join(root, "app"),
				CandidateDir:   filepath.Join(root, "candidate"),
				BackupDir:      filepath.Join(root, "backup"),
				LaunchName:     "LeeSandbox.exe",
				LockPath:       lockPath,
				JournalPath:    journalPath,
				LogPath:        logPath,
				ReadyFile:      filepath.Join(root, "ready.json"),
				ReadyToken:     "token",
				DBPath:         filepath.Join(root, "state.db"),
				HealthWaitMS:   10,
				ReadyTimeoutMS: 10,
				OldPID:         424242,
				SwapParent:     root,
			}
			if err := os.MkdirAll(params.AppDir, 0o755); err != nil {
				t.Fatal(err)
			}
			mockProcesses := `function Wait-Process { param([int]$Id,[int]$Timeout,[switch]$ErrorAction) }
function Get-Process { param([int]$Id,[switch]$ErrorAction) [pscustomobject]@{ Id=$Id } }
`
			if err := os.WriteFile(scriptPath, []byte("\ufeff"+mockProcesses+renderUpdatePowerShell(params)), 0o700); err != nil {
				t.Fatal(err)
			}
			initialJournal := map[string]any{
				"id":             params.OpID,
				"phase":          "waiting_exit",
				"revision":       0,
				"committed":      false,
				"source_version": BuildVersion,
			}
			journalRaw, err := json.Marshal(initialJournal)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journalPath, journalRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.foreignLock {
				lockJSON := `{"pid":424242,"operation_id":"foreign-op","phase":"waiting_exit"}`
				if err := os.WriteFile(lockPath, []byte(lockJSON), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			wrapperPath := filepath.Join(root, "wrapper.ps1")
			wrapper := `function Wait-Process { param([int]$Id,[int]$Timeout,[switch]$ErrorAction) }
function Get-Process { param([int]$Id,[switch]$ErrorAction) [pscustomobject]@{ Id=$Id } }
. '` + scriptPath + `'
`
			if err := os.WriteFile(wrapperPath, []byte("\ufeff"+wrapper), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("powershell.exe", "-NoProfile", "-File", wrapperPath)
			out, runErr := cmd.CombinedOutput()
			if runErr != nil {
				t.Logf("abort wrapper exit error: %v output=%s", runErr, out)
			}
			raw, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatalf("journal not written: %v\n%s", err, out)
			}
			var journal map[string]any
			if err := json.Unmarshal(raw, &journal); err != nil {
				t.Fatalf("journal invalid: %v\n%s", err, raw)
			}
			if journal["phase"] != "failed" {
				logRaw, _ := os.ReadFile(logPath)
				t.Fatalf("phase=%v want failed; journal=%s output=%s log=%s", journal["phase"], raw, out, logRaw)
			}
			errText, _ := journal["error"].(string)
			if !strings.Contains(errText, tc.wantReason) {
				t.Fatalf("error=%q does not contain %q", errText, tc.wantReason)
			}
			if journal["committed"] == true {
				t.Fatalf("abort must remain uncommitted: %s", raw)
			}
		})
	}
}

func TestR2StaleWaitingExitReconcilesButLiveOwnerBlocks(t *testing.T) {
	oldVersion, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.29"
	BuildCommit = "source-commit-0229"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVersion, oldCommit })

	t.Run("dead-lock-and-matching-source", func(t *testing.T) {
		svc := newR0TestService(t)
		info := UpdateInfo{State: "rolling_back", RollbackTargetVersion: "0.2.28"}
		op := newUpdateOperation("rollback", "0.2.28", BuildVersion, "target-commit")
		op.ID = "op-stale-waiting"
		op.Phase = "waiting_exit"
		op.Error = "abort: old process still running after wait timeout"
		if err := svc.saveUpdateOp(op); err != nil {
			t.Fatal(err)
		}
		info.RollbackOpID = op.ID
		if err := svc.saveUpdateInfo(info); err != nil {
			t.Fatal(err)
		}

		svc.reconcileUpdateState()
		reloaded, err := svc.loadUpdateOp(op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if reloaded.Phase != "failed" || reloaded.Committed {
			t.Fatalf("stale op not converged: phase=%s committed=%v", reloaded.Phase, reloaded.Committed)
		}
		if !strings.Contains(reloaded.Error, "未发现存活脚本") || !strings.Contains(reloaded.Error, "old process still running") {
			t.Fatalf("failure reason did not preserve history: %q", reloaded.Error)
		}
		if updateLaunchActive(reloaded.Phase) {
			t.Fatal("failed phase must not remain launch-active")
		}
	})

	t.Run("live-owner-remains-active", func(t *testing.T) {
		svc := newR0TestService(t)
		info := UpdateInfo{State: "rolling_back", RollbackTargetVersion: "0.2.28"}
		op := newUpdateOperation("rollback", "0.2.28", BuildVersion, "target-commit")
		op.ID = "op-live-waiting"
		op.Phase = "waiting_exit"
		if err := svc.saveUpdateOp(op); err != nil {
			t.Fatal(err)
		}
		info.RollbackOpID = op.ID
		if err := svc.saveUpdateInfo(info); err != nil {
			t.Fatal(err)
		}
		if err := svc.acquireUpdateLock(op); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { svc.releaseUpdateLock(op.ID) })

		svc.reconcileUpdateState()
		reloaded, err := svc.loadUpdateOp(op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if reloaded.Phase != "waiting_exit" || reloaded.Committed {
			t.Fatalf("live owner must not be failed: phase=%s committed=%v", reloaded.Phase, reloaded.Committed)
		}
	})
}
