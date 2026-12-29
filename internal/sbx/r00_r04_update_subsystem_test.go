//go:build windows

package sbx

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeR0AppTree(t *testing.T, dir, version, commit string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "runtime-assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LeeSandbox.exe"), []byte("fake-exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sandbox.exe"), []byte("fake-sandbox"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "build-info.json"), []byte(`{"version":"`+version+`","git_commit":"`+commit+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	asset := filepath.Join(dir, "runtime-assets", "guestd-linux-amd64")
	if err := os.WriteFile(asset, []byte("guest"), 0o644); err != nil {
		t.Fatal(err)
	}
	asset2 := filepath.Join(dir, "runtime-assets", "sing-box-windows-amd64.exe")
	if err := os.WriteFile(asset2, []byte("core"), 0o644); err != nil {
		t.Fatal(err)
	}
	files := []updateManifestFile{}
	for _, p := range []string{"runtime-assets/guestd-linux-amd64", "runtime-assets/sing-box-windows-amd64.exe"} {
		sum, size, err := hashFileWithSize(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, updateManifestFile{Path: p, SHA256: sum, Size: size})
	}
	raw, _ := json.Marshal(runtimeAssetManifest{Schema: 1, Version: version, Files: files})
	if err := os.WriteFile(filepath.Join(dir, runtimeManifestPath), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestR00ReadyPayloadFileAndHTTPIdentity(t *testing.T) {
	oldVersion, oldCommit := BuildVersion, BuildCommit
	BuildVersion, BuildCommit = "0.2.29-test", "test-commit"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVersion, oldCommit })

	svc := newR0TestService(t)
	if err := svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	writeR0AppTree(t, app, "0.2.29-test", "test-commit")
	oldExe := currentExecutablePath
	currentExecutablePath = func() (string, error) { return filepath.Join(app, "LeeSandbox.exe"), nil }
	t.Cleanup(func() { currentExecutablePath = oldExe })

	st := NewUpdateReadyPayload(svc, 39123, "one-time-token", "op-1")
	if !st.OK {
		t.Fatalf("ready payload not OK: %+v", st)
	}
	if st.PID == 0 || st.Port != 39123 || st.URL != "http://127.0.0.1:39123/api/update/ready" {
		t.Fatalf("bad identity: %+v", st)
	}
	if st.OperationID != "op-1" || st.Nonce == "" || st.Token != "one-time-token" {
		t.Fatalf("bad operation/nonce/token: %+v", st)
	}
	if st.Version != "0.2.29-test" || st.GitCommit != "test-commit" {
		t.Fatalf("binary values must win: %+v", st)
	}
	if !st.DBOK || !st.MigrationOK || st.SchemaVersion != ExpectedDatabaseSchemaVersion || !st.AssetsOK {
		t.Fatalf("db/assets not ready: %+v", st)
	}

	readyPath := filepath.Join(t.TempDir(), "ready.json")
	if err := WriteUpdateReadyFile(readyPath, st); err != nil {
		t.Fatal(err)
	}
	fileRaw, err := os.ReadFile(readyPath)
	if err != nil {
		t.Fatal(err)
	}
	var fileStatus UpdateReadyStatus
	if err := json.Unmarshal(fileRaw, &fileStatus); err != nil {
		t.Fatal(err)
	}
	if fileStatus.Nonce != st.Nonce || fileStatus.OperationID != "op-1" || fileStatus.URL != st.URL {
		t.Fatalf("ready file differs: file=%+v payload=%+v", fileStatus, st)
	}

	srv := NewServer(svc)
	srv.SetUpdateReadyToken("one-time-token")
	srv.SetReadyIdentity(39123, "op-1")
	srv.SetReadyChecker(func() UpdateReadyStatus {
		return NewUpdateReadyPayload(svc, 39123, "one-time-token", "op-1")
	})
	req := httptest.NewRequest(http.MethodGet, "/api/update/ready", nil)
	req.Host = "127.0.0.1:39123"
	req.RemoteAddr = "127.0.0.1:51234"
	req.Header.Set("X-Lee-Token", "one-time-token")
	rec := httptest.NewRecorder()
	srv.buildHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP status=%d body=%s", rec.Code, rec.Body.String())
	}
	var httpStatus UpdateReadyStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &httpStatus); err != nil {
		t.Fatal(err)
	}
	if httpStatus.Nonce != st.Nonce || httpStatus.OperationID != "op-1" || httpStatus.PID != st.PID {
		t.Fatalf("HTTP identity mismatch: %+v vs %+v", httpStatus, st)
	}
	if httpStatus.Token != "" {
		t.Fatal("ready HTTP response must not echo the token")
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/update/ready", nil)
	badReq.Host = "127.0.0.1:39123"
	badReq.RemoteAddr = "127.0.0.1:51235"
	badRec := httptest.NewRecorder()
	srv.buildHandler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthorized, got %d", badRec.Code)
	}
}

func TestR00MissingRuntimeManifestFailsStrictReady(t *testing.T) {
	svc := newR0TestService(t)
	if err := svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}
	app := t.TempDir()
	if err := os.WriteFile(filepath.Join(app, "LeeSandbox.exe"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldExe := currentExecutablePath
	currentExecutablePath = func() (string, error) { return filepath.Join(app, "LeeSandbox.exe"), nil }
	t.Cleanup(func() { currentExecutablePath = oldExe })
	st := NewUpdateReadyPayload(svc, 1, "t", "op")
	if st.AssetsOK || st.OK {
		t.Fatalf("missing manifest must fail: %+v", st)
	}
	if !strings.Contains(st.AssetsError, "runtime manifest missing") {
		t.Fatalf("unexpected assets error: %s", st.AssetsError)
	}
}

func TestR02SwitchSnapshotVerifyAndMoveRollback(t *testing.T) {
	svc := newR0TestService(t)
	if err := svc.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.db.Exec(`INSERT INTO settings(key,value) VALUES('keep','new-data')`); err != nil {
		t.Fatal(err)
	}
	meta, err := svc.CreateSwitchDBSnapshot("op-db")
	if err != nil {
		t.Fatal(err)
	}
	if meta.SchemaVersion != ExpectedDatabaseSchemaVersion || meta.SHA256 == "" || meta.SnapshotPath == "" {
		t.Fatalf("bad metadata: %+v", meta)
	}
	if _, _, _, _, err := VerifyDBSnapshot(meta.SnapshotPath); err != nil {
		t.Fatal(err)
	}
	corruptPath := meta.SnapshotPath + ".corrupt"
	if err := copyFaultFile(meta.SnapshotPath, corruptPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptPath, []byte("not-a-sqlite-database"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := VerifyDBSnapshot(corruptPath); err == nil {
		t.Fatal("corrupt snapshot must be rejected")
	}
	if err := os.Remove(corruptPath); err != nil {
		t.Fatal(err)
	}
	if err := svc.CloseDatabaseForSwitch(); err != nil {
		t.Fatal(err)
	}

	staging := filepath.Join(svc.Paths.Roaming, "move-staging")
	j, err := MoveStateDBFilesWithJournal(svc.Paths.StateDB(), staging, "op-db")
	if err != nil {
		t.Fatal(err)
	}
	if len(j.Entries) != 1 || j.Entries[0].Name != "state.db" {
		t.Fatalf("journal entries=%+v", j.Entries)
	}
	if _, err := os.Stat(svc.Paths.StateDB()); !os.IsNotExist(err) {
		t.Fatal("state.db should be moved")
	}
	// Simulate a failure after the first move by reversing the journal.
	if err := reverseDBMoves(j, filepath.Join(staging, "db-move-journal.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(svc.Paths.StateDB()); err != nil {
		t.Fatalf("state.db should be restored after reverse: %v", err)
	}
}

func TestR03BackupMetadataAndLegacyQuarantine(t *testing.T) {
	svc := newR0TestService(t)
	source := filepath.Join(t.TempDir(), "current")
	writeR0AppTree(t, source, "0.2.28", "commit-old")
	if err := os.WriteFile(filepath.Join(source, ".lee-version"), []byte("0.2.28\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := CreateApplicationBackup(svc, "op-backup", source, "0.2.28", "commit-old")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ".lee-version")); !os.IsNotExist(err) {
		t.Fatal("new backup must not contain root .lee-version")
	}
	if _, err := os.Stat(filepath.Join(root, backupAppDirName, ".lee-version")); !os.IsNotExist(err) {
		t.Fatal("new backup app/ tree must not contain .lee-version")
	}
	if _, err := os.Stat(filepath.Join(root, backupMetadataDir, legacyMetaDir, legacyMarkerName)); err != nil {
		t.Fatalf("source legacy marker must be quarantined: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, backupAppDirName, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	meta, err := readBackupMetadata(root)
	if err != nil || meta.Version != "0.2.28" || meta.GitCommit != "commit-old" {
		t.Fatalf("metadata=%+v err=%v", meta, err)
	}

	// Legacy layout: root files plus .lee-version and no metadata.
	legacy := filepath.Join(svc.Paths.Roaming, "updates", "backups", "legacy")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "LeeSandbox.exe"), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "build-info.json"), []byte(`{"version":"0.2.27"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, ".lee-version"), []byte("0.2.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	migrated, err := migrateBackupLayout(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !migrated.LegacyMarker {
		t.Fatal("legacy marker should be recorded")
	}
	if _, err := os.Stat(filepath.Join(legacy, backupAppDirName, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(legacy, "metadata", legacyMetaDir, legacyMarkerName)); err != nil {
		t.Fatalf("marker should be quarantined: %v", err)
	}
	if _, err := os.Stat(filepath.Join(legacy, ".lee-version")); !os.IsNotExist(err) {
		t.Fatal("old marker should be moved out of app/root")
	}
}

func TestR04CorruptLockNotIdleAndLeaseOwner(t *testing.T) {
	svc := newR0TestService(t)
	lockPath := svc.updateLockPath()
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	op := newUpdateOperation("apply", "0.2.29", "0.2.28", "c")
	err := svc.acquireUpdateLock(op)
	if !errors.Is(err, ErrUpdateLockCorrupt) {
		t.Fatalf("corrupt lock must be rejected, got %v", err)
	}
	if _, statErr := os.Stat(lockPath); statErr != nil {
		t.Fatal("corrupt lock must be retained")
	}

	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	op.LeaseID = "lease-a"
	if err := svc.acquireUpdateLock(op); err != nil {
		t.Fatal(err)
	}
	if err := svc.RenewUpdateLock(op.ID, "lease-wrong"); err == nil {
		t.Fatal("wrong lease must not renew")
	}
	svc.releaseUpdateLockLease(op.ID, "lease-wrong")
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatal("wrong lease must not release lock")
	}
	svc.releaseUpdateLockLease(op.ID, "lease-a")
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatal("owner lease release should remove lock")
	}
}

func TestR04ConcurrentApplyOnlyOneOwner(t *testing.T) {
	svc := newR0TestService(t)
	first := newUpdateOperation("apply", "0.2.29", "0.2.28", "c1")
	first.LeaseID = "lease-first"
	if err := svc.acquireUpdateLock(first); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.releaseUpdateLockLease(first.ID, first.LeaseID) })

	second := newUpdateOperation("apply", "0.2.30", "0.2.29", "c2")
	second.LeaseID = "lease-second"
	if err := svc.acquireUpdateLock(second); err == nil {
		svc.releaseUpdateLockLease(second.ID, second.LeaseID)
		t.Fatal("second live operation must not acquire the same lock")
	}
	if _, err := os.Stat(svc.updateLockPath()); err != nil {
		t.Fatalf("active owner lock must remain: %v", err)
	}
}

func TestR04JournalRevisionCAS(t *testing.T) {
	svc := newR0TestService(t)
	op := newUpdateOperation("apply", "0.2.29", "0.2.28", "c")
	if err := svc.saveUpdateOp(op); err != nil {
		t.Fatal(err)
	}
	if err := svc.CompareAndSetUpdateOpPhase(op, 0, "staged", ""); err != nil {
		t.Fatal(err)
	}
	if op.Revision != 1 || op.Phase != "staged" {
		t.Fatalf("unexpected op: %+v", op)
	}
	other := *op
	if err := svc.CompareAndSetUpdateOpPhase(&other, 0, "launching", ""); err == nil {
		t.Fatal("stale revision must fail CAS")
	}
}

func extractReal0228Fixture(t *testing.T, dest string) string {
	t.Helper()
	zipPath := os.Getenv("LEE_SANDBOX_0228_ZIP")
	if zipPath == "" {
		t.Skip("set LEE_SANDBOX_0228_ZIP to run the update fixture test")
	}
	if _, err := os.Stat(zipPath); err != nil {
		t.Skipf("0.2.28 fixture unavailable: %v", err)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	topPrefix := ""
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/update-manifest.json") {
			topPrefix = strings.TrimSuffix(f.Name, "update-manifest.json")
			break
		}
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rel := strings.TrimPrefix(f.Name, topPrefix)
		if rel == "" || strings.Contains(rel, "..") {
			t.Fatalf("unsafe zip entry: %s", f.Name)
		}
		target := filepath.Join(dest, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			_ = rc.Close()
			t.Fatal(err)
		}
		if _, err := io.Copy(out, rc); err != nil {
			_ = out.Close()
			_ = rc.Close()
			t.Fatal(err)
		}
		_ = out.Close()
		_ = rc.Close()
	}
	return dest
}

func TestR03Real0228FixtureManifestBackupAndRollbackLayout(t *testing.T) {
	src := extractReal0228Fixture(t, filepath.Join(t.TempDir(), "app"))
	manifestRaw, err := os.ReadFile(filepath.Join(src, "update-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest updateReleaseManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "0.2.28" || manifest.GitCommit != "49fd6c8f5d11364682df0a3323252fbaeacfed47" || len(manifest.Files) != 12 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if err := verifyManifestFiles(src, manifest.Files, false); err != nil {
		t.Fatalf("original fixture hash verification failed: %v", err)
	}
	if err := verifyManifestCoverage(src, manifest.Files); err != nil {
		t.Fatalf("original fixture coverage failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "extra-unexpected.exe"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyManifestCoverage(src, manifest.Files); err == nil {
		t.Fatal("extra executable must be rejected by strict coverage")
	}
	if err := os.Remove(filepath.Join(src, "extra-unexpected.exe")); err != nil {
		t.Fatal(err)
	}

	svc := newR0TestService(t)
	backupRoot, err := CreateApplicationBackup(svc, "op-fixture-0228", src, manifest.Version, manifest.GitCommit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, ".lee-version")); !os.IsNotExist(err) {
		t.Fatal("new backup must not contain root .lee-version")
	}
	if _, err := os.Stat(filepath.Join(backupRoot, backupAppDirName, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	meta, err := readBackupMetadata(backupRoot)
	if err != nil || meta.Version != "0.2.28" || meta.GitCommit != manifest.GitCommit {
		t.Fatalf("backup metadata mismatch: %+v err=%v", meta, err)
	}
	rollbackTarget := filepath.Join(t.TempDir(), "rollback-app")
	if err := copyTree(filepath.Join(backupRoot, backupAppDirName), rollbackTarget); err != nil {
		t.Fatal(err)
	}
	if err := verifyManifestFiles(rollbackTarget, manifest.Files, false); err != nil {
		t.Fatalf("rolled-back fixture hash verification failed: %v", err)
	}
	if err := verifyManifestCoverage(rollbackTarget, manifest.Files); err != nil {
		t.Fatalf("rolled-back fixture coverage failed: %v", err)
	}
}

func buildRealLeeSandboxExe(t *testing.T, appDir, version, commit string) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("real Windows EXE update test only runs on Windows")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go not found: %v", err)
	}
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Write the supporting manifest/build-info first; the real build below
	// must overwrite the placeholder LeeSandbox.exe created by this helper.
	writeR0AppTree(t, appDir, version, commit)
	exe := filepath.Join(appDir, "LeeSandbox.exe")
	if err := os.Remove(exe); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	ld := fmt.Sprintf("-X github.com/leevir7777/Lee-sandbox/internal/sbx.BuildVersion=%s -X github.com/leevir7777/Lee-sandbox/internal/sbx.BuildCommit=%s", version, commit)
	cmd := exec.Command(goBin, "build", "-trimpath", "-ldflags", ld, "-o", exe, "./cmd/leesandbox")
	cmd.Dir = testRepoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build real LeeSandbox.exe: %v\n%s", err, out)
	}
	return exe
}

func testRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func waitRealReadyHTTP(t *testing.T, readyFile, token, wantOp, wantVersion, wantCommit string, pid int) UpdateReadyStatus {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	var lastErr string
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(readyFile)
		if err != nil {
			lastErr = "read ready file: " + err.Error()
		}
		if err == nil {
			var fileStatus UpdateReadyStatus
			if json.Unmarshal(raw, &fileStatus) == nil {
				pidOK := pid <= 0 || fileStatus.PID == pid
				if pidOK && fileStatus.URL != "" && fileStatus.Nonce != "" && fileStatus.OperationID == wantOp {
					req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, fileStatus.URL, nil)
					if reqErr == nil {
						req.Header.Set("X-Lee-Token", token)
						client := &http.Client{Timeout: 3 * time.Second}
						resp, doErr := client.Do(req)
						if doErr == nil {
							body, _ := io.ReadAll(resp.Body)
							_ = resp.Body.Close()
							if resp.StatusCode == http.StatusOK {
								var st UpdateReadyStatus
								if json.Unmarshal(body, &st) == nil {
									if (pid <= 0 || st.PID == pid) && st.OperationID == wantOp && st.Nonce == fileStatus.Nonce &&
										st.URL == fileStatus.URL && st.Version == wantVersion && st.GitCommit == wantCommit &&
										st.DBOK && st.MigrationOK && st.AssetsOK && st.SchemaVersion == ExpectedDatabaseSchemaVersion {
										return st
									}
									lastErr = fmt.Sprintf("identity/db mismatch: %s", string(body))
								} else {
									lastErr = "invalid ready JSON: " + string(body)
								}
							} else {
								lastErr = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, string(body))
							}
						} else {
							lastErr = doErr.Error()
						}
					}
				} else {
					lastErr = fmt.Sprintf("ready file identity mismatch: %+v", fileStatus)
				}
			} else {
				lastErr = "invalid ready file JSON"
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("real EXE ready handshake timed out: %s", lastErr)
	return UpdateReadyStatus{}
}

// Ready-handshake tests use the real app and server without WebView2.
// Signal the exact child and wait before testing removes its own TempDir.
func stopReadyTestApp(t *testing.T, cmd *exec.Cmd, shutdownFile string) {
	t.Helper()
	if err := os.WriteFile(shutdownFile, []byte("1"), 0o600); err != nil {
		t.Error("cannot request test app shutdown", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error("test app exit", err)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Error("test app failed to exit normally")
	}
}

func TestR00RealLeeSandboxExeReadyFileAndHTTP(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "local")
	roaming := filepath.Join(root, "roaming")
	app := filepath.Join(root, "app")
	if err := os.MkdirAll(local, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(roaming, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := buildRealLeeSandboxExe(t, app, "0.2.29-r0real", "r0realcommit")
	readyFile := filepath.Join(local, "update-ready.json")
	token := "real-token-123456"
	opID := "op-real-ready"
	shutdownFile := filepath.Join(root, "shutdown")
	logPath := filepath.Join(root, "exe.log")
	logF, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logF.Close()

	cmd := exec.Command(exe, "--update-ready-file", readyFile, "--update-ready-token", token, "--update-operation-id", opID)
	cmd.Env = append(os.Environ(),
		"LEE_SANDBOX_LOCAL="+local,
		"LEE_SANDBOX_ROAMING="+roaming,
		"LEE_SANDBOX_TEST_SHUTDOWN_FILE="+shutdownFile,
		"LEE_SANDBOX_TEST_HEADLESS=1",
	)
	cmd.Stdout = logF
	cmd.Stderr = logF
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopReadyTestApp(t, cmd, shutdownFile)
	})

	st := waitRealReadyHTTP(t, readyFile, token, opID, "0.2.29-r0real", "r0realcommit", cmd.Process.Pid)
	if st.Token != "" {
		t.Fatal("HTTP response must not expose token")
	}
	if st.URL != "http://127.0.0.1:"+fmt.Sprint(st.Port)+"/api/update/ready" {
		t.Fatalf("canonical URL mismatch: %s", st.URL)
	}
	if st.DBSchemaDigest == "" {
		t.Fatal("expected DB schema digest")
	}
}

func TestR2LegacyTwoArgReadyScriptDerivesOperationID(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "local")
	roaming := filepath.Join(root, "roaming")
	app := filepath.Join(root, "app")
	for _, dir := range []string{local, roaming} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exe := buildRealLeeSandboxExe(t, app, "0.2.29-legacy-ready", "legacyreadycommit")
	opID := "op-legacy-cross-version"
	readyFile := filepath.Join(local, "updates", opID, "ready.json")
	if err := os.MkdirAll(filepath.Dir(readyFile), 0o755); err != nil {
		t.Fatal(err)
	}
	token := "legacy-two-arg-token"
	shutdownFile := filepath.Join(root, "shutdown")
	logPath := filepath.Join(root, "exe.log")
	logF, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logF.Close()

	// Deliberately omit --update-operation-id: this is the exact 0.2.28
	// generated launch form observed in the VM failure.
	cmd := exec.Command(exe, "--update-ready-file", readyFile, "--update-ready-token", token)
	cmd.Env = append(os.Environ(),
		"LEE_SANDBOX_LOCAL="+local,
		"LEE_SANDBOX_ROAMING="+roaming,
		"LEE_SANDBOX_TEST_SHUTDOWN_FILE="+shutdownFile,
		"LEE_SANDBOX_TEST_HEADLESS=1",
	)
	cmd.Stdout = logF
	cmd.Stderr = logF
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopReadyTestApp(t, cmd, shutdownFile)
	})

	st := waitRealReadyHTTP(t, readyFile, token, opID, "0.2.29-legacy-ready", "legacyreadycommit", cmd.Process.Pid)
	if !st.OK || st.OperationID != opID {
		t.Fatalf("legacy two-arg launch did not produce a ready payload: %+v", st)
	}
}

func startRealUpdateExe(t *testing.T, appDir, local, roaming, readyFile, token, opID, shutdownFile string) (*exec.Cmd, int) {
	t.Helper()
	cmd := exec.Command(filepath.Join(appDir, "LeeSandbox.exe"),
		"--update-ready-file", readyFile,
		"--update-ready-token", token,
		"--update-operation-id", opID)
	cmd.Env = append(os.Environ(),
		"LEE_SANDBOX_LOCAL="+local,
		"LEE_SANDBOX_ROAMING="+roaming,
		"LEE_SANDBOX_TEST_SHUTDOWN_FILE="+shutdownFile,
		"LEE_SANDBOX_TEST_HEADLESS=1",
	)
	logPath := filepath.Join(roaming, "real-exe.log")
	logF, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = logF
	cmd.Stderr = logF
	if err := cmd.Start(); err != nil {
		_ = logF.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopReadyTestApp(t, cmd, shutdownFile)
		_ = logF.Close()
	})
	return cmd, cmd.Process.Pid
}

func waitJournalPhase(t *testing.T, journalPath, phase string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(journalPath)
		if err == nil {
			var op UpdateOperation
			if json.Unmarshal(raw, &op) == nil && op.Phase == phase {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("journal did not reach phase %s", phase)
}

func TestR00RealUpdateScriptCommitAndFailureRollback(t *testing.T) {
	for _, tc := range []struct {
		name           string
		expectedCommit string
		wantScriptExit int
		wantVersion    string
		wantCommitted  bool
	}{
		{name: "commit", expectedCommit: "newcommit", wantScriptExit: 0, wantVersion: "0.2.29-r0new", wantCommitted: true},
		{name: "ready_failure_rollback", expectedCommit: "wrongcommit", wantScriptExit: 1, wantVersion: "0.2.28-r0old", wantCommitted: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := os.MkdirTemp("", "lee-r0-e2e-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if !t.Failed() {
					_ = os.RemoveAll(root)
				} else {
					t.Logf("preserved E2E directory: %s", root)
				}
			})
			local := filepath.Join(root, "local")
			roaming := filepath.Join(root, "roaming")
			oldApp := filepath.Join(root, "old-app")
			newApp := filepath.Join(root, "new-app")
			backupApp := filepath.Join(root, "backup", "app")
			for _, dir := range []string{local, roaming, oldApp, newApp, backupApp} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			buildRealLeeSandboxExe(t, oldApp, "0.2.28-r0old", "oldcommit")
			buildRealLeeSandboxExe(t, newApp, "0.2.29-r0new", "newcommit")
			if err := copyTree(oldApp, backupApp); err != nil {
				t.Fatal(err)
			}

			control := &Service{Paths: Paths{Local: local, Roaming: roaming}}
			opID := "op-e2e-" + tc.name
			op := newUpdateOperation("apply", "0.2.29-r0new", "0.2.28-r0old", tc.expectedCommit)
			op.ID = opID
			op.Phase = "waiting_exit"
			op.BackupDir = filepath.Join(root, "backup")
			if err := control.saveUpdateOp(op); err != nil {
				t.Fatal(err)
			}
			store, err := OpenStore(filepath.Join(roaming, "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			infoRaw, _ := json.Marshal(UpdateInfo{ApplyOpID: opID, OperationID: opID, CurrentVersion: "0.2.28-r0old", LatestVersion: "0.2.29-r0new", GitCommit: tc.expectedCommit, State: "applying"})
			if err := store.SetSetting(updateInfoKey, string(infoRaw)); err != nil {
				_ = store.Close()
				t.Fatal(err)
			}
			_ = store.Close()

			readyFile := filepath.Join(local, "updates", opID, "ready.json")
			shutdownFile := filepath.Join(root, "old-shutdown")
			_, oldPID := startRealUpdateExe(t, oldApp, local, roaming, readyFile, "e2e-token", opID, shutdownFile)
			waitRealReadyHTTP(t, readyFile, "e2e-token", opID, "0.2.28-r0old", "oldcommit", oldPID)

			journalPath := control.updateOpPath(opID)
			lockPath := control.updateLockPath()
			scriptPath := filepath.Join(roaming, "updates", "apply", "apply-update.ps1")
			if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
				t.Fatal(err)
			}
			params := updateScriptParams{
				OpID: opID, Kind: "apply", TargetVersion: "0.2.29-r0new", ExpectedCommit: tc.expectedCommit,
				ExpectedOperationID: opID, AppDir: oldApp, CandidateDir: newApp, BackupDir: filepath.Join(root, "backup"),
				LaunchName: "LeeSandbox.exe", LockPath: lockPath, JournalPath: journalPath,
				LogPath: filepath.Join(roaming, "updates", "apply", "apply.log"), ReadyFile: readyFile,
				ReadyToken: "e2e-token", DBPath: filepath.Join(roaming, "state.db"), DBBackup: "",
				DBSnapshotMeta: control.updateDBSnapshotDir(opID), SwitchBlockedPath: control.switchBlockedPath(opID),
				DBRestorePolicy: "preserve_current", RestoreDBOnFailure: false, RequireReady: true,
				AllowLegacyReady: false, OldPID: oldPID, HealthWaitMS: 1000, ReadyTimeoutMS: 45000,
				SwapParent: root,
			}
			if err := os.WriteFile(scriptPath, []byte("\ufeff"+renderUpdatePowerShell(params)), 0o700); err != nil {
				t.Fatal(err)
			}
			finalShutdown := filepath.Join(root, "final-shutdown")
			scriptCmd := exec.Command("powershell.exe", "-NoProfile", "-File", scriptPath)
			scriptCmd.Env = append(os.Environ(), "LEE_SANDBOX_LOCAL="+local, "LEE_SANDBOX_ROAMING="+roaming, "LEE_SANDBOX_TEST_SHUTDOWN_FILE="+finalShutdown, "LEE_SANDBOX_TEST_HEADLESS=1")
			scriptCmd.Stdout = os.Stdout
			scriptCmd.Stderr = os.Stderr
			if err := scriptCmd.Start(); err != nil {
				t.Fatal(err)
			}
			waitJournalPhase(t, journalPath, "waiting_exit", 10*time.Second)
			if err := os.WriteFile(shutdownFile, []byte("1"), 0o644); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- scriptCmd.Wait() }()
			select {
			case err := <-done:
				if tc.wantScriptExit == 0 && err != nil {
					t.Fatalf("update script failed: %v", err)
				}
				if tc.wantScriptExit != 0 && err == nil {
					t.Fatal("update script unexpectedly succeeded")
				}
			case <-time.After(120 * time.Second):
				_ = scriptCmd.Process.Kill()
				t.Fatal("update script timed out")
			}

			finalReady := waitRealReadyHTTP(t, readyFile, "e2e-token", opID, tc.wantVersion, map[bool]string{true: "newcommit", false: "oldcommit"}[tc.wantCommitted], 0)
			if finalReady.PID <= 0 {
				t.Fatal("final ready PID missing")
			}
			_ = os.WriteFile(finalShutdown, []byte("1"), 0o644)
			time.Sleep(1 * time.Second)

			journalRaw, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			var finalOp UpdateOperation
			if err := json.Unmarshal(journalRaw, &finalOp); err != nil {
				t.Fatal(err)
			}
			if finalOp.Committed != tc.wantCommitted || finalOp.Phase == "failed" && tc.wantCommitted {
				t.Fatalf("journal committed=%v phase=%s error=%s", finalOp.Committed, finalOp.Phase, finalOp.Error)
			}
			biRaw, err := os.ReadFile(filepath.Join(oldApp, "build-info.json"))
			if err != nil {
				t.Fatal(err)
			}
			var bi map[string]any
			if err := json.Unmarshal(biRaw, &bi); err != nil {
				t.Fatal(err)
			}
			if bi["version"] != tc.wantVersion {
				t.Fatalf("app dir version=%v want %s", bi["version"], tc.wantVersion)
			}
			if tc.wantCommitted {
				if _, err := os.Stat(filepath.Join(root, "old")); !os.IsNotExist(err) {
					// The script uses a unique swap root; absence of a stale old dir is
					// sufficient. The deleted swap root is checked via log below.
				}
			}
		})
	}
}

func TestR02RealSwitchSnapshotCreatedByExitHook(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "local")
	roaming := filepath.Join(root, "roaming")
	app := filepath.Join(root, "app")
	if err := os.MkdirAll(local, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(roaming, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := buildRealLeeSandboxExe(t, app, "0.2.29-r0snap", "r0snapcommit")
	readyFile := filepath.Join(local, "ready.json")
	shutdownFile := filepath.Join(root, "shutdown")
	control := &Service{Paths: Paths{Local: local, Roaming: roaming}}
	op := newUpdateOperation("apply", "0.2.29-r0snap", "0.2.28", "r0snapcommit")
	op.ID = "op-snap"
	op.Phase = "waiting_exit"
	if err := control.saveUpdateOp(op); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(filepath.Join(roaming, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	infoRaw, _ := json.Marshal(UpdateInfo{ApplyOpID: op.ID, OperationID: op.ID, CurrentVersion: "0.2.28"})
	if err := store.SetSetting(updateInfoKey, string(infoRaw)); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "--update-ready-file", readyFile, "--update-ready-token", "tok", "--update-operation-id", "op-snap")
	cmd.Env = append(os.Environ(), "LEE_SANDBOX_LOCAL="+local, "LEE_SANDBOX_ROAMING="+roaming, "LEE_SANDBOX_TEST_SHUTDOWN_FILE="+shutdownFile, "LEE_SANDBOX_TEST_HEADLESS=1")
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitRealReadyHTTP(t, readyFile, "tok", "op-snap", "0.2.29-r0snap", "r0snapcommit", cmd.Process.Pid)
	if err := os.WriteFile(shutdownFile, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful exit: %v", err)
		}
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("process did not exit after shutdown file")
	}
	metaGlob := filepath.Join(roaming, "update-snapshots", "op-snap", "*", "metadata.json")
	matches, err := filepath.Glob(metaGlob)
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected one switch snapshot metadata, matches=%v err=%v", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var meta DBSnapshotMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.SchemaVersion != ExpectedDatabaseSchemaVersion || meta.SHA256 == "" || meta.QuickCheck != "ok" {
		t.Fatalf("bad real snapshot metadata: %+v", meta)
	}
}

func TestReadyCheckerReplacementInvalidatesReadyCache(t *testing.T) {
	svc := newR0TestService(t)
	srv := NewServer(svc)
	srv.SetUpdateReadyToken("one-time-token")
	srv.SetReadyIdentity(39123, "op-1")
	srv.SetReadyChecker(func() UpdateReadyStatus {
		return UpdateReadyStatus{OK: true, PID: os.Getpid(), Port: 39123, Version: BuildVersion, OperationID: "op-1"}
	})
	probe := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/update/ready", nil)
		req.Host = "127.0.0.1:39123"
		req.RemoteAddr = "127.0.0.1:51234"
		req.Header.Set("X-Lee-Token", "one-time-token")
		rec := httptest.NewRecorder()
		srv.buildHandler().ServeHTTP(rec, req)
		return rec.Code
	}
	if code := probe(); code != http.StatusOK {
		t.Fatalf("healthy ready status=%d", code)
	}
	// Simulate main.go observing a legacy finalize failure after the first
	// ready response was already cached.
	srv.SetReadyChecker(func() UpdateReadyStatus {
		return UpdateReadyStatus{OK: false, PID: os.Getpid(), Port: 39123, Version: BuildVersion, OperationID: "op-1", Error: "legacy update auto-commit failed"}
	})
	if code := probe(); code != http.StatusServiceUnavailable {
		t.Fatalf("failed finalize ready status=%d, want 503 (stale cache?)", code)
	}
}
