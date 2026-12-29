//go:build windows

package sbx

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const p0ReadyExeSource = `package main

import (
    "time"
	"encoding/json"
	"flag"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type status struct {
	OK            bool   ` + "`json:\"ok\"`" + `
	PID           int    ` + "`json:\"pid\"`" + `
	Port          int    ` + "`json:\"port\"`" + `
	URL           string ` + "`json:\"url,omitempty\"`" + `
	OperationID   string ` + "`json:\"operation_id,omitempty\"`" + `
	Nonce         string ` + "`json:\"nonce,omitempty\"`" + `
	Version       string ` + "`json:\"version\"`" + `
	GitCommit     string ` + "`json:\"git_commit\"`" + `
	BuildInfoOK   bool   ` + "`json:\"build_info_ok\"`" + `
	DBReady       bool   ` + "`json:\"db_ready\"`" + `
	DBOK          bool   ` + "`json:\"db_ok\"`" + `
	MigrationOK   bool   ` + "`json:\"migration_ok\"`" + `
	AssetsOK      bool   ` + "`json:\"assets_ok\"`" + `
	AssetsError   string ` + "`json:\"assets_error,omitempty\"`" + `
	Error         string ` + "`json:\"error,omitempty\"`" + `
}

func main() {
	readyFile := flag.String("update-ready-file", "", "")
	token := flag.String("update-ready-token", "", "")
	operationID := flag.String("update-operation-id", "", "")
	flag.Parse()
	nonce := "test-nonce-" + strconv.Itoa(os.Getpid())
	// The candidate and the restored helper can both be alive after
	// simulated failure. A shared PID file only names the most recent one.
	// A test-only stop marker lets every synthetic helper exit on cleanup.
	time.AfterFunc(2*time.Minute,func(){os.Exit(0)})
	if pidFile := os.Getenv("FAKE_PID_FILE"); pidFile != "" {
		go func() {
			for {
				if _, err := os.Stat(pidFile+".finished"); err == nil {os.Exit(0)}
				time.Sleep(60*time.Millisecond)
			}
		}()

		_ = os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o644)
	}
	mode := os.Getenv("P0_READY_MODE")
	if modeFile, err := os.ReadFile(filepath.Join(filepath.Dir(os.Args[0]), "ready-mode.txt")); err == nil {
		if fileMode := strings.TrimSpace(string(modeFile)); fileMode != "" {
			mode = fileMode
		}
	}
	legacyZeroPID := os.Getenv("P0_LEGACY_ZERO_PID") == "1"
	if mode == "exit" {
		os.Exit(7)
	}
	if mode == "hang" {
		select {}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { panic(err) }
	port := ln.Addr().(*net.TCPAddr).Port
	mux := http.NewServeMux()
	mux.HandleFunc("/api/update/ready", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Lee-Token") != *token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		st := status{OK: true, PID: os.Getpid(), Port: port, URL: "http://127.0.0.1:" + strconv.Itoa(port) + "/api/update/ready", OperationID: *operationID, Nonce: nonce, Version: "0.2.28", GitCommit: "abc123commit", BuildInfoOK: true, DBReady: true, DBOK: true, MigrationOK: true, AssetsOK: true}
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(os.Args[0]), "build-info.json")); err == nil {
			var bi map[string]any
			if json.Unmarshal(b, &bi) == nil {
				if v, ok := bi["version"].(string); ok { st.Version = v }
				if c, ok := bi["git_commit"].(string); ok { st.GitCommit = c }
			}
		}
		if legacyZeroPID {
			st.PID = 0
			st.OperationID = ""
			st.Nonce = ""
			st.BuildInfoOK = false
			st.URL = "http://127.0.0.1:" + strconv.Itoa(port)
		}
		switch mode {
		case "version":
			st.Version = "0.2.27"
		case "commit":
			st.GitCommit = "wrongcommit"
		case "db":
			st.DBReady = false
			st.DBOK = false
			st.MigrationOK = false
			st.Error = "migration failed"
			st.OK = false
		case "assets":
			st.AssetsOK = false
			st.AssetsError = "missing core asset"
			st.OK = false
		case "notready":
			st.OK = false
			st.Error = "not ready"
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
	go func() { _ = http.Serve(ln, mux) }()
	if *readyFile != "" {
		payload := map[string]any{"pid": os.Getpid(), "port": port, "url": "http://127.0.0.1:" + strconv.Itoa(port) + "/api/update/ready", "token": *token, "operation_id": *operationID, "nonce": nonce}
		if legacyZeroPID {
			payload["pid"] = 0
			payload["url"] = "http://127.0.0.1:" + strconv.Itoa(port)
			delete(payload, "operation_id")
			delete(payload, "nonce")
		}
		b, _ := json.Marshal(payload)
		_ = os.WriteFile(*readyFile, b, 0o600)
	}
	select {}
}
`

func buildP0ReadyExe(t *testing.T, path string) {
	t.Helper()
	src := filepath.Join(filepath.Dir(path), "ready-main.go")
	if err := os.WriteFile(src, []byte(p0ReadyExeSource), 0o644); err != nil {
		t.Fatal(err)
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(goBin, "build", "-ldflags=-H=windowsgui", "-o", path, src)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build ready exe: %v\n%s", err, out)
	}
}

func writeP0RuntimeAssets(t *testing.T, dir, readyExe string) {
	t.Helper()
	assets := filepath.Join(dir, "runtime-assets")
	if err := os.MkdirAll(assets, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFaultUpdateFile(t, filepath.Join(assets, "marker.txt"), "p0-runtime")
	writeFaultUpdateFile(t, filepath.Join(assets, "guestd-linux-amd64"), "p0-guestd")
	writeFaultUpdateFile(t, filepath.Join(assets, "sing-box-windows-amd64.exe"), "p0-singbox")
	if readyExe != "" {
		if err := copyFaultFile(readyExe, filepath.Join(dir, "sandbox.exe")); err != nil {
			t.Fatal(err)
		}
	}
}

func writeP0ManifestFiles(t *testing.T, dir, version, commit string) {
	t.Helper()
	var files []updateManifestFile
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == updateManifestName || rel == runtimeManifestPath {
			return nil
		}
		sum, size, err := hashFileWithSize(path)
		if err != nil {
			return err
		}
		files = append(files, updateManifestFile{Path: rel, SHA256: sum, Size: size})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	runtimeFiles := []updateManifestFile{}
	for _, f := range files {
		if strings.HasPrefix(f.Path, "runtime-assets/") {
			runtimeFiles = append(runtimeFiles, f)
		}
	}
	writeJSONFile(t, filepath.Join(dir, runtimeManifestPath), runtimeAssetManifest{Schema: 1, Version: version, Files: runtimeFiles})
	// Recompute after writing runtime manifest and include it in release manifest.
	files = nil
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || filepath.Base(path) == updateManifestName {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		sum, size, err := hashFileWithSize(path)
		if err != nil {
			return err
		}
		files = append(files, updateManifestFile{Path: filepath.ToSlash(rel), SHA256: sum, Size: size})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, filepath.Join(dir, updateManifestName), updateReleaseManifest{Schema: 1, Version: version, GitCommit: commit, Files: files})
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func setFaultBuildCommit(t *testing.T, dir, commit string) {
	t.Helper()
	path := filepath.Join(dir, "build-info.json")
	var bi map[string]any
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &bi); err != nil {
		t.Fatal(err)
	}
	bi["git_commit"] = commit
	writeJSONFile(t, path, bi)
}

func makeP0Package(t *testing.T, fx *faultUpdateFixture, version, commit, mode string) string {
	t.Helper()
	pkgDir := filepath.Join(fx.root, "p0-package")
	if err := os.RemoveAll(pkgDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkgDir, "runtime-assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	readyExe := filepath.Join(fx.root, "ready.exe")
	buildP0ReadyExe(t, readyExe)
	if err := copyFaultFile(readyExe, filepath.Join(pkgDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, pkgDir, version)
	if commit != "" {
		biPath := filepath.Join(pkgDir, "build-info.json")
		var bi map[string]any
		b, _ := os.ReadFile(biPath)
		_ = json.Unmarshal(b, &bi)
		bi["git_commit"] = commit
		writeJSONFile(t, biPath, bi)
	}
	writeP0RuntimeAssets(t, pkgDir, readyExe)
	writeP0ManifestFiles(t, pkgDir, version, commit)
	zipPath := filepath.Join(fx.root, "p0-update.zip")
	makeFaultUpdateZip(t, zipPath, pkgDir)
	info := fx.svc.LoadUpdateInfo()
	info.LatestVersion = version
	info.State = "downloaded"
	info.StagedPath = zipPath
	info.SHA256 = sha256FileHex(t, zipPath)
	info.GitCommit = commit
	info.OperationID = ""
	fx.svc.saveUpdateInfo(info)
	return zipPath
}

func runP0Script(t *testing.T, fx *faultUpdateFixture, scriptPath string) (int, string) {
	t.Helper()
	return runFaultPowerShell(t, scriptPath, fx.pidFile, faultApplyLogPath(fx, "0.2.28"))
}

func TestP005ReadyHandshakeCommitAndCleanup(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	makeP0Package(t, fx, "0.2.28", "abc123commit", "ok")
	t.Setenv("P0_READY_MODE", "ok")
	res, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	code, out := runP0Script(t, fx, res.ScriptPath)
	if code != 0 {
		t.Fatalf("apply failed code=%d output:\n%s", code, out)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.28" {
		t.Fatalf("version=%q want 0.2.28", got)
	}
	info := fx.svc.LoadUpdateInfo()
	if info.OperationID == "" {
		t.Fatal("operation id missing")
	}
	op, err := fx.svc.loadUpdateOp(info.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if op.Phase != "committed" || !op.Committed {
		t.Fatalf("operation not committed: %+v", op)
	}
	if _, err := os.Stat(filepath.Join(fx.dataDir, "update.lock")); !os.IsNotExist(err) {
		t.Fatalf("lock not cleaned: %v", err)
	}
	if op.DBBackupPath != "" {
		t.Fatalf("download/apply preparation must not create a rollback DB snapshot before switch: %q", op.DBBackupPath)
	}
	if pid := waitFaultPIDFile(t, fx.pidFile); pid == 0 || !processAlive(pid) {
		t.Fatal("ready candidate was not left running")
	}
}

func TestP005ReadyVersionMismatchRestoresOld(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	makeP0Package(t, fx, "0.2.28", "abc123commit", "version")
	t.Setenv("P0_READY_MODE", "version")
	res, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	code, out := runP0Script(t, fx, res.ScriptPath)
	if code == 0 {
		t.Fatalf("mismatched ready version must fail:\n%s", out)
	}
	if !strings.Contains(out, "ready version mismatch") {
		t.Fatalf("missing ready mismatch reason:\n%s", out)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.27" {
		t.Fatalf("restored version=%q want 0.2.27", got)
	}
	if pid := waitFaultPIDFile(t, fx.pidFile); pid == 0 || !processAlive(pid) {
		t.Fatal("old service did not restart after ready failure")
	}
}

func TestP005ReadyCommitMismatchRestoresOld(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	makeP0Package(t, fx, "0.2.28", "expectedcommit", "commit")
	t.Setenv("P0_READY_MODE", "commit")
	res, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	code, out := runP0Script(t, fx, res.ScriptPath)
	if code == 0 || !strings.Contains(out, "ready commit mismatch") {
		t.Fatalf("commit mismatch should fail, code=%d output:\n%s", code, out)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.27" {
		t.Fatalf("restored version=%q", got)
	}
}

func TestP005ReadyTimeoutRestoresOld(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	makeP0Package(t, fx, "0.2.28", "abc123commit", "hang")
	t.Setenv("P0_READY_MODE", "hang")
	oldTimeout := updateReadyTimeout
	updateReadyTimeout = 500 * time.Millisecond
	t.Cleanup(func() { updateReadyTimeout = oldTimeout })
	res, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	code, out := runP0Script(t, fx, res.ScriptPath)
	if code == 0 || !strings.Contains(out, "ready handshake") {
		t.Fatalf("ready timeout should fail, code=%d output:\n%s", code, out)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.27" {
		t.Fatalf("restored version=%q", got)
	}
}

func TestP005ApplyFailurePreservesCurrentDatabase(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	makeP0Package(t, fx, "0.2.28", "abc123commit", "hang")
	t.Setenv("P0_READY_MODE", "hang")
	oldTimeout := updateReadyTimeout
	updateReadyTimeout = 500 * time.Millisecond
	t.Cleanup(func() { updateReadyTimeout = oldTimeout })

	res, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	info := fx.svc.LoadUpdateInfo()
	op, err := fx.svc.loadUpdateOp(info.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if op.DBBackupPath != "" {
		t.Fatalf("download/apply must not create a rollback DB snapshot: %q", op.DBBackupPath)
	}

	dbPath := fx.svc.Paths.StateDB()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	oldMarkers := map[string]string{
		"state.db":     "review-current-state-db",
		"state.db-wal": "review-current-wal",
		"state.db-shm": "review-current-shm",
	}
	for name, content := range oldMarkers {
		if err := os.WriteFile(filepath.Join(filepath.Dir(dbPath), name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	code, out := runP0Script(t, fx, res.ScriptPath)
	if code == 0 {
		t.Fatalf("update should fail after ready timeout:\n%s", out)
	}
	if !strings.Contains(out, "ready handshake") {
		t.Fatalf("failure reason should be ready handshake:\n%s", out)
	}
	if strings.Contains(out, "restored database snapshot") {
		t.Fatalf("default preserve-current policy must not restore an old DB snapshot:\n%s", out)
	}

	for name, want := range oldMarkers {
		got, rerr := os.ReadFile(filepath.Join(filepath.Dir(dbPath), name))
		if rerr != nil {
			t.Fatalf("current %s was removed after failed apply: %v", name, rerr)
		}
		if string(got) != want {
			t.Fatalf("current %s content changed: got %q want %q", name, got, want)
		}
	}

	failedOp, err := fx.svc.loadUpdateOp(info.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if failedOp.Committed || failedOp.Phase != "failed" {
		t.Fatalf("operation should be failed and uncommitted: %+v", failedOp)
	}
}

func TestP005MissingManifestFileRejectedBeforeSwap(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	pkgDir := filepath.Join(fx.root, "missing-pkg")
	if err := os.MkdirAll(filepath.Join(pkgDir, "runtime-assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	readyExe := filepath.Join(fx.root, "ready-missing.exe")
	buildP0ReadyExe(t, readyExe)
	if err := copyFaultFile(readyExe, filepath.Join(pkgDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, pkgDir, "0.2.28")
	setFaultBuildCommit(t, pkgDir, "abc")
	writeFaultUpdateFile(t, filepath.Join(pkgDir, "runtime-assets", "marker.txt"), "x")
	writeP0ManifestFiles(t, pkgDir, "0.2.28", "abc")
	// Add an entry to the release manifest without creating the file.
	manifestPath := filepath.Join(pkgDir, updateManifestName)
	var rm updateReleaseManifest
	b, _ := os.ReadFile(manifestPath)
	_ = json.Unmarshal(b, &rm)
	rm.Files = append(rm.Files, updateManifestFile{Path: "missing.txt", SHA256: strings.Repeat("a", 64), Size: 1})
	writeJSONFile(t, manifestPath, rm)
	zipPath := filepath.Join(fx.root, "missing.zip")
	makeFaultUpdateZip(t, zipPath, pkgDir)
	info := fx.svc.LoadUpdateInfo()
	info.LatestVersion = "0.2.28"
	info.GitCommit = "abc"
	info.StagedPath = zipPath
	info.SHA256 = sha256FileHex(t, zipPath)
	info.State = "downloaded"
	info.OperationID = ""
	fx.svc.saveUpdateInfo(info)

	_, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "清单文件缺失") {
		t.Fatalf("expected missing manifest file error, got %v", err)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.27" {
		t.Fatalf("old version changed to %q", got)
	}
}

func TestP005BadPackageHashRejected(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	makeP0Package(t, fx, "0.2.28", "abc", "ok")
	info := fx.svc.LoadUpdateInfo()
	info.SHA256 = strings.Repeat("0", 64)
	fx.svc.saveUpdateInfo(info)
	_, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected hash error, got %v", err)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.27" {
		t.Fatalf("old version changed to %q", got)
	}
}

func TestP005ZipTraversalRejected(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "evil.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("../../evil.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("evil"))
	_ = zw.Close()
	_ = f.Close()
	dest := filepath.Join(t.TempDir(), "candidate")
	if err := extractUpdateZip(zipPath, dest); err == nil || !strings.Contains(err.Error(), "路径越界") {
		t.Fatalf("expected traversal rejection, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "evil.txt")); !os.IsNotExist(err) {
		t.Fatal("traversal file escaped extraction directory")
	}
}

func TestP005SecondOperationFailsBeforeDownload(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	info := fx.svc.LoadUpdateInfo()
	info.Available = true
	info.DownloadURL = "http://127.0.0.1:1/nope.zip"
	info.SHA256 = strings.Repeat("0", 64)
	info.LatestVersion = "0.2.28"
	fx.svc.saveUpdateInfo(info)
	op := newUpdateOperation("download", "0.2.28", "0.2.27", "")
	if err := fx.svc.saveUpdateOp(op); err != nil {
		t.Fatal(err)
	}
	if err := fx.svc.acquireUpdateLock(op); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fx.svc.releaseUpdateLock(op.ID) })
	_, err := fx.svc.DownloadUpdate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "另一个更新/回滚操作正在进行") {
		t.Fatalf("expected lock conflict before network/download, got %v", err)
	}
}

func TestP005RollbackReadyFailureRestoresCurrent(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.29", "0.2.30", false)
	backupDir := filepath.Join(fx.roamingDir, "updates", "backups", "0.2.29")
	if err := os.WriteFile(filepath.Join(backupDir, ".lee-version"), []byte("0.2.28"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, backupDir, "0.2.28")
	setFaultBuildCommit(t, backupDir, "oldcommit")
	readyExe := filepath.Join(fx.root, "rollback-ready.exe")
	buildP0ReadyExe(t, readyExe)
	if err := copyFaultFile(readyExe, filepath.Join(backupDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	writeP0RuntimeAssets(t, backupDir, readyExe)
	writeP0ManifestFiles(t, backupDir, "0.2.28", "oldcommit")
	t.Setenv("P0_READY_MODE", "notready")
	res, err := fx.svc.PrepareRollback()
	if err != nil {
		t.Fatal(err)
	}
	code, out := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultRollbackLogPath(fx))
	if code == 0 || !strings.Contains(out, "ready handshake") {
		t.Fatalf("rollback ready failure expected, code=%d output:\n%s", code, out)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.29" {
		t.Fatalf("current version not restored: %q", got)
	}
	if pid := waitFaultPIDFile(t, fx.pidFile); pid == 0 || !processAlive(pid) {
		t.Fatal("current version did not restart")
	}
}

func TestP005InterruptedPhaseIsRecordedAndDeadLockReclaimed(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	info := fx.svc.LoadUpdateInfo()
	info.State = "applying"
	info.LatestVersion = "0.2.28"
	op := newUpdateOperation("apply", "0.2.29", "0.2.27", "")
	op.Phase = "swapping"
	if err := fx.svc.saveUpdateOp(op); err != nil {
		t.Fatal(err)
	}
	info.OperationID = op.ID
	info.LatestVersion = "0.2.29"
	fx.svc.saveUpdateInfo(info)
	fx.svc.reconcileUpdateState()
	reconciled := fx.svc.LoadUpdateInfo()
	if !strings.Contains(reconciled.Error, op.ID) || !strings.Contains(reconciled.Error, "swapping") {
		t.Fatalf("reconcile did not expose interrupted phase: %q", reconciled.Error)
	}

	lockPath := filepath.Join(fx.dataDir, "update.lock")
	if err := os.WriteFile(lockPath, []byte(strconv.Itoa(fx.deadPID)+"\n"+`{"operation_id":"old-op","phase":"swapping"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	next := newUpdateOperation("apply", "0.2.28", "0.2.27", "")
	if err := fx.svc.acquireUpdateLock(next); !errors.Is(err, ErrUpdateLockCorrupt) {
		t.Fatalf("corrupt legacy lock must not be auto-reclaimed: %v", err)
	}
	if _, statErr := os.Stat(lockPath); statErr != nil {
		t.Fatalf("corrupt lock must be retained for manual recovery: %v", statErr)
	}
}

func TestP005ReadyEndpointAuthenticatesAndReportsStatus(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.27", "0.2.28", false)
	srv := NewServer(fx.svc)
	srv.port = 12345
	srv.SetUpdateReadyToken("one-time-token")
	srv.SetReadyChecker(func() UpdateReadyStatus {
		return UpdateReadyStatus{OK: true, Version: "0.2.28", GitCommit: "abc", BuildInfoOK: true, DBReady: true, DBOK: true, MigrationOK: true, AssetsOK: true}
	})
	h := srv.buildHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/update/ready", nil)
	req.Host = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d", rec.Code)
	}
	req.Header.Set("X-Lee-Token", "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status=%d", rec.Code)
	}
	req.Header.Set("X-Lee-Token", "one-time-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ready status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got UpdateReadyStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.PID != os.Getpid() || got.Version != "0.2.28" || !got.BuildInfoOK || !got.DBReady || !got.DBOK || !got.AssetsOK {
		t.Fatalf("unexpected ready payload: %+v", got)
	}
}
