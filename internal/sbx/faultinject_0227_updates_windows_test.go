//go:build windows

package sbx

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type faultUpdateFixture struct {
	svc        *Service
	root       string
	dataDir    string
	appDir     string
	roamingDir string
	oldExe     string
	aliveExe   string
	exitExe    string
	pidFile    string
	deadPID    int
}

func writeFaultUpdateFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeFaultBuildInfo(t *testing.T, dir, version string) {
	t.Helper()
	writeFaultUpdateFile(t, filepath.Join(dir, "build-info.json"), fmt.Sprintf(`{"version":%q,"product":"LeeSandbox"}`, version))
}

func makeFaultUpdateZip(t *testing.T, zipPath, filesDir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(zipPath), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	defer zw.Close()
	err = filepath.Walk(filesDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(filesDir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if info.IsDir() {
			_, err := zw.Create(rel + "/")
			return err
		}
		w, err := zw.Create(rel)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func sha256FileHex(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func waitFaultPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(path)
		if err == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && pid > 0 && processAlive(pid) {
				return pid
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 0
}

func newFaultUpdateFixture(t *testing.T, oldVersion, newVersion string, candidateImmediate bool) *faultUpdateFixture {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	appDir := filepath.Join(root, "install", "LeeSandbox")
	roamingDir := filepath.Join(root, "roaming")
	for _, dir := range []string{dataDir, appDir, roamingDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	svc := newFeatureService(t)
	svc.Paths.Local = dataDir
	svc.Paths.Roaming = roamingDir

	aliveExe := buildFaultFixture(t, "alive.exe", false, true)
	exitExe := buildFaultFixture(t, "exit7.exe", true, true)
	oldExe := filepath.Join(appDir, "LeeSandbox.exe")
	if err := copyFaultFile(aliveExe, oldExe); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, appDir, oldVersion)
	writeFaultUpdateFile(t, filepath.Join(appDir, "runtime-assets", "marker.txt"), "old-runtime")

	backupDir := filepath.Join(roamingDir, "updates", "backups", oldVersion)
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyFaultFile(oldExe, filepath.Join(backupDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, backupDir, oldVersion)
	writeFaultUpdateFile(t, filepath.Join(backupDir, ".lee-version"), oldVersion)
	writeFaultUpdateFile(t, filepath.Join(backupDir, "runtime-assets", "marker.txt"), "backup-runtime")

	newDir := filepath.Join(root, "newfiles")
	if err := os.MkdirAll(newDir, 0o755); err != nil {
		t.Fatal(err)
	}
	candidateExe := aliveExe
	if candidateImmediate {
		candidateExe = exitExe
	}
	if err := copyFaultFile(candidateExe, filepath.Join(newDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, newDir, newVersion)
	writeFaultUpdateFile(t, filepath.Join(newDir, "runtime-assets", "marker.txt"), "new-runtime")

	zipPath := filepath.Join(root, "update.zip")
	makeFaultUpdateZip(t, zipPath, newDir)
	info := UpdateInfo{
		CurrentVersion: oldVersion,
		LatestVersion:  newVersion,
		State:          "downloaded",
		StagedPath:     zipPath,
		SHA256:         sha256FileHex(t, zipPath),
		BackupPath:     backupDir,
	}
	svc.saveUpdateInfo(info)

	deadCmd := exec.Command(exitExe, "--exit")
	if err := deadCmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadPID := deadCmd.Process.Pid
	_ = deadCmd.Wait()

	pidFile := filepath.Join(root, "candidate.pid")
	oldCurrent := currentExecutablePath
	oldPID := updateWaitPID
	oldWait := updateCandidateHealthWait
	oldReadyTimeout := updateReadyTimeout
	currentExecutablePath = func() (string, error) { return oldExe, nil }
	updateWaitPID = func() int { return deadPID }
	// First-run checks on a new PE can exceed a second. The timeout
	// cases set their own shorter deadline and still require failure.
	updateCandidateHealthWait = 1500 * time.Millisecond
	updateReadyTimeout = 4 * time.Second
	t.Cleanup(func() {
		currentExecutablePath = oldCurrent
		updateWaitPID = oldPID
		updateCandidateHealthWait = oldWait
		updateReadyTimeout = oldReadyTimeout

		// A second process can outlive the writer of candidate.pid. Signal
		// only the synthetic executables launched for this private fixture.
		if e := os.WriteFile(pidFile+".finished", []byte("done"), 0600); e != nil {
			t.Errorf("test fixture cleanup marker: %v", e)
		} else {
			// Wait for Windows to release the test image. Never terminate
			// whichever process happens to own the last published PID.
			for until := time.Now().Add(6 * time.Second); ; {
				file, err := os.OpenFile(oldExe, os.O_WRONLY, 0)
				if err == nil {
					_ = file.Close()
					break
				}
				if os.IsNotExist(err) {
					break
				}
				if time.Now().After(until) {
					t.Errorf("test image still in use: %v", err)
					break
				}
				time.Sleep(60 * time.Millisecond)
			}
		}
		// Release the lazily-opened update control DB before TempDir removal.
		_ = svc.Close()
	})

	return &faultUpdateFixture{
		svc: svc, root: root, dataDir: dataDir, appDir: appDir, roamingDir: roamingDir,
		oldExe: oldExe, aliveExe: aliveExe, exitExe: exitExe, pidFile: pidFile, deadPID: deadPID,
	}
}

func copyFaultFile(src, dst string) error {
	in, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, in, 0o755)
}

func runFaultPowerShell(t *testing.T, scriptPath, pidFile, logPath string) (int, string) {
	t.Helper()
	name := "pwsh"
	if _, err := exec.LookPath("pwsh"); err != nil {
		name = "powershell.exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, "-NoProfile", "-File", scriptPath)
	cmd.Env = append(os.Environ(), "FAKE_PID_FILE="+pidFile)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("powershell script timed out: %s", out.String())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run powershell: %v\n%s", err, out.String())
		}
		code = exitErr.ExitCode()
	}
	if logPath != "" {
		if b, err := os.ReadFile(logPath); err == nil {
			out.WriteString("\n--- script log ---\n")
			out.Write(b)
		}
	}
	return code, out.String()
}

func faultApplyLogPath(fx *faultUpdateFixture, version string) string {
	return filepath.Join(fx.roamingDir, "updates", version, "apply.log")
}

func faultRollbackLogPath(fx *faultUpdateFixture) string {
	return filepath.Join(fx.roamingDir, "updates", "rollback", "rollback.log")
}

func readFaultAppVersion(t *testing.T, appDir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(appDir, "build-info.json"))
	if err != nil {
		t.Fatal(err)
	}
	var bi struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &bi); err != nil {
		t.Fatal(err)
	}
	return bi.Version
}

func TestFaultInject0227ApplyEarlyExitRestoresOldAndCleansLock(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.25", "0.2.26", true)
	res, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if res.ScriptPath == "" {
		t.Fatal("apply script path missing")
	}
	lockPath := filepath.Join(fx.dataDir, "update.lock")
	if strings.HasPrefix(lockPath, fx.appDir) {
		t.Fatal("lock must live in stable data directory, not app dir")
	}

	code, output := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultApplyLogPath(fx, "0.2.26"))
	if code == 0 {
		t.Fatalf("early candidate exit must fail; output:\n%s", output)
	}
	if !strings.Contains(output, "candidate exited early") {
		t.Fatalf("unexpected script output:\n%s", output)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.25" {
		t.Fatalf("restored version=%q, want 0.2.25", got)
	}
	if _, err := os.Stat(filepath.Join(fx.appDir, "runtime-assets", "marker.txt")); err != nil {
		t.Fatalf("old runtime assets not restored: %v", err)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock must be cleaned after failure, stat err=%v", err)
	}
	pid := waitFaultPIDFile(t, fx.pidFile)
	if pid == 0 || !processAlive(pid) {
		t.Fatal("restored old candidate did not start")
	}
}

func TestFaultInject0227ApplySuccessfulCandidateCleansLock(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.25", "0.2.26", false)
	res, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	code, output := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultApplyLogPath(fx, "0.2.26"))
	if code != 0 {
		t.Fatalf("successful apply failed code=%d output:\n%s", code, output)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.26" {
		t.Fatalf("installed version=%q, want 0.2.26", got)
	}
	if _, err := os.Stat(filepath.Join(fx.appDir, "runtime-assets", "marker.txt")); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(fx.dataDir, "update.lock")
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock not cleaned after success: %v", err)
	}
	if pid := waitFaultPIDFile(t, fx.pidFile); pid == 0 || !processAlive(pid) {
		t.Fatal("new candidate did not stay alive")
	}
}

func TestFaultInject0227ApplyLockContentionFailsAndKeepsForeignLock(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.25", "0.2.26", false)
	holder := exec.Command(fx.aliveExe)
	holder.Env = append(os.Environ(), "FAKE_PID_FILE="+filepath.Join(fx.root, "holder.pid"))
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	holderPID := holder.Process.Pid
	t.Cleanup(func() { _ = killPID(holderPID); _ = holder.Wait() })
	lockPath := filepath.Join(fx.dataDir, "update.lock")
	if err := os.WriteFile(lockPath, []byte(strconv.Itoa(holderPID)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "另一个更新/回滚操作正在进行") {
		t.Fatalf("second apply must fail on live foreign lock, err=%v", err)
	}
	content, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("foreign lock was removed: %v", err)
	}
	if strings.TrimSpace(string(content)) != strconv.Itoa(holderPID) {
		t.Fatalf("foreign lock content changed: %q", content)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.25" {
		t.Fatalf("contended run swapped app: %s", got)
	}
}

func TestFaultInject0227RollbackVersionMismatchDoesNotSwapAndCleansLock(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.26", "0.2.26", false)
	// The selected backup marker says 0.2.25 but its build-info is inconsistent.
	oldBackupDir := filepath.Join(fx.roamingDir, "updates", "backups", "0.2.26")
	backupDir := filepath.Join(fx.roamingDir, "updates", "backups", "0.2.25")
	if err := os.Rename(oldBackupDir, backupDir); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, backupDir, "0.2.24")
	writeFaultUpdateFile(t, filepath.Join(backupDir, ".lee-version"), "0.2.25")

	res, err := fx.svc.PrepareRollback()
	if err != nil {
		t.Fatal(err)
	}
	code, output := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultRollbackLogPath(fx))
	if code == 0 {
		t.Fatalf("mismatched rollback must fail; output:\n%s", output)
	}
	if !strings.Contains(output, "candidate build-info version mismatch") {
		t.Fatalf("unexpected rollback output:\n%s", output)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.26" {
		t.Fatalf("app swapped despite version mismatch: %s", got)
	}
	lockPath := filepath.Join(fx.dataDir, "update.lock")
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock not cleaned after failed rollback: %v", err)
	}
	if pid := waitFaultPIDFile(t, fx.pidFile); pid == 0 || !processAlive(pid) {
		t.Fatal("current version was not restarted after rollback failure")
	}
}
