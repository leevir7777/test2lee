//go:build windows

package sbx

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Both stand-ins share the fixture's private shutdown signal. The launch
// log and the PID remain available for assertions until cleanup begins.
const recoveryFixtureLifetime = `
	if pf := os.Getenv("FAKE_PID_FILE"); pf != "" {
		_ = os.WriteFile(pf, []byte(strconv.Itoa(os.Getpid())), 0o644)
		for until := time.Now().Add(30*time.Second); time.Now().Before(until); {
			if _, err := os.Stat(pf+".finished"); err == nil { return }
			time.Sleep(50*time.Millisecond)
		}
		return
	}
	time.Sleep(30*time.Second)
`

// buildFaultRecoveryExe builds a long-lived fake app that records every
// process start into FAKE_LAUNCH_LOG. It is used to prove the recovery
// version is launched at most once even when an inner compensation throws
// and the outer catch runs.
func buildFaultRecoveryExe(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	content := `package main

import (
	"os"
	"strconv"
	"time"
)

func main() {
	if log := os.Getenv("FAKE_LAUNCH_LOG"); log != "" {
		if f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
			_ = f.Close()
		}
	}
` + recoveryFixtureLifetime + `
}
`
	if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "recovery.exe")
	if out, err := runGoBuild(src, exe); err != nil {
		t.Fatalf("build recovery exe: %v\n%s", err, out)
	}
	return exe
}

// buildFaultIdentityCorruptExe builds a long-lived fake app that rewrites its
// own build-info.json to a wrong version immediately after start, simulating
// a candidate that is alive but runs the wrong build.
func buildFaultIdentityCorruptExe(t *testing.T, wrongVersion string) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	content := `package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func main() {
	if exe, err := os.Executable(); err == nil {
		bi := filepath.Join(filepath.Dir(exe), "build-info.json")
		b, _ := json.Marshal(map[string]string{"version": "` + wrongVersion + `", "product": "LeeSandbox"})
		_ = os.WriteFile(bi, b, 0o644)
	}
` + recoveryFixtureLifetime + `
}
`
	if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "corrupt.exe")
	if out, err := runGoBuild(src, exe); err != nil {
		t.Fatalf("build corrupt exe: %v\n%s", err, out)
	}
	return exe
}

func runGoBuild(src, exe string) ([]byte, error) {
	cmd := exec.Command("go", "build", "-ldflags=-H=windowsgui", "-o", exe, src)
	cmd.Env = os.Environ()
	return cmd.CombinedOutput()
}

// prepareRollbackTarget renames the fixture's backup to targetVersion and
// installs targetExe as the rollback target binary.
func prepareRollbackTarget(t *testing.T, fx *faultUpdateFixture, currentVersion, targetVersion string, targetExe string) {
	t.Helper()
	oldBackupDir := filepath.Join(fx.roamingDir, "updates", "backups", currentVersion)
	backupDir := filepath.Join(fx.roamingDir, "updates", "backups", targetVersion)
	if err := os.Rename(oldBackupDir, backupDir); err != nil {
		t.Fatal(err)
	}
	writeFaultBuildInfo(t, backupDir, targetVersion)
	writeFaultUpdateFile(t, filepath.Join(backupDir, ".lee-version"), targetVersion)
	if err := copyFaultFile(targetExe, filepath.Join(backupDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
}

// P0-05: rollback target early exit is handled by the single outer recovery
// path after the previous directory is restored. Exactly one launch is the
// idempotency contract; the former inner/outer "skipped" log is no longer emitted.
func TestFaultInject0227RollbackEarlyExitStartsRecoveryOnce(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.26", "0.2.26", false)
	prepareRollbackTarget(t, fx, "0.2.26", "0.2.25", fx.exitExe)

	recoveryExe := buildFaultRecoveryExe(t)
	if err := copyFaultFile(recoveryExe, fx.oldExe); err != nil {
		t.Fatal(err)
	}

	launchLog := filepath.Join(fx.root, "launches.log")
	t.Setenv("FAKE_LAUNCH_LOG", launchLog)

	res, err := fx.svc.PrepareRollback()
	if err != nil {
		t.Fatal(err)
	}
	code, output := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultRollbackLogPath(fx))
	if code == 0 {
		t.Fatalf("early rollback target must fail; output:\n%s", output)
	}
	if !strings.Contains(output, "rollback target exited early") {
		t.Fatalf("unexpected output:\n%s", output)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.26" {
		t.Fatalf("restored current version=%q, want 0.2.26", got)
	}
	pid := waitFaultPIDFile(t, fx.pidFile)
	if pid == 0 || !processAlive(pid) {
		t.Fatal("restored recovery version did not stay alive")
	}
	lines := readNonEmptyLines(t, launchLog)
	if len(lines) != 1 {
		t.Fatalf("recovery launched %d times, want exactly 1; log=%v\noutput:\n%s", len(lines), lines, output)
	}
	if !strings.Contains(output, "recovery version started") {
		t.Fatalf("recovery start not logged:\n%s", output)
	}
	if strings.Contains(output, "recovery launch skipped") {
		t.Fatalf("unexpected duplicate recovery dispatch:\n%s", output)
	}
}

// Apply identity check: a live candidate whose build-info no longer matches
// the expected version is killed and the old version is restored.
func TestFaultInject0227ApplyIdentityMismatchRestores(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.25", "0.2.26", false)

	// Replace the staged candidate binary with one that corrupts build-info
	// after it starts, then re-zip and refresh the stored SHA.
	corruptExe := buildFaultIdentityCorruptExe(t, "9.9.9-wrong")
	newFilesDir := filepath.Join(fx.root, "newfiles")
	if err := copyFaultFile(corruptExe, filepath.Join(newFilesDir, "LeeSandbox.exe")); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(fx.root, "update.zip")
	makeFaultUpdateZip(t, zipPath, newFilesDir)
	info := fx.svc.LoadUpdateInfo()
	info.StagedPath = zipPath
	info.SHA256 = sha256FileHex(t, zipPath)
	fx.svc.saveUpdateInfo(info)

	recoveryExe := buildFaultRecoveryExe(t)
	if err := copyFaultFile(recoveryExe, fx.oldExe); err != nil {
		t.Fatal(err)
	}
	launchLog := filepath.Join(fx.root, "launches-apply.log")
	t.Setenv("FAKE_LAUNCH_LOG", launchLog)

	res, err := fx.svc.ApplyUpdate(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	code, output := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultApplyLogPath(fx, "0.2.26"))
	if code == 0 {
		t.Fatalf("identity-mismatched apply must fail; output:\n%s", output)
	}
	if !strings.Contains(output, "identity") {
		t.Fatalf("expected identity failure in output:\n%s", output)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.25" {
		t.Fatalf("restored version=%q, want 0.2.25", got)
	}
	if pid := waitFaultPIDFile(t, fx.pidFile); pid == 0 || !processAlive(pid) {
		t.Fatal("old version was not restarted after identity failure")
	}
	if lines := readNonEmptyLines(t, launchLog); len(lines) != 1 {
		t.Fatalf("recovery launched %d times, want 1: %v", len(lines), lines)
	}
}

// Rollback identity check: the target starts but reports the wrong build
// version; it is killed and the current version is restored once.
func TestFaultInject0227RollbackIdentityMismatchRestores(t *testing.T) {
	fx := newFaultUpdateFixture(t, "0.2.26", "0.2.26", false)
	prepareRollbackTarget(t, fx, "0.2.26", "0.2.25", buildFaultIdentityCorruptExe(t, "9.9.9-wrong"))

	recoveryExe := buildFaultRecoveryExe(t)
	if err := copyFaultFile(recoveryExe, fx.oldExe); err != nil {
		t.Fatal(err)
	}
	launchLog := filepath.Join(fx.root, "launches-rb.log")
	t.Setenv("FAKE_LAUNCH_LOG", launchLog)

	res, err := fx.svc.PrepareRollback()
	if err != nil {
		t.Fatal(err)
	}
	code, output := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultRollbackLogPath(fx))
	if code == 0 {
		t.Fatalf("identity-mismatched rollback must fail; output:\n%s", output)
	}
	if !strings.Contains(output, "identity") {
		t.Fatalf("expected identity failure:\n%s", output)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.26" {
		t.Fatalf("restored current version=%q, want 0.2.26", got)
	}
	if pid := waitFaultPIDFile(t, fx.pidFile); pid == 0 || !processAlive(pid) {
		t.Fatal("current version not restarted")
	}
	if lines := readNonEmptyLines(t, launchLog); len(lines) != 1 {
		t.Fatalf("recovery launched %d times, want 1: %v", len(lines), lines)
	}
}

func readNonEmptyLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	out := []string{}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}
