package claudeinject

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R7-P2-02: repair must refuse before touching files when a Claude Desktop or
// helper process is still running from the install directory. The injector is
// a package variable so tests never invoke the real Windows process table.
func TestRC7RepairRefusesRunningClaudeProcess(t *testing.T) {
	root := t.TempDir()
	t.Setenv("LOCALAPPDATA", root)
	installRoot := filepath.Join(root, "app-1.2.3")
	resources := filepath.Join(installRoot, "resources")
	if err := os.MkdirAll(resources, 0o755); err != nil {
		t.Fatal(err)
	}
	asar := testASAR(t)
	if err := os.WriteFile(filepath.Join(resources, "app.asar"), asar, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resources, "app.asar.upstream"), asar, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureExeWithASARHash(t, filepath.Join(installRoot, "claude.exe"),
		"1111111111111111111111111111111111111111111111111111111111111111"); err != nil {
		t.Fatal(err)
	}
	install := &DesktopInstall{
		Exe:          filepath.Join(installRoot, "claude.exe"),
		ResourcesDir: resources,
		Asar:         DefaultASAR(resources),
		Version:      "1.2.3",
	}
	beforeASAR, _ := sha256File(install.Asar.Asar)
	beforeEXE, _ := sha256File(install.Exe)

	oldLister := listRunningClaudeProcessesFn
	listRunningClaudeProcessesFn = func(installDir string) ([]RunningClaudeProcess, error) {
		return []RunningClaudeProcess{{
			PID:  4242,
			Name: "claude.exe",
			Path: filepath.Join(installDir, "claude.exe"),
		}}, nil
	}
	t.Cleanup(func() { listRunningClaudeProcessesFn = oldLister })

	receipt, err := install.RepairLegacyInstallWithOptions(RepairOptions{
		BackupRoot:         filepath.Join(root, "backups"),
		ExpectedASARSHA256: sha256Bytes(asar),
	})
	if err == nil {
		t.Fatal("expected repair to fail with running-process error")
	}
	if !errors.Is(err, ErrClaudeDesktopRunning) &&
		!strings.Contains(err.Error(), "claude_desktop_running") {
		t.Fatalf("error must identify claude_desktop_running, got %v", err)
	}
	if receipt == nil || !strings.Contains(receipt.Error, "claude_desktop_running") {
		t.Fatalf("receipt must record claude_desktop_running, got %+v", receipt)
	}
	afterASAR, _ := sha256File(install.Asar.Asar)
	afterEXE, _ := sha256File(install.Exe)
	if afterASAR != beforeASAR || afterEXE != beforeEXE {
		t.Fatal("repair modified files despite a running Claude process")
	}
	if _, statErr := os.Stat(filepath.Join(root, "backups")); !os.IsNotExist(statErr) {
		t.Fatalf("no backup directory should be created before the process check, stat=%v", statErr)
	}
}

// R7-P2-02 transaction: ASAR is restored successfully but the EXE replacement
// fails post-copy verification. Both files return to pre-repair bytes: the EXE
// from its backup and the ASAR via cross-file compensation.
func TestRC7RepairRollsBackWhenEXEFails(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	oldLister := listRunningClaudeProcessesFn
	listRunningClaudeProcessesFn = func(string) ([]RunningClaudeProcess, error) { return nil, nil }
	t.Cleanup(func() { listRunningClaudeProcessesFn = oldLister })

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
	exePath := filepath.Join(installRoot, "claude.exe")
	origExePath := filepath.Join(installRoot, "claude.exe.orig")
	if err := writeFixtureExeWithASARHash(t, exePath, patchedHeader); err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureExeWithASARHash(t, origExePath, originalHeader); err != nil {
		t.Fatal(err)
	}
	beforeEXE, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}

	install := &DesktopInstall{
		Exe:          exePath,
		ResourcesDir: resources,
		Asar:         DefaultASAR(resources),
		Version:      "1.2.3",
	}

	// The pristine .orig is valid; the active claude.exe is rejected both
	// before and after the copy, forcing the EXE backup restore.
	oldInspector := exeSignatureInspector
	exeSignatureInspector = func(path string) ExeSignatureInfo {
		if filepath.Base(path) == "claude.exe.orig" {
			return ExeSignatureInfo{Valid: true, Status: "Valid"}
		}
		return ExeSignatureInfo{Valid: false, Status: "HashMismatch", HashMismatch: true}
	}
	t.Cleanup(func() { exeSignatureInspector = oldInspector })

	receipt, err := install.RepairLegacyInstallWithOptions(RepairOptions{
		BackupRoot:         filepath.Join(root, "backups"),
		ExpectedASARSHA256: sha256Bytes(originalASAR),
	})
	if err != nil {
		t.Fatalf("repair failures are reported via receipt.Error per existing contract, got go error: %v", err)
	}
	if receipt == nil || receipt.Error == "" {
		t.Fatalf("expected receipt.Error after EXE verification failure, receipt=%+v", receipt)
	}

	restoredASAR, err := os.ReadFile(install.Asar.Asar)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredASAR) != string(patchedASAR) {
		t.Fatal("ASAR was not rolled back to its pre-repair patched bytes after EXE failure")
	}
	restoredEXE, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredEXE) != string(beforeEXE) {
		t.Fatal("EXE was not restored from its pre-repair backup after verification failure")
	}

	var sawASARRollback, sawEXERollback bool
	for _, a := range receipt.Actions {
		if a.Type == "rollback_app_asar" && a.Status == "restored" {
			sawASARRollback = true
		}
		if a.Type == "rollback_claude_exe" && a.Status == "restored" {
			sawEXERollback = true
		}
	}
	if !sawASARRollback {
		t.Fatalf("receipt must record successful ASAR compensation: %+v", receipt.Actions)
	}
	if !sawEXERollback {
		t.Fatalf("receipt must record successful EXE backup restore: %+v", receipt.Actions)
	}
}

func TestRC7ParseCIMClaudeProcessJSON(t *testing.T) {
	raw := `{"ProcessId":8920,"Name":"claude helper.exe","ExecutablePath":"C:\\Users\\x\\AnthropicClaude\\app-1\\resources\\claude helper.exe"}`
	got := parseClaudeProcessJSON([]byte(raw))
	if len(got) != 1 || got[0].PID != 8920 || got[0].Name != "claude helper.exe" || got[0].Path == "" {
		t.Fatalf("raw CIM single object not parsed: %+v", got)
	}
	aliased := `[{"pid":7,"name":"claude.exe","path":"C:\\Users\\x\\AnthropicClaude\\claude.exe"}]`
	got = parseClaudeProcessJSON([]byte(aliased))
	if len(got) != 1 || got[0].PID != 7 || got[0].Name != "claude.exe" {
		t.Fatalf("aliased array not parsed: %+v", got)
	}
	if got := parseClaudeProcessJSON([]byte("null")); got != nil {
		t.Fatalf("null should yield nil, got %+v", got)
	}
}

// The process matcher must scope to the install directory and recognize the
// Electron helper image names.
func TestRC7MatchClaudeProcessForInstall(t *testing.T) {
	installDir := filepath.Join("C:", "Users", "lee", "AppData", "Local", "AnthropicClaude")
	procs := []RunningClaudeProcess{
		{PID: 1, Name: "claude.exe", Path: filepath.Join(installDir, "claude.exe")},
		{PID: 2, Name: "claude helper.exe", Path: filepath.Join(installDir, "resources", "claude helper.exe")},
		{PID: 3, Name: "claude.exe", Path: filepath.Join("C:", "other", "claude.exe")},
		{PID: 4, Name: "notepad.exe", Path: filepath.Join(installDir, "notepad.exe")},
	}
	got := matchClaudeProcessesForInstall(procs, installDir)
	if len(got) != 2 {
		t.Fatalf("want 2 in-dir claude processes, got %d: %+v", len(got), got)
	}
	if got[0].PID != 1 || got[1].PID != 2 {
		t.Fatalf("unexpected PIDs: %+v", got)
	}
}
