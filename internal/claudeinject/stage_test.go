package claudeinject

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestStageInstallCopiesAndPatchesOnlyPrivateTree(t *testing.T) {
	root := t.TempDir()
	installRoot := filepath.Join(root, "AnthropicClaude", "app-1.2.3")
	resources := filepath.Join(installRoot, "resources")
	if err := os.MkdirAll(resources, 0o755); err != nil {
		t.Fatal(err)
	}
	originalASAR := testASAR(t)
	if err := os.WriteFile(filepath.Join(resources, "app.asar"), originalASAR, 0o644); err != nil {
		t.Fatal(err)
	}
	originalExe := []byte("MZ-original-exe")
	if err := os.WriteFile(filepath.Join(installRoot, "claude.exe"), originalExe, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resources, "extra.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}

	install := &DesktopInstall{
		Exe:          filepath.Join(installRoot, "claude.exe"),
		ResourcesDir: resources,
		Asar:         DefaultASAR(resources),
		Version:      "1.2.3",
	}

	beforeASARHash, err := sha256File(install.Asar.Asar)
	if err != nil {
		t.Fatal(err)
	}
	beforeExeHash, err := sha256File(install.Exe)
	if err != nil {
		t.Fatal(err)
	}
	beforeASARInfo, err := os.Stat(install.Asar.Asar)
	if err != nil {
		t.Fatal(err)
	}
	beforeExeInfo, err := os.Stat(install.Exe)
	if err != nil {
		t.Fatal(err)
	}

	stageRoot := filepath.Join(root, "local", "claude-desktop-staged")
	stage, err := StageInstall(install, stageRoot)
	if err != nil {
		t.Fatalf("StageInstall: %v", err)
	}
	if !stage.Created || !stage.Prepared {
		t.Fatalf("new stage should be created and prepared: %+v", stage)
	}
	if stage.Install.Exe == install.Exe || stage.Install.ResourcesDir == resources {
		t.Fatal("stage paths must not point at the original install")
	}
	if _, err := os.Stat(filepath.Join(stage.StageDir, "resources", "cs.cjs")); err != nil {
		t.Fatalf("staged cs.cjs missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stage.StageDir, "resources", "app.asar.upstream")); err != nil {
		t.Fatalf("staged upstream backup missing: %v", err)
	}
	stagedASAR, err := os.ReadFile(stage.Install.Asar.Asar)
	if err != nil {
		t.Fatal(err)
	}
	if string(stagedASAR) == string(originalASAR) {
		t.Fatal("staged app.asar should be patched")
	}

	afterASARHash, err := sha256File(install.Asar.Asar)
	if err != nil {
		t.Fatal(err)
	}
	afterExeHash, err := sha256File(install.Exe)
	if err != nil {
		t.Fatal(err)
	}
	if afterASARHash != beforeASARHash || afterExeHash != beforeExeHash {
		t.Fatal("original content hash changed during staging")
	}
	afterASARInfo, _ := os.Stat(install.Asar.Asar)
	afterExeInfo, _ := os.Stat(install.Exe)
	if !afterASARInfo.ModTime().Equal(beforeASARInfo.ModTime()) || !afterExeInfo.ModTime().Equal(beforeExeInfo.ModTime()) {
		t.Fatal("original mtime changed during staging")
	}

	// A second call reuses the completed content-addressed stage.
	reused, err := StageInstall(install, stageRoot)
	if err != nil {
		t.Fatalf("reuse StageInstall: %v", err)
	}
	if reused.Created || reused.StageDir != stage.StageDir {
		t.Fatalf("expected reused stage %s, got created=%v dir=%s", stage.StageDir, reused.Created, reused.StageDir)
	}

	ready, err := FindPreparedStage(install, stageRoot)
	if err != nil {
		t.Fatal(err)
	}
	if ready == nil || ready.StageDir != stage.StageDir {
		t.Fatalf("FindPreparedStage did not return the prepared stage: %+v", ready)
	}
}

func TestStageInstallConcurrentSameVersion(t *testing.T) {
	root := t.TempDir()
	installRoot := filepath.Join(root, "app-1.2.3")
	resources := filepath.Join(installRoot, "resources")
	if err := os.MkdirAll(resources, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resources, "app.asar"), testASAR(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installRoot, "claude.exe"), []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	install := &DesktopInstall{
		Exe:          filepath.Join(installRoot, "claude.exe"),
		ResourcesDir: resources,
		Asar:         DefaultASAR(resources),
		Version:      "1.2.3",
	}
	stageRoot := filepath.Join(root, "staged")

	const n = 16
	var wg sync.WaitGroup
	dirs := make(chan string, n)
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := StageInstall(install, stageRoot)
			if err != nil {
				errs <- err
				return
			}
			dirs <- st.StageDir
		}()
	}
	wg.Wait()
	close(dirs)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent StageInstall: %v", err)
	}
	first := ""
	for dir := range dirs {
		if first == "" {
			first = dir
		} else if dir != first {
			t.Fatalf("concurrent stages used different directories: %s vs %s", first, dir)
		}
	}

	entries, err := os.ReadDir(stageRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() && len(entry.Name()) > 4 && entry.Name()[:4] == ".tmp" {
			t.Fatalf("temporary stage directory left behind: %s", entry.Name())
		}
	}
}

func TestPrepareStagedConcurrentOnlyOnce(t *testing.T) {
	root := filepath.Join(t.TempDir(), StageDirName)
	stageDir := filepath.Join(root, "1.2.3-deadbeef")
	resources := filepath.Join(stageDir, "resources")
	if err := os.MkdirAll(resources, 0o755); err != nil {
		t.Fatal(err)
	}
	asarBytes := testASAR(t)
	if err := os.WriteFile(filepath.Join(resources, "app.asar"), asarBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "claude.exe"), []byte("MZ-original"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := &StageManifest{Version: "1.2.3", StageHash: "deadbeef", SourceASARSHA256: sha256Bytes(asarBytes), SourceExeSHA256: sha256Bytes([]byte("MZ-original")), Prepared: false}
	if err := writeStageManifest(stageDir, manifest); err != nil {
		t.Fatal(err)
	}
	install := stagedDesktopInstall(&DesktopInstall{
		Exe:          filepath.Join(stageDir, "claude.exe"),
		ResourcesDir: resources,
		Asar:         DefaultASAR(resources),
		Version:      "1.2.3",
	}, stageDir, "1.2.3", root)
	stage := &StagedInstall{Install: install, StageDir: stageDir}

	var calls int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	realPrepareContents := prepareStageContents
	prepareStageContents = func(in *DesktopInstall) error {
		if atomic.AddInt32(&calls, 1) != 1 {
			t.Errorf("prepareStageContents ran more than once")
		}
		entered <- struct{}{}
		<-release
		return realPrepareContents(in)
	}
	t.Cleanup(func() { prepareStageContents = realPrepareContents })

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- PrepareStaged(stage)
		}()
	}
	<-entered
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent PrepareStaged: %v", err)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("prepare contents calls = %d, want 1", got)
	}
	if !stage.Prepared || !stagePreparationReady(stageDir) {
		t.Fatalf("stage was not marked ready: %+v", stage)
	}
	if err := PrepareStaged(stage); err != nil {
		t.Fatalf("idempotent PrepareStaged after ready: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("ready-stage PrepareStaged called contents %d times, want 1", got)
	}
}

func TestLaunchWithEnvConcurrentSameStage(t *testing.T) {
	oldInspector := exeSignatureInspector
	exeSignatureInspector = func(string) ExeSignatureInfo {
		return ExeSignatureInfo{Valid: true, Status: "Valid"}
	}
	t.Cleanup(func() { exeSignatureInspector = oldInspector })

	root := t.TempDir()
	installRoot := filepath.Join(root, "AnthropicClaude", "app-1.2.3")
	resources := filepath.Join(installRoot, "resources")
	if err := os.MkdirAll(resources, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resources, "app.asar"), testASAR(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installRoot, "claude.exe"), []byte("MZ-original"), 0o755); err != nil {
		t.Fatal(err)
	}
	stageRoot := filepath.Join(root, "staged")
	install := &DesktopInstall{
		Exe:          filepath.Join(installRoot, "claude.exe"),
		ResourcesDir: resources,
		Asar:         DefaultASAR(resources),
		Version:      "1.2.3",
		StageRoot:    stageRoot,
	}

	var calls int32
	realPrepareContents := prepareStageContents
	prepareStageContents = func(in *DesktopInstall) error {
		atomic.AddInt32(&calls, 1)
		return realPrepareContents(in)
	}
	t.Cleanup(func() { prepareStageContents = realPrepareContents })

	const n = 6
	var wg sync.WaitGroup
	errs := make(chan error, n)
	cmds := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sandboxRoot := filepath.Join(root, "sandbox", string(rune('a'+i)))
			profile, err := NewProfile(sandboxRoot, "socks5://127.0.0.1:1080", NewLaunchID(), nil)
			if err != nil {
				errs <- err
				return
			}
			cmd, err := LaunchWithEnv(install, DefaultManagedDir(sandboxRoot), profile, nil)
			if err != nil {
				errs <- err
				return
			}
			if cmd == nil || cmd.Path == install.Exe {
				errs <- fmt.Errorf("launch did not use a staged executable: %+v", cmd)
				return
			}
			cmds <- cmd.Path
		}(i)
	}
	wg.Wait()
	close(errs)
	close(cmds)
	for err := range errs {
		t.Fatalf("concurrent LaunchWithEnv: %v", err)
	}
	first := ""
	for exePath := range cmds {
		if first == "" {
			first = exePath
		} else if exePath != first {
			t.Fatalf("concurrent launches used different staged executables: %s vs %s", first, exePath)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("stage preparation calls = %d, want 1", got)
	}
}

func TestVerifyOriginalRejectsInvalidSignature(t *testing.T) {
	old := exeSignatureInspector
	exeSignatureInspector = func(string) ExeSignatureInfo {
		return ExeSignatureInfo{Valid: false, Status: "HashMismatch", HashMismatch: true, Error: "bad digest"}
	}
	t.Cleanup(func() { exeSignatureInspector = old })

	install := &DesktopInstall{Exe: filepath.Join(t.TempDir(), "claude.exe")}
	if err := os.WriteFile(install.Exe, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOriginal(install); err == nil {
		t.Fatal("invalid original signature must reject launch")
	}
}
