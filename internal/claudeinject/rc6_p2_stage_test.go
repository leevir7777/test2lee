package claudeinject

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRC6FindPreparedStageRejectsTamperedStage(t *testing.T) {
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
	install := &DesktopInstall{Exe: filepath.Join(installRoot, "claude.exe"), ResourcesDir: resources, Asar: DefaultASAR(resources), Version: "1.2.3"}
	stageRoot := filepath.Join(root, "local", StageDirName)
	stage, err := StageInstall(install, stageRoot)
	if err != nil {
		t.Fatal(err)
	}
	// Tampering with staged cs.cjs must invalidate the ready-stage lookup.
	cs := filepath.Join(stage.StageDir, "resources", "cs.cjs")
	origCS, err := os.ReadFile(cs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cs, []byte("// tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := FindPreparedStage(install, stageRoot); err != nil || got != nil {
		t.Fatalf("tampered cs.cjs returned ready stage=%+v err=%v", got, err)
	}
	if err := os.WriteFile(cs, origCS, 0o644); err != nil {
		t.Fatal(err)
	}
	// Tampering with the manifest source hash must also invalidate it.
	m, err := readStageManifest(stage.StageDir)
	if err != nil {
		t.Fatal(err)
	}
	oldASARHash := m.SourceASARSHA256
	m.SourceASARSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if err := writeStageManifest(stage.StageDir, m); err != nil {
		t.Fatal(err)
	}
	if got, err := FindPreparedStage(install, stageRoot); err != nil || got != nil {
		t.Fatalf("tampered manifest returned ready stage=%+v err=%v", got, err)
	}
	m.SourceASARSHA256 = oldASARHash
	if err := writeStageManifest(stage.StageDir, m); err != nil {
		t.Fatal(err)
	}
	if got, err := FindPreparedStage(install, stageRoot); err != nil || got == nil {
		t.Fatalf("restored valid stage not found: %+v err=%v", got, err)
	}
}

func TestRC6CopyInstallTreeRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(src, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		// Windows without Developer Mode cannot create file symlinks, but a
		// directory junction needs no privilege and exercises the same refusal.
		outDir := filepath.Join(root, "outside")
		if mkErr := os.MkdirAll(outDir, 0o755); mkErr != nil {
			t.Fatal(mkErr)
		}
		link = filepath.Join(src, "junction")
		if jErr := exec.Command("cmd.exe", "/c", "mklink", "/J", link, outDir).Run(); jErr != nil {
			t.Skipf("neither symlink nor junction permitted: symlink=%v junction=%v", err, jErr)
		}
	}
	if err := copyInstallTree(src, filepath.Join(root, "dst"), hostDesktopLayout()); err == nil {
		t.Fatal("copyInstallTree should reject a symlink/junction in the install tree")
	}
}

func TestRC6PrepareStagedRejectsUnmanagedDirectory(t *testing.T) {
	root := t.TempDir()
	// Deliberately outside a claude-desktop-staged root.
	stageDir := filepath.Join(root, "1.2.3-deadbeef")
	if err := os.MkdirAll(filepath.Join(stageDir, "resources"), 0o755); err != nil {
		t.Fatal(err)
	}
	install := stagedDesktopInstall(&DesktopInstall{
		Exe:          filepath.Join(stageDir, "claude.exe"),
		ResourcesDir: filepath.Join(stageDir, "resources"),
		Asar:         DefaultASAR(filepath.Join(stageDir, "resources")),
		Version:      "1.2.3",
	}, stageDir, "1.2.3", root)
	if err := PrepareStaged(&StagedInstall{Install: install, StageDir: stageDir}); err == nil {
		t.Fatal("PrepareStaged should reject a directory outside claude-desktop-staged")
	}
}
