package sbx

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func faultMakeWorkspaceArchive(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	write := func(name, content string, isDir bool) {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
		if isDir {
			hdr.Typeflag = tar.TypeDir
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if !isDir {
			if _, err := tw.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("workspace/", "", true)
	for name, content := range entries {
		write("workspace/"+name, content, false)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func faultSHA256File(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// A valid verified archive is copied to a private staging file and the
// cleanup removes only that copy (the source archive is untouched).
func TestFaultInject0227CloneStageVerifiedBackupValid(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "workspace.tar.gz")
	faultMakeWorkspaceArchive(t, archive, map[string]string{"marker.txt": "hello"})
	info := BackupInfo{ID: "bk1", SHA256: faultSHA256File(t, archive)}

	stageDir := filepath.Join(dir, ".staging")
	staged, cleanup, err := stageVerifiedBackup(info, archive, stageDir)
	if err != nil {
		t.Fatalf("stageVerifiedBackup: %v", err)
	}
	if staged == "" {
		t.Fatal("staged path empty")
	}
	if _, err := os.Stat(staged); err != nil {
		t.Fatalf("staged copy missing: %v", err)
	}
	if got := faultSHA256File(t, staged); got != info.SHA256 {
		t.Fatalf("staged bytes differ: %s vs %s", got, info.SHA256)
	}
	// Source archive must remain (clone keeps the backup).
	if _, err := os.Stat(archive); err != nil {
		t.Fatalf("source archive removed: %v", err)
	}
	cleanup()
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staged file not cleaned up: %v", err)
	}
}

// A digest mismatch must fail before extraction and leave no staged file.
func TestFaultInject0227CloneStageVerifiedBackupBadSHA(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "workspace.tar.gz")
	faultMakeWorkspaceArchive(t, archive, map[string]string{"marker.txt": "hello"})
	info := BackupInfo{ID: "bk1", SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}

	stageDir := filepath.Join(dir, ".staging")
	staged, cleanup, err := stageVerifiedBackup(info, archive, stageDir)
	if err == nil {
		cleanup()
		t.Fatal("expected SHA mismatch error")
	}
	if !strings.Contains(err.Error(), "SHA-256 不匹配") {
		t.Fatalf("unexpected error: %v", err)
	}
	if staged != "" {
		t.Fatalf("no staged path should be returned on failure, got %q", staged)
	}
	entries, _ := os.ReadDir(stageDir)
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "restore-") {
			t.Fatalf("failed stage file left behind: %s", e.Name())
		}
	}
}

// Unverified/legacy metadata without a digest is rejected rather than
// extracted during clone.
func TestFaultInject0227CloneStageVerifiedBackupRejectsUnverified(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "workspace.tar.gz")
	faultMakeWorkspaceArchive(t, archive, map[string]string{"a": "b"})

	for _, info := range []BackupInfo{
		{ID: "bk", Unverified: true, SHA256: faultSHA256File(t, archive)},
		{ID: "bk", SHA256: ""},
	} {
		if _, _, err := stageVerifiedBackup(info, archive, filepath.Join(dir, "stage")); err == nil {
			t.Fatalf("expected rejection for %+v", info)
		}
	}
}

// Archive structure validation runs on the staged copy: a member outside
// workspace is rejected.
func TestFaultInject0227CloneStageRejectsPathEscape(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "evil.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{Name: "../evil.txt", Mode: 0o644, Size: 4}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("evil"))
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()

	info := BackupInfo{ID: "bk", SHA256: faultSHA256File(t, archive)}
	if _, _, err := stageVerifiedBackup(info, archive, filepath.Join(dir, "stage")); err == nil {
		t.Fatal("path-escape archive must be rejected")
	}
}

// Regression guard: CloneSandbox must stage a verified copy and clean it up,
// matching the restore entry point instead of extracting the source archive
// directly. Full clone end-to-end needs a WSL runtime and is not covered here.
func TestFaultInject0227CloneSandboxUsesVerifiedStaging(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("lifecycle.go"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if !strings.Contains(src, "stageVerifiedBackup(*cloneInfo") {
		t.Fatal("CloneSandbox must call stageVerifiedBackup with the saved clone info")
	}
	if !strings.Contains(src, "defer cleanupStage()") {
		t.Fatal("CloneSandbox must clean up the staged backup")
	}
	if !strings.Contains(src, "restoreWorkspace(next, staged)") {
		t.Fatal("CloneSandbox must restore from the staged path")
	}
}
