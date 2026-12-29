package claudeinject

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestRealASARRoundTrip validates the patcher against the real installed
// Claude Desktop app.asar using read-only bytes in memory. It never calls
// Prepare/Revert or writes to the installation directory.
func TestRealASARRoundTrip(t *testing.T) {
	path := os.Getenv("LEE_TEST_CLAUDE_ASAR")
	if path == "" {
		t.Skip("set LEE_TEST_CLAUDE_ASAR to run the desktop fixture test")
	}
	src, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("real app.asar not found: %v", err)
	}
	sum := sha256.Sum256(src)
	t.Logf("original app.asar sha256: %s (size %d)", hex.EncodeToString(sum[:]), len(src))

	patched, err := PatchASAR(src, preloaderPath, injectionStub)
	if err != nil {
		t.Fatalf("PatchASAR: %v", err)
	}
	t.Logf("injected: %d -> %d bytes", len(src), len(patched))

	patched2, err := PatchASAR(patched, preloaderPath, injectionStub)
	if err != nil {
		t.Fatalf("second PatchASAR: %v", err)
	}
	if n := strings.Count(string(patched2), injectionStub); n != 1 {
		t.Errorf("stub appears %d times, want 1", n)
	}

	header, dataStart, err := parseASAR(patched)
	if err != nil {
		t.Fatalf("patched does not parse: %v", err)
	}
	files, _ := walkASAR(header, patched, dataStart)

	header0, ds0, _ := parseASAR(src)
	files0, _ := walkASAR(header0, src, ds0)

	origByPath := map[string][]byte{}
	for _, f := range files0 {
		origByPath[f.Path] = f.Data
	}
	patchedByPath := map[string][]byte{}
	preHasStub := false
	for _, f := range files {
		patchedByPath[f.Path] = f.Data
		if f.Path == preloaderPath {
			preHasStub = strings.Contains(string(f.Data), injectionStub)
		}
	}
	if !preHasStub {
		t.Errorf("index.pre.js was not injected with the stub")
	}

	diffCount := 0
	for p, d0 := range origByPath {
		if p == preloaderPath {
			continue
		}
		d1, ok := patchedByPath[p]
		if !ok {
			t.Errorf("file %s lost", p)
			continue
		}
		if string(d0) != string(d1) {
			diffCount++
			if diffCount <= 5 {
				t.Errorf("file %s modified unexpectedly", p)
			}
		}
	}
	if diffCount > 0 {
		t.Errorf("%d files modified unexpectedly", diffCount)
	} else {
		t.Logf("OK: all %d files byte-identical except index.pre.js", len(origByPath)-1)
	}
}

// TestExeHeaderHashPatchOnTemporaryFixture validates Prepare/Revert on a
// synthetic executable and ASAR. The real Claude installation is never
// opened for writing or Prepare/Revert.
func TestExeHeaderHashPatchOnTemporaryFixture(t *testing.T) {
	dir := t.TempDir()
	resources := filepath.Join(dir, "resources")
	if err := os.MkdirAll(resources, 0o755); err != nil {
		t.Fatal(err)
	}
	originalASAR := testASAR(t)
	if err := os.WriteFile(filepath.Join(resources, "app.asar"), originalASAR, 0o644); err != nil {
		t.Fatal(err)
	}
	oldHeader, err := headerJSONSHA256(originalASAR)
	if err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(dir, "claude.exe")
	if err := writeFixtureExeWithASARHash(t, exePath, oldHeader); err != nil {
		t.Fatal(err)
	}

	a := DefaultASAR(resources)
	a.Exe = exePath
	if err := a.Prepare(); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	newHash, err := readExeAsarHash(exePath)
	if err != nil {
		t.Fatalf("read patched exe hash: %v", err)
	}
	if newHash == oldHeader {
		t.Fatal("exe hash was not updated after Prepare")
	}
	patched, err := os.ReadFile(a.Asar)
	if err != nil {
		t.Fatal(err)
	}
	headerHash, err := headerJSONSHA256(patched)
	if err != nil {
		t.Fatal(err)
	}
	if headerHash != newHash {
		t.Errorf("exe hash %s != patched header hash %s", newHash, headerHash)
	}

	if err := a.Revert(); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	restored, err := readExeAsarHash(exePath)
	if err != nil {
		t.Fatal(err)
	}
	if restored != oldHeader {
		t.Errorf("revert did not restore exe hash: got %s want %s", restored, oldHeader)
	}
	restoredASAR, err := os.ReadFile(a.Asar)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredASAR) != string(originalASAR) {
		t.Error("reverted app.asar differs from original bytes")
	}
}

func writeFixtureExeWithASARHash(t *testing.T, path, headerHash string) error {
	t.Helper()
	manifest := []exeAsarIntegrity{{File: asarIntegrityFileKey, Alg: "SHA256", Value: headerHash}}
	b, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	// The marker is part of the JSON; prepend MZ and a length prefix-like
	// byte to make the fixture resemble an executable container.
	fixture := append([]byte("MZ-fixture-"), b...)
	return os.WriteFile(path, fixture, 0o755)
}

type realFileSnapshot struct {
	exists bool
	hash   string
	size   int64
	mod    time.Time
}

func snapshotRealFile(t *testing.T, path string) realFileSnapshot {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		return realFileSnapshot{}
	}
	hash, err := sha256File(path)
	if err != nil {
		t.Fatalf("hash %s: %v", path, err)
	}
	return realFileSnapshot{exists: true, hash: hash, size: info.Size(), mod: info.ModTime()}
}

// TestReadOnlyRealInstallMetadataUnchanged exercises the production read-only
// locate/audit/verify paths against the real install. It never calls Prepare,
// Revert, repair, staging copy, or any writer.
func TestReadOnlyRealInstallMetadataUnchanged(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("real Windows install check")
	}
	install, err := Locate()
	if err != nil || install == nil || install.Exe == "" {
		t.Skipf("real Claude install not located: %v", err)
	}

	paths := map[string]string{
		"exe":      install.Exe,
		"asar":     install.Asar.Asar,
		"cs_cjs":   filepath.Join(install.ResourcesDir, "cs.cjs"),
		"exe_orig": filepath.Join(filepath.Dir(install.Exe), "claude.exe.orig"),
	}
	before := make(map[string]realFileSnapshot, len(paths))
	for name, path := range paths {
		before[name] = snapshotRealFile(t, path)
	}

	audit, auditErr := AuditInstall()
	if auditErr != nil {
		t.Fatalf("AuditInstall: %v", auditErr)
	}
	if audit == nil {
		t.Fatal("AuditInstall returned nil")
	}
	if err := VerifyOriginal(install); err != nil {
		// Signature rejection is a read-only result; metadata must still be
		// unchanged. The error is logged rather than failing the metadata guard.
		t.Logf("VerifyOriginal rejected install: %v", err)
	}

	for name, path := range paths {
		after := snapshotRealFile(t, path)
		want := before[name]
		if !want.exists {
			if after.exists {
				t.Errorf("%s was created by read-only audit: %s", name, path)
			}
			continue
		}
		if !after.exists {
			t.Errorf("%s disappeared during read-only audit", name)
			continue
		}
		if after.hash != want.hash {
			t.Errorf("%s hash changed: %s -> %s", name, want.hash, after.hash)
		}
		if after.size != want.size {
			t.Errorf("%s size changed: %d -> %d", name, want.size, after.size)
		}
		if !after.mod.Equal(want.mod) {
			t.Errorf("%s mtime changed: %s -> %s", name, want.mod.UTC(), after.mod.UTC())
		}
	}
}
