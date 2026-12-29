//go:build windows

package sbx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMoveRuntimeDirsAsideNeverReturnsFailedSource(t *testing.T) {
	root := t.TempDir()
	okDir := filepath.Join(root, "ok-runtime")
	lockedDir := filepath.Join(root, "locked-runtime")
	for _, d := range []string{okDir, lockedDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "marker.txt"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// An open handle without delete sharing makes Windows reject the rename.
	// The original directory must never be returned as a successful move.
	f, err := os.Open(filepath.Join(lockedDir, "marker.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	s := &Service{}
	moved := s.moveRuntimeDirsAside("smoke", []string{okDir, lockedDir})
	if len(moved) != 1 {
		t.Fatalf("moved=%v, want only successfully renamed directory", moved)
	}
	if moved[0] == okDir || moved[0] == lockedDir {
		t.Fatalf("original path leaked into moved list: %v", moved)
	}
	if !strings.HasPrefix(moved[0], okDir+".pre-rebuild-") {
		t.Fatalf("moved path=%q, want %q prefix", moved[0], okDir+".pre-rebuild-")
	}
	if _, err := os.Stat(lockedDir); err != nil {
		t.Fatalf("locked original directory disappeared: %v", err)
	}
	if _, err := os.Stat(filepath.Join(lockedDir, "marker.txt")); err != nil {
		t.Fatalf("locked original marker disappeared: %v", err)
	}
}
