package sbx

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateSpace36(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "sample.zip")
	file, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(file)
	for _, name := range []string{"first.txt", "assets/second.txt", "existing.txt"} {
		entry, e := zw.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = entry.Write([]byte("abc")); e != nil {
			t.Fatal(e)
		}
	}
	if err = errors.Join(zw.Close(), file.Close()); err != nil {
		t.Fatal(err)
	}
	t.Run("preflight", func(t *testing.T) {
		dest := t.TempDir()
		e := extractUpdateZipChecked(archive, dest, func(dir string) (uint64, error) {
			if dir != dest {
				t.Fatal("queried a different volume")
			}
			return 8, nil
		})
		if e == nil || !strings.Contains(e.Error(), "至少需要 9 字节，可用 8 字节") {
			t.Fatalf("missing capacity explanation: %v", e)
		}
		if entries, e := os.ReadDir(dest); e != nil || len(entries) != 0 {
			t.Fatal("files left on rejected preflight")
		}
	})
	t.Run("cleanup-owned-only", func(t *testing.T) {
		dest := t.TempDir()
		keep := filepath.Join(dest, "existing.txt")
		if e := os.WriteFile(keep, []byte("original"), 0600); e != nil {
			t.Fatal(e)
		}
		if e := extractUpdateZip(archive, dest); !errors.Is(e, os.ErrExist) {
			t.Fatalf("expected exclusive-create failure, got %v", e)
		}
		for _, name := range []string{"first.txt", "assets/second.txt"} {
			if _, e := os.Lstat(filepath.Join(dest, name)); !os.IsNotExist(e) {
				t.Fatalf("earlier file left after failure: %s", name)
			}
		}
		if b, e := os.ReadFile(keep); e != nil || string(b) != "original" {
			t.Fatal("existing file changed")
		}
	})
	t.Run("exact-fit", func(t *testing.T) {
		dest := t.TempDir()
		if e := extractUpdateZipChecked(archive, dest, func(string) (uint64, error) { return 9, nil }); e != nil {
			t.Fatal(e)
		}
		if data, e := os.ReadFile(filepath.Join(dest, "assets", "second.txt")); e != nil || string(data) != "abc" {
			t.Fatal("successful extraction lost data")
		}
	})
}
