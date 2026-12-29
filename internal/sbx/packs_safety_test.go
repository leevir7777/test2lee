package sbx

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolvePackPathAcceptsWindowsAbsoluteAndRejectsEscape(t *testing.T) {
	root := t.TempDir()
	pack := filepath.Join(root, "session-pack-1.tar.gz")
	if err := os.WriteFile(pack, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Bare id.
	if got, err := resolvePackPath(root, "session-pack-1"); err != nil || got != pack {
		t.Fatalf("bare id: got %q err=%v", got, err)
	}
	// Absolute path with forward slashes (as returned by the API/UI).
	withFwd := strings.ReplaceAll(pack, "\\", "/")
	if got, err := resolvePackPath(root, withFwd); err != nil || got != pack {
		t.Fatalf("forward-slash absolute: got %q err=%v", got, err)
	}
	// Absolute path with different drive-letter case on Windows.
	if runtime.GOOS == "windows" {
		lower := strings.ToLower(pack)
		if _, err := resolvePackPath(root, lower); err != nil {
			t.Fatalf("case-insensitive absolute path should resolve: %v", err)
		}
	}
	// Traversal rejected.
	if _, err := resolvePackPath(root, "../evil.tar.gz"); err == nil {
		t.Fatal("traversal relative path must be rejected")
	}
	// Outside absolute path rejected.
	outside := filepath.Join(t.TempDir(), "other.tar.gz")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolvePackPath(root, outside); err == nil {
		t.Fatal("path outside packs root must be rejected")
	}
	// Non-pack suffix rejected.
	other := filepath.Join(root, "manifest.json")
	if err := os.WriteFile(other, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolvePackPath(root, "manifest.json"); err == nil {
		t.Fatal("non-.tar.gz file must be rejected")
	}
	// Symlink escape rejected where symlinks are creatable.
	link := filepath.Join(root, "link.tar.gz")
	if err := os.Symlink(outside, link); err == nil {
		if _, err := resolvePackPath(root, "link.tar.gz"); err == nil {
			t.Fatal("symlink pack must be rejected")
		}
	}
}

func TestPathWithinBoundary(t *testing.T) {
	root := filepath.Clean("/data/packs")
	if !pathWithin(root, filepath.Join(root, "a", "b.tar.gz")) {
		t.Fatal("descendant should be within")
	}
	if pathWithin(root, "/data/packs-evil/x.tar.gz") {
		t.Fatal("sibling prefix must not count as within (separator boundary)")
	}
	if !pathWithin(root, root) {
		t.Fatal("root itself is within")
	}
}

func TestApplySessionMetaArchiveFilter(t *testing.T) {
	svc := newFeatureService(t)
	const sbID = "sbx_archive"
	meta := map[string]sessionMeta{
		"a": {Title: "项目 A", Archived: false},
		"b": {Title: "已归档 B", Archived: true},
	}
	if err := svc.saveSessionMeta(sbID, meta); err != nil {
		t.Fatal(err)
	}
	sb := &Sandbox{ID: sbID}
	items := []SessionInfo{{ID: "a"}, {ID: "b"}, {ID: "c"}}

	visible := svc.applySessionMeta(sb, items, false)
	if len(visible) != 2 {
		t.Fatalf("default list should hide archived b, got %d: %+v", len(visible), visible)
	}
	titles := map[string]string{}
	for _, it := range visible {
		titles[it.ID] = it.Title
	}
	if titles["a"] != "项目 A" {
		t.Fatalf("custom title not overlaid: %+v", titles)
	}
	if titles["c"] != "" {
		t.Fatalf("unmeta'd session title should stay empty: %q", titles["c"])
	}

	all := svc.applySessionMeta(sb, items, true)
	if len(all) != 3 {
		t.Fatalf("include_archived should return all 3, got %d", len(all))
	}
	var b *SessionInfo
	for i := range all {
		if all[i].ID == "b" {
			b = &all[i]
		}
	}
	if b == nil || !b.Archived || b.Title != "已归档 B" {
		t.Fatalf("archived item metadata wrong: %+v", b)
	}
}
