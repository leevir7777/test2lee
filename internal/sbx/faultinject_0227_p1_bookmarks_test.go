package sbx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func faultWriteSeedBookmarks(t *testing.T, svc *Service, id, content string) {
	t.Helper()
	path := svc.bookmarkFile(id)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func faultReadBookmarkJSON(t *testing.T, svc *Service, id string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(svc.bookmarkFile(id))
	if err != nil {
		t.Fatalf("read bookmarks: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("parse written bookmarks: %v", err)
	}
	return root
}

func faultCollectBookmarks(v any) (urls, folders []map[string]any) {
	switch n := v.(type) {
	case map[string]any:
		typ, _ := n["type"].(string)
		if typ == "url" {
			urls = append(urls, n)
		}
		if typ == "folder" {
			folders = append(folders, n)
		}
		// Recurse through every key (roots -> bookmark_bar/other/synced ->
		// children); the written file has helper annotations removed.
		for _, val := range n {
			switch val.(type) {
			case map[string]any, []any:
				u, f := faultCollectBookmarks(val)
				urls = append(urls, u...)
				folders = append(folders, f...)
			}
		}
	case []any:
		for _, c := range n {
			u, f := faultCollectBookmarks(c)
			urls = append(urls, u...)
			folders = append(folders, f...)
		}
	}
	return urls, folders
}

func faultBookmarkCounts(t *testing.T, svc *Service, id string) (int, []map[string]any) {
	t.Helper()
	root := faultReadBookmarkJSON(t, svc, id)
	urls, folders := faultCollectBookmarks(root["roots"])
	return len(urls), folders
}

func faultFolderNames(folders []map[string]any) []string {
	out := []string{}
	for _, f := range folders {
		if n, ok := f["name"].(string); ok {
			out = append(out, n)
		}
	}
	return out
}

func faultImportHTML(t *testing.T, svc *Service, id, html string) {
	t.Helper()
	// ImportBookmarks resolves the sandbox first; create a minimal stopped
	// one when the test only seeded a Bookmarks file on disk.
	if _, err := svc.get(id); err != nil {
		eg := faultInjectCreateEgress(t, svc, "bm-"+id, "trojan://bm@example.com:443#bm", "")
		faultDeletePoolSandbox(t, svc, id, eg.ID, []string{eg.ID}, LineModeAuto, false)
	}
	if _, err := svc.ImportBookmarks(context.Background(), id, html); err != nil {
		t.Fatalf("ImportBookmarks: %v", err)
	}
}

const faultHTMLSameFolder = `<!DOCTYPE NETSCAPE-Bookmark-file-1>
<TITLE>Bookmarks</TITLE>
<H1>Bookmarks</H1>
<DL><p>
    <DT><H3>工作</H3>
    <DL><p>
        <DT><A HREF="https://same.example/">示例</A>
    </DL><p>
</DL><p>`

// Standard Chrome HTML export has no Chinese root label. The existing JSON
// folder is annotated without a prepended root, so URL+folder dedupe must
// still match and not duplicate the bookmark or create a second 工作 folder.
func TestFaultInject0227BookmarkStandardHTMLRootDedup(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	id := "sbx_bm_root"
	seed := `{
  "version": 1,
  "roots": {
    "bookmark_bar": {"id":"1","name":"书签栏","type":"folder","children":[
      {"id":"2","name":"工作","type":"folder","guid":"00000000-0000-4000-a000-000000000002","children":[
        {"id":"3","name":"示例","type":"url","url":"https://same.example/","guid":"00000000-0000-4000-a000-000000000003"}
      ]}
    ]},
    "other": {"id":"4","name":"其他书签","type":"folder","children":[]},
    "synced": {"id":"5","name":"移动设备书签","type":"folder","children":[]}
  }
}`
	faultWriteSeedBookmarks(t, svc, id, seed)

	faultImportHTML(t, svc, id, faultHTMLSameFolder)

	urlCount, folders := faultBookmarkCounts(t, svc, id)
	if urlCount != 1 {
		t.Fatalf("expected exactly 1 URL after re-import, got %d", urlCount)
	}
	var work int
	for _, n := range faultFolderNames(folders) {
		if n == "工作" {
			work++
		}
	}
	if work != 1 {
		t.Fatalf("expected exactly one 工作 folder, got %d (%v)", work, faultFolderNames(folders))
	}
}

// English root labels (Bookmarks bar / Other bookmarks) must be normalized
// the same way when matching against a Chinese-rooted JSON profile.
func TestFaultInject0227BookmarkEnglishRootLabelDedup(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	id := "sbx_bm_enroot"
	seed := `{
  "version": 1,
  "roots": {
    "bookmark_bar": {"id":"1","name":"书签栏","type":"folder","children":[
      {"id":"2","name":"工作","type":"folder","children":[
        {"id":"3","name":"示例","type":"url","url":"https://same.example/"}
      ]}
    ]},
    "other": {"id":"4","name":"其他书签","type":"folder","children":[]}
  }
}`
	faultWriteSeedBookmarks(t, svc, id, seed)

	html := `<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><H3>Bookmarks bar</H3>
    <DL><p>
        <DT><H3>工作</H3>
        <DL><p>
            <DT><A HREF="https://same.example/">示例</A>
        </DL><p>
    </DL><p>
</DL><p>`
	faultImportHTML(t, svc, id, html)

	urlCount, _ := faultBookmarkCounts(t, svc, id)
	if urlCount != 1 {
		t.Fatalf("English root import duplicated URL: count=%d", urlCount)
	}
}

// A literal '/' inside a folder name must remain one real segment and match
// both a real-name folder and the legacy fullwidth-escaped folder. It must not
// be split into a path or converted into a fullwidth directory.
func TestFaultInject0227BookmarkSlashFolderMatchesRealName(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	id := "sbx_bm_slash"
	seed := `{
  "version": 1,
  "roots": {
    "bookmark_bar": {"id":"1","name":"书签栏","type":"folder","children":[
      {"id":"2","name":"a/b","type":"folder","children":[
        {"id":"3","name":"斜杠","type":"url","url":"https://slash.example/"}
      ]}
    ]}
  }
}`
	faultWriteSeedBookmarks(t, svc, id, seed)

	html := `<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><H3>a/b</H3>
    <DL><p>
        <DT><A HREF="https://slash.example/">斜杠</A>
    </DL><p>
</DL><p>`
	faultImportHTML(t, svc, id, html)

	urlCount, folders := faultBookmarkCounts(t, svc, id)
	if urlCount != 1 {
		t.Fatalf("expected 1 URL, got %d", urlCount)
	}
	names := faultFolderNames(folders)
	if countFaultName(names, "a/b") != 1 {
		t.Fatalf("expected one real a/b folder, got %v", names)
	}
	if countFaultName(names, "a／b") != 0 {
		t.Fatalf("must not create a fullwidth-slash duplicate folder: %v", names)
	}
}

func TestFaultInject0227BookmarkSlashFolderMatchesLegacyEscapedName(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	id := "sbx_bm_legacy"
	// Existing profile stored the escaped display form.
	seed := `{
  "version": 1,
  "roots": {
    "bookmark_bar": {"id":"1","name":"书签栏","type":"folder","children":[
      {"id":"2","name":"a／b","type":"folder","children":[
        {"id":"3","name":"斜杠","type":"url","url":"https://legacy.example/"}
      ]}
    ]}
  }
}`
	faultWriteSeedBookmarks(t, svc, id, seed)

	html := `<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><H3>a/b</H3>
    <DL><p>
        <DT><A HREF="https://legacy.example/">斜杠</A>
    </DL><p>
</DL><p>`
	faultImportHTML(t, svc, id, html)

	urlCount, folders := faultBookmarkCounts(t, svc, id)
	if urlCount != 1 {
		t.Fatalf("expected 1 URL, got %d", urlCount)
	}
	names := faultFolderNames(folders)
	if countFaultName(names, "a／b") != 1 {
		t.Fatalf("legacy folder must be reused and preserved, got %v", names)
	}
	if countFaultName(names, "a/b") != 0 {
		t.Fatalf("must not create a separate raw-slash folder: %v", names)
	}
}

// Repeated import of the same HTML is idempotent.
func TestFaultInject0227BookmarkRepeatedImportIdempotent(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	id := "sbx_bm_idem"
	html := `<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><H3>常用</H3>
    <DL><p>
        <DT><A HREF="https://idem.example/a">A</A>
        <DT><A HREF="https://idem.example/b">B</A>
    </DL><p>
</DL><p>`
	faultImportHTML(t, svc, id, html)
	first, _ := faultBookmarkCounts(t, svc, id)
	if first != 2 {
		t.Fatalf("first import count=%d, want 2", first)
	}
	faultImportHTML(t, svc, id, html)
	second, _ := faultBookmarkCounts(t, svc, id)
	if second != first {
		t.Fatalf("repeated import changed count %d -> %d", first, second)
	}
}

// A deterministic numeric GUID that collides with an existing node must be
// avoided by a random UUID, and all written GUIDs stay unique.
func TestFaultInject0227BookmarkGUIDCollisionAvoided(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	id := "sbx_bm_guid"
	// nextID starts at 101 (maxID initialized to 100); this is the deterministic
	// GUID newBookmarkGUID would produce for id 101.
	colliding := "00000000-0000-4000-a000-000000000065"
	seed := `{
  "version": 1,
  "roots": {
    "bookmark_bar": {"id":"1","name":"书签栏","type":"folder","children":[
      {"id":"2","name":"旧","type":"folder","children":[
        {"id":"3","name":"旧链接","type":"url","url":"https://old.example/","guid":"` + colliding + `"}
      ]}
    ]}
  }
}`
	faultWriteSeedBookmarks(t, svc, id, seed)

	html := `<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><A HREF="https://new.example/">新链接</A>
</DL><p>`
	faultImportHTML(t, svc, id, html)

	root := faultReadBookmarkJSON(t, svc, id)
	urls, folders := faultCollectBookmarks(root["roots"])
	all := append(append([]map[string]any{}, urls...), folders...)
	seen := map[string]bool{}
	var newURL map[string]any
	for _, n := range all {
		if u, _ := n["url"].(string); u == "https://new.example/" {
			newURL = n
		}
		if g, ok := n["guid"].(string); ok && g != "" {
			lg := strings.ToLower(g)
			if seen[lg] {
				t.Fatalf("duplicate GUID written: %s", g)
			}
			seen[lg] = true
		}
	}
	if newURL == nil {
		t.Fatal("new URL not present after import")
	}
	gotGUID, _ := newURL["guid"].(string)
	if strings.EqualFold(gotGUID, colliding) {
		t.Fatalf("new bookmark reused colliding GUID %s", gotGUID)
	}
	if gotGUID == "" {
		t.Fatal("new bookmark missing GUID")
	}
}

// Pure canonicalization/matching invariants.
func TestFaultInject0227BookmarkCanonicalHelpers(t *testing.T) {
	if got := normalizeFolderSegs([]string{"书签栏", "工作", "子目录"}); len(got) != 2 || got[0] != "工作" || got[1] != "子目录" {
		t.Fatalf("Chinese root not stripped: %v", got)
	}
	if got := normalizeFolderSegs([]string{"Bookmarks bar", "Work"}); len(got) != 1 || got[0] != "Work" {
		t.Fatalf("English root not stripped: %v", got)
	}
	if !folderNameEqual("a/b", "a/b") || !folderNameEqual("a／b", "a/b") || !folderNameEqual("a/b", "a／b") {
		t.Fatal("folderNameEqual must match raw and escaped slash forms")
	}
	if folderNameEqual("a/b", "a-b") {
		t.Fatal("unrelated folder must not match")
	}
	if bookmarkDedupeKey([]string{"a/b"}, "https://x") != bookmarkDedupeKey([]string{"a／b"}, "https://x") {
		t.Fatal("dedupe key must canonicalize escaped vs real slash")
	}
	if bookmarkDedupeKey([]string{"书签栏", "工作"}, "u") != bookmarkDedupeKey([]string{"工作"}, "u") {
		t.Fatal("Chinese root must be normalized in dedupe key")
	}
	used := map[string]bool{}
	g1 := newBookmarkGUID(101, used)
	if g1 != "00000000-0000-4000-a000-000000000065" {
		t.Fatalf("deterministic GUID = %q", g1)
	}
	g2 := newBookmarkGUID(101, used)
	if g2 == g1 {
		t.Fatal("colliding GUID must be avoided")
	}
	if !used[strings.ToLower(g2)] {
		t.Fatal("new GUID must be recorded as used")
	}
}

func countFaultName(names []string, want string) int {
	n := 0
	for _, x := range names {
		if x == want {
			n++
		}
	}
	return n
}
