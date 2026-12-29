package sbx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// p108WalkURLs collects url nodes grouped by Chrome root id from a Bookmarks
// JSON file, returning root -> set of "folder path?url" and a GUID uniqueness
// report.
func p108WalkURLs(t *testing.T, path string) (map[string]map[string]bool, map[string]int) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	byRoot := map[string]map[string]bool{}
	guids := map[string]int{}
	var walk func(node map[string]any, rootID, folder string, isRoot bool)
	walk = func(node map[string]any, rootID, folder string, isRoot bool) {
		if typ, _ := node["type"].(string); typ == "url" {
			u, _ := node["url"].(string)
			key := folder + "|" + u
			if byRoot[rootID] == nil {
				byRoot[rootID] = map[string]bool{}
			}
			byRoot[rootID][key] = true
			if g, _ := node["guid"].(string); g != "" {
				guids[g]++
			}
			return
		}
		name, _ := node["name"].(string)
		next := folder
		// The Chrome root node's own localized/English name is the root layer,
		// not a real folder segment; only nested folders are appended.
		if typ, _ := node["type"].(string); typ == "folder" && name != "" && !isRoot {
			if next != "" {
				next += "/"
			}
			next += name
		}
		if ch, ok := node["children"].([]any); ok {
			for _, c := range ch {
				if cm, ok := c.(map[string]any); ok {
					walk(cm, rootID, next, false)
				}
			}
		}
	}
	roots, _ := root["roots"].(map[string]any)
	for id, rv := range roots {
		if rm, ok := rv.(map[string]any); ok {
			walk(rm, id, "", true)
		}
	}
	return byRoot, guids
}

func p108SeedBookmarks(t *testing.T, svc *Service, sbID string, doc map[string]any) {
	t.Helper()
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file := svc.bookmarkFile(sbID)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The same folder name + URL in two different Chrome roots must be kept as
// two bookmarks, and repeated app-format imports must be idempotent.
func TestP108SameFolderURLAcrossRootsKeptAndIdempotent(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	ctx := context.Background()

	list := []Bookmark{
		{Name: "同链", URL: "https://same.example/", Folder: "工作", Root: "bookmark_bar"},
		{Name: "同链", URL: "https://same.example/", Folder: "工作", Root: "other"},
		{Name: "移动", URL: "https://m.example/", Folder: "项目", Root: "synced"},
	}
	html := bookmarkHTML(list)
	if !strings.Contains(html, "<!--lee-root:bookmark_bar-->") ||
		!strings.Contains(html, "<!--lee-root:other-->") ||
		!strings.Contains(html, "<!--lee-root:synced-->") {
		t.Fatalf("export must carry one marker per explicit root:\n%s", html)
	}
	parsed, err := ParseBookmarkHTML(html)
	if err != nil {
		t.Fatal(err)
	}
	roots := map[string]int{}
	for _, bm := range parsed {
		roots[bm.Root]++
	}
	if roots["bookmark_bar"] != 1 || roots["other"] != 1 || roots["synced"] != 1 {
		t.Fatalf("parsed roots wrong: %+v", roots)
	}

	rep, err := svc.ImportBookmarks(ctx, sb.ID, html)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Count != 3 {
		t.Fatalf("first import count=%d want 3", rep.Count)
	}
	byRoot, guids := p108WalkURLs(t, svc.bookmarkFile(sb.ID))
	if !byRoot["bookmark_bar"]["工作|https://same.example/"] {
		t.Fatalf("bar copy missing: %v", byRoot["bookmark_bar"])
	}
	if !byRoot["other"]["工作|https://same.example/"] {
		t.Fatalf("other copy missing: %v", byRoot["other"])
	}
	if !byRoot["synced"]["项目|https://m.example/"] {
		t.Fatalf("synced copy missing: %v", byRoot["synced"])
	}
	for g, n := range guids {
		if n > 1 {
			t.Fatalf("duplicate GUID %s", g)
		}
	}

	// Re-import the identical app export: no additions.
	rep2, err := svc.ImportBookmarks(ctx, sb.ID, html)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Count != 3 {
		t.Fatalf("idempotent re-import count=%d want 3", rep2.Count)
	}
	byRoot2, _ := p108WalkURLs(t, svc.bookmarkFile(sb.ID))
	for r, set := range byRoot {
		for k := range set {
			if !byRoot2[r][k] {
				t.Fatalf("second import lost %s/%s", r, k)
			}
		}
	}
}

// A real slash inside a folder name must survive as one structured segment
// (not be split), and a multi-level path round-trips.
func TestP108LiteralSlashFolderAndDeepPath(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	ctx := context.Background()

	// JSON seed: folder literally named "a/b" plus a nested level.
	doc := map[string]any{
		"version": 1,
		"roots": map[string]any{
			"bookmark_bar": map[string]any{
				"type": "folder", "name": "Bookmarks bar", "id": "1",
				"children": []any{
					map[string]any{
						"type": "folder", "name": "a/b", "id": "2",
						"children": []any{
							map[string]any{
								"type": "folder", "name": "深层", "id": "3",
								"children": []any{
									map[string]any{"type": "url", "name": "X", "url": "https://slash.example/", "id": "4"},
								},
							},
						},
					},
				},
			},
		},
	}
	p108SeedBookmarks(t, svc, sb.ID, doc)
	_, list, err := parseChromeBookmarks(mustMarshal(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || len(list[0].segments) != 2 ||
		list[0].segments[0] != "a/b" || list[0].segments[1] != "深层" {
		t.Fatalf("raw segments must keep literal slash and depth: %+v", list)
	}
	if list[0].Folder != "书签栏/a／b/深层" {
		t.Fatalf("display path should escape internal slash, got %q", list[0].Folder)
	}

	// Export -> import must not create a split "a" folder.
	html := bookmarkHTML(list)
	rep, err := svc.ImportBookmarks(ctx, sb.ID, html)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Count != 1 {
		t.Fatalf("count=%d want 1", rep.Count)
	}
	byRoot, _ := p108WalkURLs(t, svc.bookmarkFile(sb.ID))
	if !byRoot["bookmark_bar"]["a/b/深层|https://slash.example/"] {
		t.Fatalf("imported path wrong: %v", byRoot["bookmark_bar"])
	}
}

// Existing numeric IDs (including a very large one) are preserved and new
// nodes get unique higher IDs and GUIDs.
func TestP108LargeExistingIDsAndGUIDs(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	ctx := context.Background()
	doc := map[string]any{
		"version": 1,
		"roots": map[string]any{
			"bookmark_bar": map[string]any{
				"type": "folder", "name": "Bookmarks bar", "id": "1",
				"children": []any{
					map[string]any{"type": "url", "name": "Big", "url": "https://big.example/", "id": "999999"},
					map[string]any{"type": "url", "name": "G", "url": "https://g.example/", "id": "1000000", "guid": "00000000-0000-4000-a000-000000000001"},
				},
			},
		},
	}
	p108SeedBookmarks(t, svc, sb.ID, doc)
	html := `<DL><p><DT><A HREF="https://new1.example/">N1</A><DT><A HREF="https://new2.example/">N2</A></DL><p>`
	rep, err := svc.ImportBookmarks(ctx, sb.ID, html)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Count != 4 {
		t.Fatalf("count=%d want 4", rep.Count)
	}
	raw, err := os.ReadFile(svc.bookmarkFile(sb.ID))
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	guids := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch n := v.(type) {
		case map[string]any:
			if id, ok := n["id"].(string); ok {
				ids[id] = true
			}
			if g, ok := n["guid"].(string); ok && g != "" {
				if guids[g] {
					t.Fatalf("duplicate guid %s", g)
				}
				guids[g] = true
			}
			for _, val := range n {
				walk(val)
			}
		case []any:
			for _, c := range n {
				walk(c)
			}
		}
	}
	walk(parsed["roots"])
	for _, want := range []string{"999999", "1000000"} {
		if !ids[want] {
			t.Fatalf("existing id %s lost", want)
		}
	}
	// The seeded "Big" URL has no GUID; the explicit-GUID node plus both
	// imported nodes must be unique and the imported ones must be assigned.
	if len(guids) != 3 {
		t.Fatalf("expected 3 unique guids (one legacy node lacks one), got %d", len(guids))
	}
	urlGUID := map[string]string{}
	var collectURLGUID func(any)
	collectURLGUID = func(v any) {
		switch n := v.(type) {
		case map[string]any:
			if u, ok := n["url"].(string); ok {
				if g, _ := n["guid"].(string); g != "" {
					urlGUID[u] = g
				}
			}
			for _, val := range n {
				collectURLGUID(val)
			}
		case []any:
			for _, c := range n {
				collectURLGUID(c)
			}
		}
	}
	collectURLGUID(parsed["roots"])
	for _, u := range []string{"https://new1.example/", "https://new2.example/"} {
		if urlGUID[u] == "" {
			t.Fatalf("imported %s missing GUID", u)
		}
	}
	if urlGUID["https://new1.example/"] == urlGUID["https://new2.example/"] {
		t.Fatal("imported bookmarks share a GUID")
	}
}

// A standard external HTML file (no root marker) must still dedupe against an
// existing bar bookmark and must not create a second root copy.
func TestP108ExternalHTMLDedupesAgainstBar(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	ctx := context.Background()
	doc := map[string]any{
		"version": 1,
		"roots": map[string]any{
			"bookmark_bar": map[string]any{
				"type": "folder", "name": "Bookmarks bar", "id": "1",
				"children": []any{
					map[string]any{
						"type": "folder", "name": "工作", "id": "2",
						"children": []any{
							map[string]any{"type": "url", "name": "X", "url": "https://ext.example/", "id": "3"},
						},
					},
				},
			},
		},
	}
	p108SeedBookmarks(t, svc, sb.ID, doc)

	html := `<DL><p><DT><H3>工作</H3><DL><p><DT><A HREF="https://ext.example/">X</A></DL><p></DL><p>`
	rep, err := svc.ImportBookmarks(ctx, sb.ID, html)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Count != 1 {
		t.Fatalf("external duplicate should be skipped, count=%d", rep.Count)
	}
	byRoot, _ := p108WalkURLs(t, svc.bookmarkFile(sb.ID))
	if len(byRoot["other"]) != 0 {
		t.Fatalf("external HTML must not create an other-root copy: %v", byRoot["other"])
	}
	if !byRoot["bookmark_bar"]["工作|https://ext.example/"] {
		t.Fatalf("bar bookmark missing: %v", byRoot["bookmark_bar"])
	}
}

// Corrupt JSON must reject import and preserve the file byte-for-byte.
func TestP108CorruptJSONPreserved(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	file := svc.bookmarkFile(sb.ID)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	corrupt := []byte("{not-json")
	if err := os.WriteFile(file, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportBookmarks(context.Background(), sb.ID, `<DL><A HREF="https://x.example/"></A></DL>`); err == nil {
		t.Fatal("corrupt bookmark JSON must reject import")
	}
	after, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(corrupt) {
		t.Fatal("corrupt file was overwritten")
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
