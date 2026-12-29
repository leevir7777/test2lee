package sbx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type threeRootBookmark struct {
	Root   string
	Folder string
	URL    string
	GUID   string
}

func collectThreeRootBookmarks(t *testing.T, path string) map[string][]threeRootBookmark {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	roots, _ := doc["roots"].(map[string]any)
	out := map[string][]threeRootBookmark{}
	var walk func(node map[string]any, root, folder string)
	walk = func(node map[string]any, root, folder string) {
		nodeType := asString(node["type"])
		if nodeType == "url" {
			out[root] = append(out[root], threeRootBookmark{
				Root:   root,
				Folder: folder,
				URL:    asString(node["url"]),
				GUID:   asString(node["guid"]),
			})
			return
		}
		name := asString(node["name"])
		next := folder
		if nodeType == "folder" && name != "" && name != rootDisplayName(root) && !isChromeRootName(root, name) {
			if next != "" {
				next += "/"
			}
			next += name
		}
		children, _ := node["children"].([]any)
		for _, child := range children {
			if cm, ok := child.(map[string]any); ok {
				walk(cm, root, next)
			}
		}
	}
	for root, rv := range roots {
		if rm, ok := rv.(map[string]any); ok {
			walk(rm, root, "")
		}
	}
	return out
}

func rootDisplayName(root string) string {
	switch root {
	case "bookmark_bar":
		return "Bookmarks bar"
	case "other":
		return "Other bookmarks"
	case "synced":
		return "Mobile bookmarks"
	default:
		return root
	}
}

func isChromeRootName(root, name string) bool {
	switch root {
	case "bookmark_bar":
		return name == "Bookmarks bar" || name == "书签栏"
	case "other":
		return name == "Other bookmarks" || name == "其他书签"
	case "synced":
		return name == "Mobile bookmarks" || name == "移动设备书签" || name == "Synced"
	default:
		return false
	}
}

// All three real Chrome roots can contain the same multi-level folder path
// and same URL. Root routing, structured path, and per-node GUID must survive
// JSON export -> HTML export -> HTML import and repeated import.
func TestP108ThreeChromeRootsSamePathURLGUIDRoundTrip(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	ctx := context.Background()

	seedGUID := map[string]string{
		"bookmark_bar": "11111111-1111-4111-8111-111111111111",
		"other":        "22222222-2222-4222-8222-222222222222",
		"synced":       "33333333-3333-4333-8333-333333333333",
	}
	doc := map[string]any{"version": 1, "roots": map[string]any{}}
	for _, root := range []string{"bookmark_bar", "other", "synced"} {
		doc["roots"].(map[string]any)[root] = map[string]any{
			"type": "folder", "name": rootDisplayName(root), "id": root,
			"children": []any{
				map[string]any{
					"type": "folder", "name": "工作", "id": root + "-folder-1",
					"children": []any{
						map[string]any{
							"type": "folder", "name": "项目", "id": root + "-folder-2",
							"children": []any{
								map[string]any{
									"type": "url", "name": "同一条链接", "url": "https://same-three-roots.example/",
									"id": root + "-url", "guid": seedGUID[root],
								},
							},
						},
					},
				},
			},
		}
	}
	p108SeedBookmarks(t, svc, sb.ID, doc)

	// Export the seeded profile as app HTML and re-import it.
	html, _, err := svc.ExportBookmarks(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if html == "" {
		t.Fatal("exported HTML is empty")
	}
	imported, err := svc.ImportBookmarks(ctx, sb.ID, html)
	if err != nil {
		t.Fatal(err)
	}
	if imported.Count != 3 {
		t.Fatalf("export-import count=%d want 3", imported.Count)
	}

	got := collectThreeRootBookmarks(t, svc.bookmarkFile(sb.ID))
	for _, root := range []string{"bookmark_bar", "other", "synced"} {
		items := got[root]
		if len(items) != 1 {
			t.Fatalf("root %s items=%d want 1: %+v", root, len(items), items)
		}
		bm := items[0]
		if bm.Folder != "工作/项目" {
			t.Fatalf("root %s path=%q want 工作/项目", root, bm.Folder)
		}
		if bm.URL != "https://same-three-roots.example/" {
			t.Fatalf("root %s url=%q", root, bm.URL)
		}
		if bm.GUID != seedGUID[root] {
			t.Fatalf("root %s guid=%q want %q", root, bm.GUID, seedGUID[root])
		}
	}

	// Repeated HTML import must be idempotent and must not create duplicate
	// GUIDs or duplicate same-root path/URL nodes.
	second, err := svc.ImportBookmarks(ctx, sb.ID, html)
	if err != nil {
		t.Fatal(err)
	}
	if second.Count != 3 {
		t.Fatalf("idempotent reimport count=%d want 3", second.Count)
	}
	gotAfter := collectThreeRootBookmarks(t, svc.bookmarkFile(sb.ID))
	for root, items := range gotAfter {
		if len(items) != 1 {
			t.Fatalf("after reimport root %s items=%d want 1: %+v", root, len(items), items)
		}
	}

	// The ordinary structured list API must also expose all three roots and
	// keep their GUIDs.
	bookmarkReport, err := svc.GetBookmarks(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	list := bookmarkReport.Bookmarks
	seen := map[string]Bookmark{}
	for _, bm := range list {
		if bm.URL == "https://same-three-roots.example/" {
			seen[bm.Root] = bm
		}
	}
	for _, root := range []string{"bookmark_bar", "other", "synced"} {
		bm, ok := seen[root]
		if !ok {
			t.Fatalf("ListBookmarks missing root %s", root)
		}
		if bm.Root != root {
			t.Fatalf("list root id=%q want %q", bm.Root, root)
		}
		wantFolder := rootDisplayLabel(root) + "/工作/项目"
		if bm.Folder != wantFolder {
			t.Fatalf("list root %s folder=%q want %q", root, bm.Folder, wantFolder)
		}
		if bm.GUID != seedGUID[root] {
			t.Fatalf("list root %s guid=%q want %q", root, bm.GUID, seedGUID[root])
		}
	}

	// Ensure the exported artifact itself was written under the sandbox
	// bookmarks directory.
	files, err := filepath.Glob(filepath.Join(svc.bookmarkBackupDir(sb.ID), "bookmarks-*.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatalf("no exported HTML artifact under %s", svc.Paths.BrowserDir(sb.ID))
	}
}
