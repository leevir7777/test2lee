package sbx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestFaultInject0227BookmarkChromeThreeRootsFourLayersRoundTrip(t *testing.T) {
	raw := []byte(`{
  "version": 1,
  "roots": {
    "bookmark_bar": {
      "type": "folder", "name": "Bookmarks bar", "id": "1",
      "children": [
        {"type":"folder","name":"工作","id":"2","children":[
          {"type":"folder","name":"项目","id":"3","children":[
            {"type":"folder","name":"文档","id":"4","children":[
              {"type":"url","name":"A","url":"https://a.example/","id":"5"}
            ]}
          ]}
        ]}
      ]
    },
    "other": {
      "type":"folder","name":"Other bookmarks","id":"6","children":[
        {"type":"url","name":"B","url":"https://b.example/","id":"7"}
      ]
    },
    "synced": {
      "type":"folder","name":"Mobile bookmarks","id":"8","children":[
        {"type":"folder","name":"移动","id":"9","children":[
          {"type":"url","name":"C","url":"https://c.example/","id":"10"}
        ]}
      ]
    }
  }
}`)
	_, list, err := parseChromeBookmarks(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"https://a.example/": "书签栏/工作/项目/文档",
		"https://b.example/": "其他书签",
		"https://c.example/": "移动设备书签/移动",
	}
	if len(list) != len(want) {
		t.Fatalf("parsed %d bookmarks: %+v", len(list), list)
	}
	for _, bm := range list {
		if bm.Folder != want[bm.URL] {
			t.Fatalf("%s folder=%q want %q", bm.URL, bm.Folder, want[bm.URL])
		}
	}

	html := bookmarkHTML(list)
	parsed, err := ParseBookmarkHTML(html)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != len(want) {
		t.Fatalf("HTML parsed %d: %+v", len(parsed), parsed)
	}
	for _, bm := range parsed {
		if bm.Folder != want[bm.URL] {
			t.Fatalf("round trip %s folder=%q want %q", bm.URL, bm.Folder, want[bm.URL])
		}
	}
}

func TestFaultInject0227BookmarkSameURLInDifferentFoldersBothKept(t *testing.T) {
	content := `<!DOCTYPE NETSCAPE-Bookmark-file-1>
<TITLE>Bookmarks</TITLE>
<DL><p>
  <DT><H3>工作</H3>
  <DL><p><DT><A HREF="https://same.example/">Same</A></DL><p>
  <DT><H3>个人</H3>
  <DL><p><DT><A HREF="https://same.example/">Same</A></DL><p>
</DL><p>`
	list, err := ParseBookmarkHTML(content)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("same URL in two folders must remain, got %d: %+v", len(list), list)
	}
	folders := map[string]bool{}
	for _, bm := range list {
		if bm.URL != "https://same.example/" {
			t.Fatalf("unexpected URL %q", bm.URL)
		}
		folders[bm.Folder] = true
	}
	if !folders["工作"] || !folders["个人"] {
		t.Fatalf("folders=%v", folders)
	}
}

func TestFaultInject0227BookmarkImportUniqueIDsAndPreservesCorruptFile(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := newFeatureSandbox(t, svc, "")
	bookmarkDir := filepath.Dir(svc.bookmarkFile(sb.ID))
	if err := os.MkdirAll(bookmarkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existing := map[string]any{
		"version": 1,
		"roots": map[string]any{
			"bookmark_bar": map[string]any{
				"type": "folder", "name": "Bookmarks bar", "id": "1",
				"children": []any{
					map[string]any{"type": "url", "name": "StringID", "url": "https://old-string.example/", "id": "101"},
					map[string]any{"type": "url", "name": "FloatID", "url": "https://old-float.example/", "id": float64(102)},
					map[string]any{"type": "folder", "name": "Sub", "id": "103", "children": []any{
						map[string]any{"type": "url", "name": "FloatChild", "url": "https://old-float-child.example/", "id": float64(104)},
					}},
				},
			},
		},
	}
	raw, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file := svc.bookmarkFile(sb.ID)
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	importHTML := `<DL><p>
<DT><A HREF="https://new-one.example/">New One</A>
<DT><H3>新目录</H3><DL><p><DT><A HREF="https://new-two.example/">New Two</A></DL><p>
</DL><p>`
	rep, err := svc.ImportBookmarks(context.Background(), sb.ID, importHTML)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Count != 5 {
		t.Fatalf("report count=%d bookmarks=%+v", rep.Count, rep.Bookmarks)
	}
	written, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(written, &parsed); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch n := v.(type) {
		case map[string]any:
			if id, ok := n["id"]; ok {
				switch x := id.(type) {
				case string:
					ids[x] = true
				case float64:
					ids[jsonNumberString(x)] = true
				}
			}
			for _, v := range n {
				walk(v)
			}
		case []any:
			for _, c := range n {
				walk(c)
			}
		}
	}
	walk(parsed["roots"])
	for _, want := range []string{"101", "102", "103", "104"} {
		if !ids[want] {
			t.Fatalf("existing id %s missing from %v", want, ids)
		}
	}
	seenIDs := map[int]bool{}
	for id := range ids {
		n, err := strconv.Atoi(id)
		if err != nil {
			t.Fatalf("non-numeric bookmark id %q", id)
		}
		if seenIDs[n] {
			t.Fatalf("duplicate bookmark id %d", n)
		}
		seenIDs[n] = true
	}
	if len(ids) < 5 {
		t.Fatalf("expected existing IDs plus imports, got %v", ids)
	}
	newIDs := 0
	for n := range seenIDs {
		if n > 104 {
			newIDs++
		}
	}
	if newIDs < 2 {
		t.Fatalf("expected at least two new IDs >104, got %v", ids)
	}

	// Corrupt JSON must fail before replacing the file.
	corrupt := []byte("{not json")
	if err := os.WriteFile(file, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = svc.ImportBookmarks(context.Background(), sb.ID, importHTML)
	if err == nil {
		t.Fatal("corrupt existing bookmark JSON must reject import")
	}
	after, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(corrupt) {
		t.Fatal("corrupt bookmark file was overwritten")
	}
	get, err := svc.GetBookmarks(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The corrupt live file is preserved; the successful earlier import left
	// a backup, and GetBookmarks reports that recoverable state.
	if get.Count != 3 || !strings.Contains(get.Message, "无法解析") {
		t.Fatalf("GetBookmarks should preserve corrupt file and expose backup: %+v", get)
	}
	for _, url := range []string{"https://old-string.example/", "https://old-float.example/", "https://old-float-child.example/"} {
		found := false
		for _, bm := range get.Bookmarks {
			if bm.URL == url {
				found = true
			}
		}
		if !found {
			t.Fatalf("backup did not preserve %s", url)
		}
	}
}

func jsonNumberString(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}
