package sbx

import "testing"

func TestBookmarkHTMLRoundTripNestedFolders(t *testing.T) {
	list := []Bookmark{
		{Name: "A1", URL: "https://a.example/", Folder: "工作/文档"},
		{Name: "A2", URL: "https://b.example/", Folder: "工作/文档"},
		{Name: "B1", URL: "https://c.example/", Folder: "工作/工具"},
		{Name: "Root", URL: "https://d.example/", Folder: ""},
	}
	out, err := ParseBookmarkHTML(bookmarkHTML(list))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(out) != len(list) {
		t.Fatalf("want %d bookmarks, got %d: %+v", len(list), len(out), out)
	}
	got := map[string]string{}
	for _, b := range out {
		got[b.URL] = b.Folder
	}
	want := map[string]string{
		"https://a.example/": "工作/文档",
		"https://b.example/": "工作/文档",
		"https://c.example/": "工作/工具",
		"https://d.example/": "",
	}
	for u, folder := range want {
		if got[u] != folder {
			t.Errorf("url %s: folder = %q, want %q", u, got[u], folder)
		}
	}
}
