package sbx

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func bookmark40Write(t *testing.T, p Paths, sb *Sandbox) string {
	t.Helper()
	_, err := writeFingerprintWithGuard(p, sb, Ports{Debug: 24762, BrowserSocks: 37591}, &Engine{Brand: "Chromium", Version: "148.0.7778.215"}, nil, nil, KernelClash)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(browserProfileDir(p, sb.ID), "Default")
}
func bookmark40Read(t *testing.T, file string) []byte {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func bookmark40Shown(t *testing.T, dir string) bool {
	t.Helper()
	var v struct {
		Bar struct {
			Shown bool `json:"show_on_all_tabs"`
		} `json:"bookmark_bar"`
	}
	if err := json.Unmarshal(bookmark40Read(t, filepath.Join(dir, "Preferences")), &v); err != nil {
		t.Fatal(err)
	}
	return v.Bar.Shown
}
func TestInitialBookmarks40Isolated(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	a, b := NewSandbox("A"), NewSandbox("B")
	a.Locale = "zh_CN.UTF-8"
	b.Locale = "en_US.UTF-8"
	ad, bd := bookmark40Write(t, p, a), bookmark40Write(t, p, b)
	if ad == bd || !bookmark40Shown(t, ad) || !bookmark40Shown(t, bd) {
		t.Fatal("expected independent native bookmark bars on all tabs")
	}
	var previous string
	for _, dir := range []string{ad, bd} {
		root, list, err := parseChromeBookmarks(bookmark40Read(t, filepath.Join(dir, "Bookmarks")))
		if err != nil || len(list) != 3 {
			t.Fatal("missing starter bookmarks")
		}
		roots := root["roots"].(map[string]any)
		if len(roots) != 3 || roots["other"] == nil || roots["synced"] == nil {
			t.Fatal("missing Chromium roots")
		}
		for i, want := range []string{"https://ip.me/", "https://ipcheck.ing/", "https://claude.ai/"} {
			if list[i].URL != want || list[i].Root != "bookmark_bar" || list[i].GUID == "" || list[i].GUID == previous {
				t.Fatal("unexpected bookmark location or non-isolated id")
			}
		}
		previous = list[0].GUID
	}
	file := filepath.Join(ad, "Bookmarks")
	untouched := bookmark40Read(t, filepath.Join(bd, "Bookmarks"))
	cleared := []byte(`{"roots":{"bookmark_bar":{"type":"folder","children":[]}},"version":1}`)
	if err := os.WriteFile(file, cleared, 0600); err != nil {
		t.Fatal(err)
	}
	bookmark40Write(t, p, a)
	if !bytes.Equal(bookmark40Read(t, file), cleared) {
		t.Fatal("reinserted defaults after removal")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	bookmark40Write(t, p, a)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("recreated removed file")
	}
	if !bytes.Equal(bookmark40Read(t, filepath.Join(bd, "Bookmarks")), untouched) {
		t.Fatal("changed other sandbox")
	}
}
func TestInitialBookmarks40Existing(t *testing.T) {
	for _, tc := range []struct {
		file  string
		pref  string
		shown bool
	}{
		{"Bookmarks", `{"bookmark_bar":{"show_on_all_tabs":false,"extra":7}}`, false},
		{"Bookmarks", `{"bookmark_bar":{"show_on_all_tabs":true}}`, true},
		{"Bookmarks.bak", `{}`, false}, {"AccountBookmarks", `{}`, false},
		{"History", `{"bookmark_bar":{"show_on_all_tabs":false}}`, false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			p := Paths{Local: t.TempDir()}
			sb := NewSandbox("existing")
			dir := filepath.Join(browserProfileDir(p, sb.ID), "Default")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			original := []byte("test opaque fixture, intentionally not parsed")
			path := filepath.Join(dir, tc.file)
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "Preferences"), []byte(tc.pref), 0600); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				bookmark40Write(t, p, sb)
			}
			if !bytes.Equal(original, bookmark40Read(t, path)) || bookmark40Shown(t, dir) != tc.shown {
				t.Fatal("existing bookmarks or bar preference changed")
			}
			if tc.file != "Bookmarks" {
				if _, err := os.Stat(filepath.Join(dir, "Bookmarks")); !os.IsNotExist(err) {
					t.Fatal("unexpected bookmark file")
				}
			}
		})
	}
}
func TestInitialBookmarks40LegacyAndPreferences(t *testing.T) {
	dir := t.TempDir()
	downloads := filepath.Join(dir, "Downloads")
	for _, name := range []string{"legacy", "unfamiliar"} {
		t.Run(name, func(t *testing.T) {
			profile := filepath.Join(dir, name)
			dest := downloads
			if name == "unfamiliar" {
				dest = filepath.Join(dir, "different")
			}
			// Preferences written before this feature, with no native Bookmarks file.
			if err := ensureBrowserPreferences(profile, dest, "zh-CN,zh"); err != nil {
				t.Fatal(err)
			}
			def := filepath.Join(profile, "Default")
			path := filepath.Join(def, "Bookmarks")
			for i := 0; i < 2; i++ {
				if err := prepareBrowserPreferences(profile, downloads, "zh-CN,zh", true); err != nil {
					t.Fatal(err)
				}
			}
			if name == "unfamiliar" {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("populated an unrecognized profile")
				}
				return
			}
			_, list, err := parseChromeBookmarks(bookmark40Read(t, path))
			if err != nil || len(list) != 3 || list[0].Name != "IP.me · 出口 IP" {
				t.Fatal("legacy empty profile not initialized")
			}
			prefPath := filepath.Join(def, "Preferences")
			var root map[string]any
			if err = json.Unmarshal(bookmark40Read(t, prefPath), &root); err != nil {
				t.Fatal(err)
			}
			root["bookmark_bar"].(map[string]any)["show_on_all_tabs"] = false
			pref, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(prefPath, pref, 0600); err != nil {
				t.Fatal(err)
			}
			if err := prepareBrowserPreferences(profile, downloads, "en-US,en", true); err != nil {
				t.Fatal(err)
			}
			if bookmark40Shown(t, def) {
				t.Fatal("overrode user-hidden bar")
			}
		})
	}
}
func TestInitialBookmarks40NoReplacement(t *testing.T) {
	f := filepath.Join(t.TempDir(), "Bookmarks")
	if err := os.WriteFile(f, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := createInitialBookmarkFile(f, []byte("must not win")); err != nil {
		t.Fatal(err)
	}
	if string(bookmark40Read(t, f)) != "existing" {
		t.Fatal("existing file was replaced")
	}
}
func TestInitialBookmarks40Diagnostic(t *testing.T) {
	dir := t.TempDir()
	if err := ensureBrowserPreferences(dir, filepath.Join(t.TempDir(), "Downloads"), "en-US,en"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "Default", "Bookmarks")); !os.IsNotExist(err) {
		t.Fatal("temporary diagnostic profile should not get bookmarks")
	}
}
