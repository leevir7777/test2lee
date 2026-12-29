package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestGuardToolbar41Once(t *testing.T) {
	id, err := guardToolbarID()
	if err != nil || len(id) != 32 || strings.Trim(id, "abcdefghijklmnop") != "" {
		t.Fatalf("invalid embedded guard ID %q (%v)", id, err)
	}
	const other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, tt := range []struct {
		name, extensionJSON  string
		managed, legacy, add bool
	}{
		{"new", "", true, false, true},
		{"diagnostic", "", false, false, false},
		{"unknown", `{"settings":{"other":{"ok":true}}}`, true, false, false},
		{"prior-lee", `{"settings":{"other":{"ok":true}}}`, true, true, true},
		{"had-pins", `{"pinned_extensions":["` + other + `"],"other":42}`, true, true, false},
		{"already-pinned", `{"pinned_extensions":["` + id + `","` + other + `"]}`, true, true, false},
		{"explicit-empty", `{"pinned_extensions":[]}`, true, true, false},
		{"explicit-null", `{"pinned_extensions":null}`, true, true, false},
		{"toolbar", `{"toolbar":[]}`, true, true, false},
		{"legacy-order", `{"toolbar_order":["` + other + `"]}`, true, true, false},
		{"legacy-size", `{"toolbar_size":0}`, true, true, false},
		{"unknown-type", `"custom"`, true, true, false},
		{"null", `null`, true, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := t.TempDir()
			profile, dl := filepath.Join(base, "profile"), filepath.Join(base, "Downloads")
			dir := filepath.Join(profile, "Default")
			prefs := filepath.Join(dir, "Preferences")
			marker := filepath.Join(dir, guardToolbarMarker)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			read := func() map[string]any {
				t.Helper()
				var root map[string]any
				must(json.Unmarshal(bookmark40Read(t, prefs), &root))
				return root
			}
			write := func(root map[string]any) {
				t.Helper()
				b, err := json.Marshal(root)
				must(err)
				must(os.WriteFile(prefs, b, 0600))
			}
			var want any
			if tt.extensionJSON != "" {
				must(os.MkdirAll(dir, 0700))
				must(json.Unmarshal([]byte(tt.extensionJSON), &want))
				prev := map[string]any{"extensions": want}
				if tt.legacy {
					prev["download"] = map[string]any{"default_directory": dl}
					must(os.WriteFile(filepath.Join(dir, ".lee-bookmarks-v1"), []byte("1\n"), 0600))
				}
				write(prev)
			}
			if tt.add {
				if want == nil {
					want = map[string]any{}
				}
				want.(map[string]any)["pinned_extensions"] = []any{id}
			}
			for i := 0; i < 2; i++ {
				must(prepareBrowserPreferences(profile, dl, "en-US,en", tt.managed))
				got, set := read()["extensions"]
				if !reflect.DeepEqual(got, want) || set != (tt.extensionJSON != "" || tt.add) {
					t.Fatalf("attempt %d: extensions=%v, want %v", i+1, got, want)
				}
			}
			if _, err := os.Stat(marker); tt.managed && err != nil || !tt.managed && !os.IsNotExist(err) {
				t.Fatalf("marker unexpected: %v", err)
			}
			if tt.managed {
				root := read()
				delete(root, "extensions") // Chromium may omit a default value after an unpin.
				write(root)
				must(prepareBrowserPreferences(profile, dl, "en-GB,en", true))
				if _, set := read()["extensions"]; set {
					t.Fatal("restored a removed pin")
				}
			}
		})
	}
}
