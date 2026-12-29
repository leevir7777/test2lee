package claudeinject

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSignedDesktop24ColdAndReuse(t *testing.T) {
	root := t.TempDir()
	profile := filepath.Join(DefaultManagedDir(root), "user-data")
	if err := os.MkdirAll(profile, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(profile, "config.json")
	original := []byte("\ufeff" + `{"locale":"zh-Hans","window":{"width":980},"other":9223372036854775807}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if match, err := SignedDesktopLocaleMatches(root, "en-US"); err != nil || match {
		t.Fatal("Chinese preference mistaken for English")
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, original) {
		t.Fatal("checking a live window changed its settings")
	}
	for _, tc := range []struct{ lang, catalog string }{
		{"en-US", "en-US"}, {"en-GB", "en-US"}, {"ja-JP", "ja-JP"}, {"zh-TW", "zh-Hant"}, {"zh-CN", "zh-Hans"},
	} {
		if err := prepareSignedDesktopLocale(profile, tc.lang); err != nil {
			t.Fatal(err)
		}
		if match, err := SignedDesktopLocaleMatches(root, tc.lang); err != nil || !match {
			t.Fatal("cold launch and reuse disagree", tc.lang)
		}
		var cfg struct {
			Locale string
			Window struct{ Width int }
			Other  int64
		}
		now, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(now, &cfg) != nil || cfg.Locale != tc.catalog || cfg.Window.Width != 980 || cfg.Other != 9223372036854775807 {
			t.Fatal("cold launch did not preserve the old settings", tc.lang)
		}
	}
	// An arbitrary non-Lee profile, even with a valid config, cannot supply
	// the locale of a different sandbox.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "config.json"), original, 0600); err != nil {
		t.Fatal(err)
	}
	if match, err := SignedDesktopLocaleMatches(other, "zh-CN"); match || !os.IsNotExist(err) {
		t.Fatal("adopted another profile")
	}
}
