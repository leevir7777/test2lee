package claudeinject

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Pure argument construction. No installation, profile, or network required.
func TestSignedDesktopWebRTC36(t *testing.T) {
	const dir = `C:\Lee Test\独立资料\user-data`
	const addr = "socks5://127.0.0.1:41123"
	for _, tc := range []struct{ language, accept string }{
		{"en-US", "en-US,en"}, {"zh-CN", "zh-CN,zh"}, {"ja-JP", "ja-JP,ja"}, {"en", "en"},
	} {
		args := signedDesktopArgs(dir, addr, tc.language)
		want := []string{"--user-data-dir=" + dir, "--proxy-server=" + addr, "--disable-quic",
			"--webrtc-ip-handling-policy=disable_non_proxied_udp",
			"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
			"--lang=" + tc.language, "--accept-lang=" + tc.accept}
		if !slices.Equal(args, want) {
			t.Fatalf("unexpected signed Desktop switches for %s", tc.language)
		}
	}
}

// This optional check uses the installed, signed program and its real
// translation catalogs. Build the command without starting any process.
func TestSignedDesktopLocaleInstalledCommand(t *testing.T) {
	if os.Getenv("LEE_SIGNED_LOCALE_CHECK") != "1" {
		t.Skip("requires a supported Claude Desktop installation")
	}
	install, err := Locate()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(install.ResourcesDir, "app.asar"))
	if err != nil {
		t.Fatal(err)
	}
	header, _, err := parseASAR(data)
	if err != nil {
		t.Fatal(err)
	}
	resources := header.Files["resources"]
	if resources == nil || resources.Files["i18n"] == nil {
		t.Fatal("Desktop catalogs not found")
	}
	catalogs := resources.Files["i18n"].Files
	t.Setenv("LANG", "zh_CN.UTF-8")
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANGUAGE", "zh_CN:zh")
	t.Setenv("CS_WORKER_GRANT", "synthetic")
	profile := filepath.Join(DefaultManagedDir(t.TempDir()), "user-data")
	for _, tc := range []struct{ lang, accept, locale, language, ui string }{
		{"en-US", "en-US,en", "en_US.UTF-8", "en_US:en", "en-US"},
		{"zh-CN", "zh-CN,zh", "zh_CN.UTF-8", "zh_CN:zh", "zh-Hans"},
		{"en-GB", "en-GB,en", "en_GB.UTF-8", "en_GB:en", "en-US"},
		{"ja-JP", "ja-JP,ja", "ja_JP.UTF-8", "ja_JP:ja", "ja-JP"},
		{"en-US", "en-US,en", "C.UTF-8", "C", "en-US"},
	} {
		cmd, err := SignedDesktopCommand(install, profile, 41123, tc.lang,
			DesktopLocaleSettings{Lang: tc.locale, LCAll: tc.locale, Language: tc.language, TZ: "Etc/UTC"})
		if err != nil {
			t.Fatal(err)
		}
		for _, arg := range []string{"--lang=" + tc.lang, "--accept-lang=" + tc.accept, "--user-data-dir=" + profile, "--proxy-server=socks5://127.0.0.1:41123",
			"--webrtc-ip-handling-policy=disable_non_proxied_udp", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"} {
			if !slices.Contains(cmd.Args, arg) {
				t.Fatalf("missing option %s", arg)
			}
		}
		for _, env := range []string{"LANG=" + tc.locale, "LC_ALL=" + tc.locale, "LANGUAGE=" + tc.language, "TZ=Etc/UTC", "APPDATA=" + filepath.Join(profile, "roaming"), "LOCALAPPDATA=" + filepath.Join(profile, "local")} {
			if !slices.Contains(cmd.Env, env) {
				t.Fatalf("missing %s", env)
			}
		}
		if slices.Contains(cmd.Env, "CS_WORKER_GRANT=synthetic") {
			t.Fatal("unexpected worker credential")
		}
		cfg, err := os.ReadFile(filepath.Join(profile, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		var result struct{ Locale string }
		if err := json.Unmarshal(cfg, &result); err != nil || result.Locale != tc.ui || catalogs[tc.ui+".json"] == nil {
			t.Fatalf("no matching catalog for %s", tc.locale)
		}
		t.Logf("signed Desktop locale=%s Chromium=%s UI=%s verified catalog and command only", tc.locale, tc.lang, result.Locale)
	}
}

func TestSignedDesktopManagedLocale(t *testing.T) {
	root := t.TempDir()
	profile := filepath.Join(DefaultManagedDir(root), "user-data")
	if err := os.MkdirAll(profile, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(profile, "config.json")
	old := "\ufeff" + `{"locale":"zh-Hans","other":{"v":9223372036854775807,"text":"保留"}}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ tag, catalog string }{
		{"en-US", "en-US"}, {"en-GB", "en-US"}, {"ja-JP", "ja-JP"},
		{"zh-TW", "zh-Hant"}, {"zh-CN", "zh-Hans"}, {"en-US", "en-US"},
	} {
		if err := prepareSignedDesktopLocale(profile, tc.tag); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Locale string
			Other  struct {
				V    int64
				Text string
			}
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.Locale != tc.catalog || cfg.Other.V != 9223372036854775807 || cfg.Other.Text != "保留" {
			t.Fatalf("after %s: %+v", tc.tag, cfg)
		}
	}
	second := filepath.Join(DefaultManagedDir(t.TempDir()), "user-data")
	if err := prepareSignedDesktopLocale(second, "ja-JP"); err != nil {
		t.Fatal(err)
	}
	check, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(check, []byte(`"en-US"`)) {
		t.Fatal("another sandbox's launch affected the first profile")
	}
}

func TestSignedDesktopLocalePreservesInvalidOrForeignProfiles(t *testing.T) {
	root := t.TempDir()
	managed := filepath.Join(DefaultManagedDir(root), "user-data")
	for _, tc := range []struct{ dir, content string }{
		{managed, "null"}, {managed, "[]"}, {managed, "{"}, {managed, ""},
		{filepath.Join(root, "Roaming", "Claude"), `{"locale":"zh-Hans"}`},
	} {
		if err := os.MkdirAll(tc.dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(tc.dir, "config.json")
		if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := prepareSignedDesktopLocale(tc.dir, "en-US"); err == nil {
			t.Fatal("accepted invalid or foreign profile")
		}
		check, err := os.ReadFile(path)
		if err != nil || string(check) != tc.content {
			t.Fatal("original contents were changed")
		}
	}
}
