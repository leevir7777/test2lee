package sbx

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrowserIntegrity28Switches(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "fingerprint-profile")
	ports := Ports{BrowserSocks: 35235, Debug: 9222}
	want := expectedBrowserLaunch(&Sandbox{Locale: "en_US.UTF-8", Timezone: "America/New_York", FingerprintSeed: rc7WantSeed}, profile, ports)
	flags := buildFingerprintArgs(dir, profile, ports.Debug, want.ProxyURL, want.Seed, &Engine{}, want.Lang, want.AcceptLang, want.Timezone)
	if _, _, err := prepareBrowserLaunch(flags, ports, dir); err != nil {
		t.Fatal(err)
	}
	line := func(args []string) string {
		return "chrome.exe \"" + strings.Join(args, "\" \"") + "\""
	}
	if err := browserReuseError(line(flags), want); err != nil {
		t.Fatal(err)
	}
	for name, conflict := range map[string]string{
		"tcp":                 "--remote-debugging-port=0",
		"foreign-endpoint":    "/REMOTE-DEBUGGING-ADDRESS=0.0.0.0",
		"pipe-format":         "--remote-debugging-pipe=cbor",
		"ambiguous-proxy":     "--proxy-server=direct://",
		"ambiguous-accept":    "--ACCEPT-LANG=zh-CN",
		"pac-auto":            "--proxy-auto-detect",
		"disabled-extensions": "--disable-extensions",
		"wrong-extension":     "--load-extension=unrelated",
		"udp":                 "--enable-quic",
		"direct-sockets":      "--enable-features=DirectSockets",
		"profile":             "--profile-directory=Other",
	} {
		t.Run(name, func(t *testing.T) {
			args := append([]string{conflict}, flags...)
			if _, _, err := prepareBrowserLaunch(args, ports, dir); err == nil {
				t.Error("cold launch accepted conflicting switch")
			}
			if browserReuseError(line(args), want) == nil {
				t.Error("reuse accepted conflicting switch")
			}
		})
	}
	if _, _, err := prepareBrowserLaunch(append(flags, "--remote-debugging-io-pipes=3,4"), ports, dir); err == nil {
		t.Fatal("caller supplied handles accepted")
	}
	for _, prefix := range []string{"--remote-debugging-pipe", "--load-extension=", "--disable-extensions-except=", "--disable-quic", "--disable-non-proxied-udp", "--force-webrtc-ip-handling-policy="} {
		var partial []string
		for _, f := range flags {
			if !strings.HasPrefix(f, prefix) {
				partial = append(partial, f)
			}
		}
		if _, _, err := prepareBrowserLaunch(partial, ports, dir); err == nil {
			t.Errorf("cold launch accepted missing %s", prefix)
		}
	}
}

func TestBrowserIntegrity28EngineAmbiguity(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	const version = "148.0.100.12"
	for _, pkg := range []string{"Lee-Chromium", "Legacy"} {
		dir := filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium", version, pkg)
		r34must(t, os.MkdirAll(dir, 0700))
		r34must(t, os.WriteFile(filepath.Join(dir, "chrome.exe"), []byte("offline-fixture"), 0600))
	}
	if _, err := FindEngine(p); err == nil {
		t.Fatal("selected one of two programs with indistinguishable provider and version")
	}
	dir := filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium", version, "Legacy")
	r34must(t, os.WriteFile(filepath.Join(dir, "chrome.exe.codesandbox-launcher.json"), []byte("{}"), 0600))
	engine, err := FindEngine(p)
	if err != nil || filepath.Base(filepath.Dir(engine.Exe)) != "Lee-Chromium" {
		t.Fatal("did not exclude external launcher")
	}
}

func TestBrowserIntegrity28ExtensionRefreshPreservesSites(t *testing.T) {
	dir := t.TempDir()
	site := filepath.Join(dir, "fingerprint-profile", "Default", "Service Worker", "CacheStorage", "site")
	r34must(t, os.MkdirAll(filepath.Dir(site), 0700))
	r34must(t, os.WriteFile(site, []byte("offline-fixture"), 0600))
	r34must(t, os.WriteFile(filepath.Join(dir, extensionStampFile), []byte("previous"), 0600))
	r34must(t, InstallExtensions(dir))
	if data, err := os.ReadFile(site); err != nil || string(data) != "offline-fixture" {
		t.Fatal("refreshing Lee extensions removed unrelated site storage")
	}
	for _, name := range []string{"fingerprint-guard-extension", "claude-session-login-extension"} {
		root := filepath.Join(dir, name)
		data, err := os.ReadFile(filepath.Join(root, "manifest.json"))
		r34must(t, err)
		var m struct {
			Background struct {
				Worker string `json:"service_worker"`
			}
		}
		r34must(t, json.Unmarshal(data, &m))
		if !strings.HasPrefix(m.Background.Worker, "lee-worker-") {
			t.Fatal("worker was not versioned")
		}
		if _, err := os.Stat(filepath.Join(root, m.Background.Worker)); err != nil {
			t.Fatal("versioned worker missing from extension")
		}
	}
}

func TestBrowserIntegrity28ProfileCAS(t *testing.T) {
	for _, scenario := range []string{"concurrent-rename", "new-route", "new-language", "new-kernel", "recreated"} {
		t.Run(scenario, func(t *testing.T) {
			s := rc7TestService(t)
			sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
			sb.Locale, sb.FingerprintSeed = "en_US.UTF-8", rc7WantSeed
			r34must(t, s.Store.SaveSandbox(sb))
			route, ok := s.liveRoute(t.Context(), sb)
			if !ok {
				t.Fatal("no test route")
			}
			sb.BrowserProfileJSON = `{"fixture":true}`
			switch scenario {
			case "concurrent-rename":
				_, err := s.Store.db.Exec("UPDATE sandboxes SET name='preserved' WHERE id=?", sb.ID)
				r34must(t, err)
			case "new-route":
				r34must(t, s.Store.SetSetting(lineRevKey(sb.ID), "99"))
			case "new-language":
				_, err := s.Store.db.Exec("UPDATE sandboxes SET locale='ja_JP.UTF-8' WHERE id=?", sb.ID)
				r34must(t, err)
			case "new-kernel":
				r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
			case "recreated":
				_, err := s.Store.db.Exec("UPDATE sandboxes SET created_at='changed' WHERE id=?", sb.ID)
				r34must(t, err)
			}
			err := s.Store.saveLaunchProfile(t.Context(), sb, route)
			box, readErr := s.Store.GetSandbox(sb.ID)
			r34must(t, readErr)
			if scenario == "concurrent-rename" {
				if err != nil || box.Name != "preserved" || box.BrowserProfileJSON != sb.BrowserProfileJSON {
					t.Fatal("unrelated settings overwritten")
				}
				return
			}
			if !errors.Is(err, errBrowserSettingsChanged) || box.BrowserProfileJSON == sb.BrowserProfileJSON {
				t.Fatal("stale profile accepted")
			}
			if !errors.Is(s.confirmBrowserRoute(t.Context(), sb, Ports{BrowserSocks: 8111}, route), errBrowserSettingsChanged) {
				t.Fatal("a changed route or profile remained launchable")
			}
		})
	}
}
