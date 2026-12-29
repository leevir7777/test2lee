package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Opt-in real-engine check. The local HTTP proxy serves the probe itself and
// never forwards requests. Each pass reuses only this test's temporary profile.
func TestLeeBrowserLanguage17(t *testing.T) {
	if os.Getenv("LEE_TEST_BROWSER_LANGUAGE") != "1" {
		t.Skip("set LEE_TEST_BROWSER_LANGUAGE=1 to exercise installed Lee Chromium")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") || browserBinary(engine.Exe) == "" {
		t.Fatal("only the independent Lee-Chromium binary is permitted")
	}
	t.Logf("engine=Lee-Chromium %s", engine.Version)
	const probeURL = "http://lee-language.invalid/locale"
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.String() != probeURL {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		header, _ := json.Marshal(r.Header.Get("Accept-Language"))
		fmt.Fprintf(w, `<!doctype html><body><script>
document.body.textContent=JSON.stringify({
  language:navigator.language, languages:navigator.languages,
  locale:Intl.DateTimeFormat().resolvedOptions().locale,
  guard:globalThis.__LEE_FP__?.language || "", header:%s
})
</script>`, header)
	}))
	defer proxy.Close()
	for _, mode := range []string{"native", "extensions"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			profile := filepath.Join(dir, "fingerprint-profile")
			if mode == "extensions" {
				if err := InstallExtensions(dir); err != nil {
					t.Fatal(err)
				}
			}
			const seed = "1210456"
			for _, tc := range []struct{ setting, tag, languages, title string }{
				{"zh_CN.UTF-8", "zh-CN", "zh-CN,zh", "新标签页"},
				{"en_US.UTF-8", "en-US", "en-US,en", "New Tab"},
				{"ja-JP", "ja-JP", "ja-JP,ja", "新しいタブ"},
				{"en-US", "en-US", "en-US,en", "New Tab"},
			} {
				sb := NewSandbox("locale-probe")
				if _, err := applySettingsPatch(sb, SettingsPatch{Locale: &tc.setting}); err != nil {
					t.Fatal(err)
				}
				tag, accept := browserLanguage(sb.Locale)
				if err := ensureBrowserPreferences(profile, filepath.Join(dir, "Downloads"), accept); err != nil {
					t.Fatal(err)
				}
				if mode == "extensions" {
					cfg := guardRuntimeConfigFor(seed, sb.Locale, sb.Timezone, fingerprintDeviceForSeed(seed))
					if err := writeGuardRuntimeConfig(filepath.Join(dir, "fingerprint-guard-extension"), cfg); err != nil {
						t.Fatal(err)
					}
				}
				args := []string{"--headless=new", "--disable-gpu"}
				for _, arg := range buildFingerprintArgs(dir, profile, 0, proxy.URL, seed, engine, tag, accept, sb.Timezone) {
					if !strings.HasPrefix(arg, "--") || arg == "--new-window" {
						continue
					}
					if mode == "native" && (strings.HasPrefix(arg, "--load-extension=") || strings.HasPrefix(arg, "--disable-extensions-except=")) {
						continue
					}
					args = append(args, arg)
				}
				dumpDOM := func(page string) string {
					t.Helper()
					ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
					defer cancel()
					dumpArgs := []string{"--dump-dom"}
					for _, arg := range args {
						if !strings.HasPrefix(arg, "--remote-debugging-") {
							dumpArgs = append(dumpArgs, arg)
						}
					}
					cmd := exec.CommandContext(ctx, engine.Exe, append(dumpArgs, page)...)
					cmd.Dir, cmd.WaitDelay = dir, 2*time.Second
					out, err := cmd.Output()
					if err != nil {
						t.Fatalf("%s: headless %s failed: %v", tag, page, err)
					}
					return string(out)
				}
				// With the guard enabled, exercise the production CDP path before
				// navigation. The fixture samples Intl once, in its first script.
				// Close this instance before inspecting the same test profile again.
				probeDOM := func() string {
					t.Helper()
					if mode == "native" {
						return dumpDOM(probeURL)
					}
					browser := startTempLeeBrowser(t, engine, dir, profile, args, "about:blank")
					defer browser.close()
					if err := ApplyBrowserOverrides(browser.ports, sb.Timezone, tag); err != nil {
						t.Fatalf("%s: applying browser overrides failed: %v", tag, err)
					}
					browser.newPage(t, probeURL)
					// The target URL can change before navigation commits. The
					// preceding empty about:blank document is also "complete".
					readDOM := fmt.Sprintf("location.href === %q && document.readyState === 'complete' && document.body?.textContent ? document.documentElement.outerHTML : ''", probeURL)
					for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(80 * time.Millisecond) {
						var dom string
						browser.readPage(t, probeURL, readDOM, &dom)
						if dom != "" {
							return dom
						}
					}
					t.Fatalf("%s: local locale probe did not load", tag)
					return ""
				}
				out := probeDOM()
				_, body, found := strings.Cut(out, "<body>")
				data, _, closed := strings.Cut(body, "</body>")
				var actual struct {
					Language, Locale, Guard, Header string
					Languages                       []string
				}
				if !found || !closed || json.Unmarshal([]byte(html.UnescapeString(data)), &actual) != nil {
					t.Fatalf("%s: no locale result from local proxy (%d bytes)", tag, len(out))
				}
				var saved struct{ Intl map[string]any }
				raw, err := os.ReadFile(filepath.Join(profile, "Default", "Preferences"))
				if err != nil || json.Unmarshal(raw, &saved) != nil {
					t.Fatalf("%s: unreadable browser preferences: %v", tag, err)
				}
				primary, _, _ := strings.Cut(actual.Header, ",")
				t.Logf("input=%s navigator.language=%s navigator.languages=%v Intl=%s Accept-Language=%s guard=%q saved=%s / %s", tc.setting, actual.Language, actual.Languages, actual.Locale, actual.Header, actual.Guard, saved.Intl["accept_languages"], saved.Intl["selected_languages"])
				if actual.Language != tc.tag || strings.Join(actual.Languages, ",") != tc.languages || primary != tc.tag ||
					saved.Intl["accept_languages"] != tc.languages || saved.Intl["selected_languages"] != tc.languages ||
					(mode == "extensions" && (actual.Guard != tc.tag || actual.Locale != tc.tag)) {
					t.Errorf("language did not follow %s", tc.setting)
				}
				if mode == "extensions" {
					// Use Chromium's own localized New Tab page. Headless mode
					// restricts navigation to privileged pages such as Settings.
					page := dumpDOM("chrome://newtab/")
					_, tail, ok := strings.Cut(page, "<title>")
					title, _, end := strings.Cut(tail, "</title>")
					if !ok || !end {
						t.Fatalf("no built-in new tab title (%d bytes)", len(page))
					}
					t.Logf("input=%s chrome://newtab/ title=%q", tc.setting, title)
					if title != tc.title {
						t.Errorf("new tab title=%q, expected %q", title, tc.title)
					}
				}
			}
		})
	}
}
