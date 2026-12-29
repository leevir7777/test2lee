//go:build windows

package sbx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGuardToolbar41Native(t *testing.T) {
	if os.Getenv("LEE_QA_TOOLBAR41") != "1" {
		t.Skip("isolated toolbar check requires explicit opt-in")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") || browserBinary(engine.Exe) == "" {
		t.Fatal("independent Lee Chromium required")
	}
	r34must(t, checkBrowserLaunchEngine(engine))
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer proxy.Close()
	p := Paths{Local: t.TempDir()}
	guard, err := guardToolbarID()
	r34must(t, err)
	if len(guard) != 32 {
		t.Fatal("invalid guard manifest key")
	}
	for _, name := range []string{"fresh", "legacy", "explicit-unpinned", "after-unpin"} {
		t.Run(name, func(t *testing.T) {
			sb := NewSandbox("fixture")
			dir := p.BrowserDir(sb.ID)
			profile := browserProfileDir(p, sb.ID)
			def := filepath.Join(profile, "Default")
			prefs := filepath.Join(def, "Preferences")
			pin := name == "fresh" || name == "legacy"
			if name != "fresh" {
				if name == "after-unpin" {
					bookmark40Write(t, p, sb)
				} else {
					r34must(t, ensureBrowserPreferences(profile, filepath.Join(dir, "Downloads"), "en-US,en"))
					r34must(t, os.WriteFile(filepath.Join(def, ".lee-bookmarks-v1"), []byte("1\n"), 0600))
				}
				if !pin {
					var root map[string]any
					r34must(t, json.Unmarshal(bookmark40Read(t, prefs), &root))
					if name == "after-unpin" {
						delete(root, "extensions")
					} else {
						root["extensions"] = map[string]any{"pinned_extensions": []string{}}
					}
					raw, err := json.Marshal(root)
					r34must(t, err)
					r34must(t, os.WriteFile(prefs, raw, 0600))
				}
			}
			bookmark40Write(t, p, sb)
			lang, accept := browserLanguage(sb.Locale)
			args := []string{"--headless=new", "--disable-gpu"}
			for _, arg := range buildFingerprintArgs(dir, profile, 0, proxy.URL, sb.FingerprintSeed, engine, lang, accept, "Asia/Shanghai") {
				if strings.HasPrefix(arg, "--") && arg != "--new-window" {
					args = append(args, arg)
				}
			}
			b := startTempLeeBrowser(t, engine, dir, profile, args, "about:blank")
			defer b.close()
			ws, err := browserWSURL(b.ports.Debug)
			r34must(t, err)
			cl, err := dialTZCDP(ws, "", "", "")
			r34must(t, err)
			defer cl.close()
			prefix := "chrome-extension://" + guard + "/"
			found := false
			for end := time.Now().Add(7 * time.Second); !found && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
				var list struct{ TargetInfos []struct{ Type, URL string } }
				r34must(t, json.Unmarshal(cl.send("Target.getTargets", nil), &list))
				for _, target := range list.TargetInfos {
					if target.Type == "service_worker" && strings.HasPrefix(target.URL, prefix+"lee-worker-") {
						found = true
					}
				}
			}
			if !found {
				t.Fatal("guard key does not match live worker")
			}
			popup := prefix + "popup.html"
			if cl.send("Target.createTarget", map[string]any{"url": popup}) == nil {
				t.Fatal("test popup")
			}
			var value string
			for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
				var tabs []tempLeePage
				b.call(t, http.MethodGet, "list", &tabs)
				for _, tab := range tabs {
					if tab.URL == popup {
						b.readPage(t, popup, `(()=>{if(document.readyState!=='complete'||!document.getElementById("recheck-btn"))return "pending";if(!chrome.action?.getUserSettings)return "unsupported";if(!window.check41){window.check41="pending";chrome.action.getUserSettings().then(x=>window.check41=String(x.isOnToolbar)).catch(()=>window.check41="error")}return window.check41})()`, &value)
					}
				}
				if value != "" && value != "pending" && value != "unsupported" {
					break
				}
			}
			t.Logf("Engine=%s declared guard ID matches live worker, chrome.action.getUserSettings().isOnToolbar=%s", engine.Version, value)
			if pin && value != "true" || !pin && value != "false" {
				t.Error("native toolbar state does not match expected preference")
			}
		})
	}
}
