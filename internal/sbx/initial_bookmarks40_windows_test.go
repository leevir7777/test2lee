//go:build windows

package sbx

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Use only the native manager of our two throwaway profiles. No default
// bookmark is followed, and the local-only proxy rejects every network URL.
func TestInitialBookmarks40NativeWindows(t *testing.T) {
	if os.Getenv("LEE_QA_BOOKMARKS40") != "1" {
		t.Skip("opt in to isolated Lee Chromium")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") || browserBinary(engine.Exe) == "" {
		t.Fatal("independent Lee Chromium required")
	}
	r34must(t, checkBrowserLaunchEngine(engine))
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer proxy.Close()
	p := Paths{Local: t.TempDir()}
	a, b := NewSandbox("one"), NewSandbox("two")
	a.Locale = "en_US.UTF-8"
	b.Locale = "zh_CN.UTF-8"
	run := func(sb *Sandbox, step string, want int) {
		t.Helper()
		dir := p.BrowserDir(sb.ID)
		def := bookmark40Write(t, p, sb)
		profile := filepath.Dir(def)
		if !bookmark40Shown(t, def) {
			t.Fatal("native bar setting absent")
		}
		lang, accept := browserLanguage(sb.Locale)
		args := []string{"--headless=new", "--disable-gpu"}
		for _, arg := range buildFingerprintArgs(dir, profile, 0, proxy.URL, sb.FingerprintSeed, engine, lang, accept, "Asia/Shanghai") {
			if strings.HasPrefix(arg, "--") && arg != "--new-window" {
				args = append(args, arg)
			}
		}
		const base = "chrome://bookmarks/"
		browser := startTempLeeBrowser(t, engine, dir, profile, args, "about:blank")
		defer browser.close()
		browser.newPage(t, base)
		var result string
		var target string
		for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(80 * time.Millisecond) {
			var open []tempLeePage
			browser.call(t, http.MethodGet, "list", &open)
			for _, page := range open {
				if strings.HasPrefix(page.URL, base) {
					target = page.URL
					break
				}
			}
			if target == "" {
				continue
			}
			browser.readPage(t, target, `(()=>{if (document.readyState!=='complete'||!document.querySelector("bookmarks-app"))return "loading"; if (!chrome.bookmarks?.getTree) return "noapi";
    if (!window.test40) {
      window.test40="pending";
      chrome.bookmarks.getTree(t=>{
        const a=t[0].children[0].children;
        const expected=['https://ip.me/','https://ipcheck.ing/','https://claude.ai/'];
        window.test40=a.every((x,i)=>x.url===expected[i]&&x.title)?String(a.length):"unexpected";
      });
    }
    return window.test40;
   })()`, &result)
			if result == "loading" || result == "pending" || result == "" {
				continue
			}
			if result != strconv.Itoa(want) {
				t.Fatalf("%s native manager result %s", step, result)
			}
			t.Logf("%s real Chromium %s identified %d expected browser-native bar entries; bar preference enabled", step, engine.Version, want)
			if step == "first" {
				// The validated set is synthetic and local to t.TempDir().
				var started bool
				browser.readPage(t, target, `(()=>{chrome.bookmarks.getTree(t=>chrome.bookmarks.remove(t[0].children[0].children[2].id,()=>window.removed40=true));return true})()`, &started)
				if !started {
					t.Fatal("fixture edit did not start")
				}
				for until := time.Now().Add(3 * time.Second); time.Now().Before(until); time.Sleep(60 * time.Millisecond) {
					var done bool
					browser.readPage(t, target, `Boolean(window.removed40)`, &done)
					if done {
						return
					}
				}
				t.Fatal("fixture edit failed")
			}
			return
		}
		t.Fatalf("native manager timeout, last state %q", result)
	}
	run(a, "first", 3)
	run(b, "second", 3)
	run(a, "reopened", 2)
}
