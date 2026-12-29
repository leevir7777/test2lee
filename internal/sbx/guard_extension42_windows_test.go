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

func TestGuardExtension42Native(t *testing.T) {
	if os.Getenv("LEE_QA_EXTENSION42") != "1" {
		t.Skip("local guard fixture requires explicit opt-in")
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
	sb := NewSandbox("fixture")
	dir := p.BrowserDir(sb.ID)
	profile := browserProfileDir(p, sb.ID)
	bookmark40Write(t, p, sb)
	ext := guardExtensionDir(dir)
	// Only change the two endpoint literals in the temporary installed copy.
	// Both targets are now text files in the test extension. All network
	// traffic still goes into a loopback server that denies every request.
	const ip = "203.0.113.22"
	const other = "203.0.113.51"
	var man struct {
		Background struct {
			Worker string `json:"service_worker"`
		}
	}
	r34must(t, json.Unmarshal(bookmark40Read(t, filepath.Join(ext, "manifest.json")), &man))
	if !strings.HasPrefix(man.Background.Worker, "lee-worker-") || filepath.Base(man.Background.Worker) != man.Background.Worker {
		t.Fatal("unexpected fixture worker path")
	}
	script := filepath.Join(ext, man.Background.Worker)
	body := string(bookmark40Read(t, script))
	for _, url := range []string{`"https://api.ipify.org"`, `"https://ipinfo.io/ip"`} {
		if strings.Count(body, url) != 1 {
			t.Fatal("fixture is out of date")
		}
		body = strings.Replace(body, url, `chrome.runtime.getURL("echo.txt")`, 1)
	}
	r34must(t, os.WriteFile(script, []byte(body), 0600))
	r34must(t, os.WriteFile(filepath.Join(ext, "echo.txt"), []byte(ip), 0600))
	r34must(t, WriteGuardExpected(dir, []string{ip}, 37591))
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
	state := func(want string) {
		t.Helper()
		start := time.Now()
		var value string
		for time.Since(start) < 8*time.Second {
			var tabs []tempLeePage
			b.call(t, http.MethodGet, "list", &tabs)
			for _, tab := range tabs {
				if tab.URL == popup {
					b.readPage(t, popup, `(()=>{
          const btn=document.getElementById("recheck-btn")
          if (!btn||btn.disabled) return "checking"
          const text=document.getElementById("status-text").textContent
          const dot=document.getElementById("status-dot").className
          const ip=document.getElementById("ip-value").textContent
          const hint=getComputedStyle(document.getElementById("error-text")).display!=="none"
          if (ip==="203.0.113.22"&&text==="浏览器出口与沙箱一致"&&dot==="dot ok"&&!hint)return "match"
          if (ip==="203.0.113.22"&&text==="出口 IP 与预期不符"&&dot==="dot bad"&&hint)return "mismatch"
          if (ip===""&&text==="隔离尚未核验"&&dot==="dot"&&hint)return "missing"
          if (ip==="203.0.113.22"&&text==="沙箱出口待核实"&&dot==="dot"&&hint)return "pending"
          return text
        })()`, &value)
				}
			}
			if value == want {
				t.Logf("isolated extension popup, expected %s after %v", want, time.Since(start).Round(time.Millisecond))
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("want=%s got=%q", want, value)
	}
	state("match")
	r34must(t, os.Remove(filepath.Join(ext, "expected-egress.json")))
	state("missing")
	r34must(t, WriteGuardExpected(dir, []string{ip}, 37591))
	state("match")
	r34must(t, WriteGuardExpected(dir, nil, 37591))
	state("pending")
	r34must(t, WriteGuardExpected(dir, []string{other}, 37591))
	state("mismatch")
	r34must(t, WriteGuardExpected(dir, []string{ip}, 37591))
	state("match")
}
