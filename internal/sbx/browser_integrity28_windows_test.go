//go:build windows

package sbx

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This opt-in test never launches the product, a visible window, or a helper.
// The proxy fixture accepts only its own .invalid page and never dials out.
func TestBrowserIntegrity28Headless(t *testing.T) {
	if os.Getenv("LEE_TEST_BROWSER28") != "1" {
		t.Skip("requires an installed independent Lee Chromium")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || browserBinary(engine.Exe) == "" || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") {
		t.Fatal("independent Lee core not found")
	}
	r34must(t, checkBrowserLaunchEngine(engine))
	mislabelled := *engine
	mislabelled.Version = "1.0.0.0"
	if checkBrowserLaunchEngine(&mislabelled) == nil {
		t.Fatal("wrong PE version was accepted")
	}
	p := Paths{Local: t.TempDir()}
	sb := &Sandbox{ID: "isolation", Locale: "en_US.UTF-8", Timezone: "America/New_York", FingerprintSeed: rc7WantSeed}
	dir := p.BrowserDir(sb.ID)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, err)
	defer listener.Close()
	route := &routeObserver{site: "<title>Lee local test</title><p>controlled-response</p>"}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go route.accept(conn)
		}
	}()
	debug, err := FreePort()
	r34must(t, err)
	ports := Ports{Debug: debug, BrowserSocks: listener.Addr().(*net.TCPAddr).Port}
	args, err := writeFingerprintWithGuard(p, sb, ports, engine, nil, nil, KernelClash)
	r34must(t, err)
	var profile fingerprintProfile
	if json.Unmarshal([]byte(sb.BrowserProfileJSON), &profile) != nil || profile.Network.ProxyMode != "sandbox-clash" || profile.Network.DNSPolicy != KernelClash {
		t.Fatal("profile misreported the active proxy kernel")
	}
	const url = "http://lee-check.invalid/route"
	flags := []string{"--headless=new", "--disable-gpu"}
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			flags = append(flags, arg)
		}
	}
	blank, req, err := prepareBrowserLaunch(append(flags, url), ports, dir)
	r34must(t, err)
	if len(blank) < 2 || blank[0] != "--headless=new" || len(req.Pages) != 1 || req.Pages[0] != url ||
		req.Want.ProfileDir != browserProfileDir(p, sb.ID) || req.Want.ProxyURL != "socks5://"+listener.Addr().String() {
		t.Fatal("unsafe test plan")
	}
	app, err := LaunchBrowser(t.Context(), engine, append(flags, url), ports, dir)
	r34must(t, err)
	session := app.control.session
	req = app.control.req
	defer finishBrowserCheck(app, req, session)
	r34must(t, req.verify())
	if verifyBrowserProfileVacant(t.Context(), engine.Exe, req.Want.ProfileDir) == nil {
		t.Fatal("profile in use deemed available")
	}
	if debugPortOwnerPID(debug) != 0 || portsOpen(debug) {
		t.Fatal("legacy TCP port opened")
	}
	if _, err := os.Stat(filepath.Join(req.Want.ProfileDir, "DevToolsActivePort")); !os.IsNotExist(err) {
		t.Fatal("unexpected network endpoint")
	}
	if line := rc7ProcessCommandLine(req.PID); !strings.Contains(line, "--remote-debugging-io-pipes=") || strings.Contains(line, "--remote-debugging-port") {
		t.Fatal("expected private pipe only")
	}
	var version struct{ Product string }
	if json.Unmarshal(session.send("Browser.getVersion", nil), &version) != nil || !strings.HasSuffix(version.Product, "/"+engine.Version) {
		t.Fatal("running engine version mismatch")
	}
	readPage := func(target, expr string, out *string) {
		t.Helper()
		var list struct{ TargetInfos []checkTab }
		r34must(t, json.Unmarshal(session.send("Target.getTargets", nil), &list))
		for _, tab := range list.TargetInfos {
			if tab.Type != "page" || tab.URL != target {
				continue
			}
			session.mu.Lock()
			var id string
			for key, page := range session.pages {
				if page.targetID == tab.TargetID {
					id = key
					break
				}
			}
			session.mu.Unlock()
			if id == "" {
				continue
			}
			var reply struct{ Result struct{ Value string } }
			if json.Unmarshal(session.sendSession(id, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}), &reply) == nil {
				*out = reply.Result.Value
				return
			}
		}
	}
	read := func(target string) {
		t.Helper()
		expect := "en-US|en-US,en|America/New_York"
		if target == url {
			expect += "|controlled-response"
		}
		for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(80 * time.Millisecond) {
			var v string
			readPage(target, `[navigator.language,navigator.languages.join(","),Intl.DateTimeFormat().resolvedOptions().timeZone,document.querySelector("p")?.textContent].filter(Boolean).join("|")`, &v)
			if v == expect {
				return
			}
		}
		t.Fatal("incorrect local page, language or timezone")
	}
	read(url)
	var guard string
	readPage(url, `globalThis.__LEE_FP__?.language || ""`, &guard)
	if guard != "en-US" {
		t.Fatal("guard extension did not apply the sandbox language")
	}
	var worker bool
	for deadline := time.Now().Add(4 * time.Second); !worker && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		var list struct{ TargetInfos []struct{ Type, URL string } }
		raw := session.send("Target.getTargets", nil)
		r34must(t, json.Unmarshal(raw, &list))
		for _, target := range list.TargetInfos {
			if target.Type == "service_worker" && strings.HasPrefix(target.URL, "chrome-extension://") && strings.Contains(target.URL, "/lee-worker-") {
				worker = true
			}
		}
	}
	if !worker {
		t.Fatal("versioned extension worker was not loaded")
	}
	if route.hit.Load() == 0 {
		t.Fatal("page skipped selected local SOCKS endpoint")
	}
	wrong := req
	wrong.Created++
	if wrong.openBlankWindow(t.Context()) == nil {
		t.Fatal("accepted a replaced browser")
	}
	r34must(t, req.openBlankWindow(t.Context()))
	read("about:blank")
	read(url)
	if !req.ownsPipe() {
		t.Fatal("new window replaced the original browser")
	}
	t.Logf("Lee Chromium %s headless, matching PE and CDP versions, local SOCKS page, versioned extension worker, English and timezone on both windows, original tab preserved, stale owner and wrong version rejected", engine.Version)
}
