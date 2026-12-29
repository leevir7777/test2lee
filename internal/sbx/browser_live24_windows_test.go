package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type browserRead24 struct {
	IP, Locale, Zone, Kind string
	Status, First, Load    int
}

// Page targets can appear before a navigation commits. Never treat the
// prior document, an error page, a redirect, or an HTML body as a valid IP.
func readBrowser24(t *testing.T, b *tempLeeBrowser, target string) (browserRead24, bool) {
	var tabs []tempLeePage
	var v browserRead24
	b.call(t, "GET", "list", &tabs)
	for _, tab := range tabs {
		if tab.URL != target || !strings.HasPrefix(tab.WS, "ws://"+b.addr+"/devtools/page/") {
			continue
		}
		d := websocket.Dialer{HandshakeTimeout: time.Second}
		ws, _, err := d.Dial(tab.WS, nil)
		if err != nil {
			return v, false
		}
		defer ws.Close()
		_ = ws.SetReadDeadline(time.Now().Add(time.Second))
		_ = ws.SetWriteDeadline(time.Now().Add(time.Second))
		expected, _ := json.Marshal(target)
		expr := `(()=>{if(location.href!==` + string(expected) + `||document.readyState==="loading")return null;
   const n=performance.getEntriesByType('navigation')[0];
   const plain=document.contentType==='text/plain';
   const text=plain?(document.body?.innerText||'').trim():'';
   return {IP:text.length<=45?text:'',Kind:plain?'text':document.contentType==='text/html'?'html':'other',Locale:navigator.language,Zone:Intl.DateTimeFormat().resolvedOptions().timeZone,Status:n?.responseStatus||0,First:Math.round(n?.responseStart||0),Load:Math.round(n?.loadEventEnd||0)}})()`
		if ws.WriteJSON(map[string]any{"id": 1, "method": "Runtime.evaluate", "params": map[string]any{"expression": expr, "returnByValue": true}}) != nil {
			return v, false
		}
		var msg struct {
			ID     int
			Result struct {
				Result struct{ Value json.RawMessage }
			}
		}
		if ws.ReadJSON(&msg) != nil || msg.ID != 1 || json.Unmarshal(msg.Result.Result.Value, &v) != nil || v.Kind == "" {
			return v, false
		}
		return v, true
	}
	return v, false
}

// This opt-in check owns a fresh profile and its debugger. It never opens a
// user's browser or navigates an existing tab, reads cookies or emits IPs.
func TestLiveBrowserNavigation24(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if os.Getenv("LEE_QA_NAV24") != "1" || len(ids) != 2 || ids[0] == ids[1] {
		t.Skip("two live sandbox proxies required")
	}
	s, err := OpenForCompletion()
	if err != nil {
		t.Fatal("cannot open sandbox reader")
	}
	defer s.Close()
	engine, err := FindEngine(s.Paths)
	if err != nil || browserBinary(engine.Exe) == "" || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") {
		t.Fatal("independent Lee browser required")
	}
	var observed [2]string
	for i, id := range ids {
		t.Run([]string{"US", "JP"}[i], func(t *testing.T) {
			sb, e := s.Store.GetSandbox(id)
			if e != nil || sb.Status != StatusRunning || sb.CustomEgressID == "" {
				t.Fatal("unavailable sandbox")
			}
			p, e := s.Paths.LookupPorts(id)
			if e != nil || s.verifyLaunchRoute(sb, p) != nil {
				t.Fatal("unverified proxy")
			}
			before, ok := s.liveRoute(t.Context(), sb)
			if !ok {
				t.Fatal("missing route")
			}
			// The only selected daily resource is the authenticated sandbox proxy.
			// Allocate a separate ephemeral debugger and storage directory.
			dbg, e := FreePort()
			r34must(t, e)
			if p.Debug == dbg || dbg <= 0 {
				t.Fatal("test port conflicts")
			}
			bp := p
			bp.Debug = dbg
			dir := t.TempDir()
			profile := filepath.Join(dir, "fingerprint-profile")
			lang, accept := browserLanguage(sb.Locale)
			seed := sb.FingerprintSeed
			if seed == "" {
				seed = rc7WantSeed
			}
			cfg := guardRuntimeConfigFor(seed, sb.Locale, sb.Timezone, fingerprintDeviceForSeed(seed))
			if InstallExtensions(dir) != nil || writeGuardRuntimeConfig(guardExtensionDir(dir), cfg) != nil || ensureBrowserPreferences(profile, filepath.Join(dir, "Downloads"), accept) != nil {
				t.Fatal("test preferences")
			}
			proxy := fmt.Sprintf("socks5://127.0.0.1:%d", p.BrowserSocks)
			args := []string{"--headless=new", "--disable-gpu"}
			for _, arg := range buildFingerprintArgs(dir, profile, dbg, proxy, seed, engine, lang, accept, sb.Timezone) {
				if strings.HasPrefix(arg, "--") {
					args = append(args, arg)
				}
			}
			// ip.me responds with HTML to this browser. Use the explicit
			// plain-text document of the other configured IP provider.
			pages := []string{"https://api.ipify.org/", "https://ipinfo.io/ip"}
			args = append(args, pages...)
			ctx, cancel := context.WithTimeout(t.Context(), 55*time.Second)
			defer cancel()
			start := time.Now()
			app, e := LaunchBrowser(ctx, engine, args, bp, dir)
			if e != nil {
				t.Fatal("independent browser startup failed", e)
			}
			pid := app.cmd.Process.Pid
			if debugPortOwnerPID(dbg) != pid || !browserLocaleReady(dir, pid, dbg) {
				app.Stop()
				t.Fatal("worker identity")
			}
			ws, e := browserWSURL(dbg)
			if e != nil {
				app.Stop()
				t.Fatal("worker unavailable")
			}
			dial := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
			ctrl, _, e := dial.Dial(ws, nil)
			if e != nil {
				app.Stop()
				t.Fatal("cannot close test window cleanly")
			}
			b := &tempLeeBrowser{cmd: app.cmd, ports: bp, control: ctrl, done: make(chan struct{}), addr: fmt.Sprintf("127.0.0.1:%d", dbg), client: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}}
			go func() { _ = app.cmd.Wait(); close(b.done) }()
			defer b.close()
			t.Logf("browser=%s live managed start_ms=%d language=%s timezone=%s", engine.Version, time.Since(start).Milliseconds(), lang, sb.Timezone)
			ticket, claimed := s.beginExitRead(ctx, sb)
			if !claimed || *ticket != before {
				t.Fatal("cache generation not claimed")
			}
			strict := make(chan ExitIPInfo, 1)
			go func() { defer close(strict); strict <- s.probeSandboxProxyDiagnostic(ctx, sb) }()
			defer func() { cancel(); <-strict }()
			var ips [2]string
			var complete [2]bool
			var misses [2]int
			deadline := time.Now().Add(32 * time.Second)
			for time.Now().Before(deadline) && ctx.Err() == nil {
				if debugPortOwnerPID(dbg) != pid {
					t.Fatal("lost temporary browser")
				}
				for k, target := range pages {
					if complete[k] {
						continue
					}
					result, ready := readBrowser24(t, b, target)
					if !ready {
						misses[k]++
						continue
					}
					complete[k] = true
					t.Logf("page=%d committed kind=%s status=%d first_ms=%d prior_pending=%d", k+1, result.Kind, result.Status, result.First, misses[k])
					ip := net.ParseIP(result.IP)
					if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || result.Status != 200 {
						continue
					}
					if result.Locale != lang || result.Zone != sb.Timezone {
						t.Fatal("first page locale mismatch")
					}
					ips[k] = ip.String()
					t.Logf("page=%d valid HTTP=200 first_ms=%d load_ms=%d elapsed_ms=%d locale_ok=true", k+1, result.First, result.Load, time.Since(start).Milliseconds())
				}
				if complete[0] && complete[1] {
					break
				}
				time.Sleep(310 * time.Millisecond)
			}
			probe := <-strict
			t.Logf("independent probe fresh=%v class=%s duration_ms=%d attempts=%d diagnostics=%+v", probe.OK, probe.ErrorClass, probe.DurationMS, probe.Attempts, probe.Diagnostics)
			after, ok := s.liveRoute(t.Context(), sb)
			if !ok || after != before || s.verifyLaunchRoute(sb, p) != nil || !browserLocaleReady(dir, pid, dbg) {
				t.Fatal("route or browser changed during observation")
			}
			if ips[0] != "" && ips[1] != "" {
				if ips[0] != ips[1] {
					t.Fatal("independent browser pages disagree")
				}
				t.Log("both browser responses independently agree")
			}
			if !s.finishExitRead(ctx, sb, ticket, probe) {
				t.Fatal("live cache rejected current probe")
			}
			cached, current := s.currentSandboxExit(ctx, sb)
			if !current || cached.OK != probe.OK || cached.IP != probe.IP || cached.ErrorClass != probe.ErrorClass {
				t.Fatal("cache does not match actual result")
			}
			t.Logf("live cache agrees ok=%t", cached.OK)
			if !probe.OK || probe.Source != "sandbox-strict" || probe.IP == "" {
				t.Fatal("no independent fresh baseline")
			}
			for k, v := range ips {
				if v == "" {
					t.Errorf("page=%d no valid public IP committed=%t", k+1, complete[k])
					continue
				}
				if !net.ParseIP(probe.IP).Equal(net.ParseIP(v)) {
					t.Fatal("different browser exit")
				}
				observed[i] = v
			}
			if observed[i] == "" {
				t.Fatal("no verified page")
			}
			t.Log("verified managed browser page matches the corresponding fresh sandbox proxy")
		})
	}
	if observed[0] == "" || observed[1] == "" || observed[0] == observed[1] {
		t.Fatal("distinct measured browser exits not confirmed")
	}
	t.Log("two distinct managed browser exits confirmed")
}
