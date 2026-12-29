package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestClientsUI66(t *testing.T) {
	engine := struct{ Exe string }{os.Getenv("LEE_66_TEMP_EXE")}
	if engine.Exe == "" {
		t.Skip("set LEE_66_TEMP_EXE to an isolated Chromium test binary")
	}
	var probes, retries, closed, shown, launches, wakes, attempts, repairs, localChecks atomic.Int32
	var desktopClosed, allowed, noGrant atomic.Bool
	gate := make(chan struct{})
	b := &workspace17Backend{fakeBackend: newFakeBackend(t)}
	sb := &Sandbox{ID: "sbx_d57", Name: "Independent test", Status: StatusRunning}
	b.sandboxes = []*Sandbox{sb}
	app := NewServer(b)
	server := httptest.NewUnstartedServer(nil)
	app.port = server.Listener.Addr().(*net.TCPAddr).Port
	assets := app.buildHandler()
	server.Config.Handler = app.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/api/") || p == "/api/recovery" || p == "/api/sandboxes" || p == "/api/egresses" || strings.HasPrefix(p, "/api/i18n/") || p == "/api/sandboxes/"+sb.ID+"/settings" {
			assets.ServeHTTP(w, r)
			return
		}
		result := map[string]any{}
		switch p {
		case "/api/prefs":
			result["prefs"] = b.Prefs()
		case "/api/desktop/dialog":
			result["accepted"] = true
			result["value"] = ""
		case "/api/sandboxes/" + sb.ID + "/claude-network-check":
			if r.URL.Query().Get("retry") == "1" {
				retries.Add(1)
			} else {
				probes.Add(1)
				select {
				case <-gate:
				case <-r.Context().Done():
					return
				}
			}
			result["state"] = "guest_proxy_unreachable"
			if noGrant.Load() {
				result["detail"] = "WSL 172.24.115.233 → 172.24.112.1:52136 · TEST_GATE"
			} else {
				result["firewall_scope"] = "Temporary fixture rule"
				result["detail"] = "TEST_PERMISSION"
			}
			result["open_firewall"] = true
		case "/api/sandboxes/" + sb.ID + "/claude":
			result["settings_json"] = "{}"
			result["running"] = true
		case "/api/sandboxes/" + sb.ID + "/ai-components":
			if r.URL.Query().Get("network") != "skip" {
				t.Error("unexpected detailed network check")
			}
			localChecks.Add(1)
			result["component"] = map[string]any{"state": "ready", "version": "test"}
		case "/api/sandboxes/" + sb.ID + "/claude-desktop":
			wakes.Add(1)
			result["ok"] = true
		case "/api/sandboxes/" + sb.ID + "/claude-code":
			attempts.Add(1)
			result["ok"] = allowed.Load()
			if !allowed.Load() {
				result["error"] = "TCP timeout"
				result["cli_preflight"] = "guest_proxy_unreachable"
			}
		case "/api/sandboxes/" + sb.ID + "/claude-firewall-allow":
			switch repairs.Add(1) % 3 {
			case 1:
				writeJSON(w, 409, map[string]string{"error": "Test cancelled", "detail": "Rollback verified"})
				return
			case 2:
				writeJSON(w, 200, map[string]any{"state": "upstream_unreachable", "wsl_proxy_challenge": 407,
					"proxy_reachable": true, "proxy_auth_required": true, "detail": "TLS_TIMEOUT_FIXTURE"})
				return
			}
			allowed.Store(true)
			result["wsl_proxy_challenge"] = 407
			result["detail"] = "API HTTP 401"
			result["state"] = "proxy_ok"
			result["proxy_auth_required"] = true
			result["proxy_auth_ok"] = true
			result["api_http_status"] = 401
		case "/api/sandboxes/" + sb.ID + "/windows":
			windows := []map[string]any{}
			for i, k := range []string{"browser", "browser", "terminal", "terminal", "desktop"} {
				if i == 4 && desktopClosed.Load() || i == 1 && closed.Load()%2 == 1 {
					continue
				}
				windows = append(windows, map[string]any{"kind": k, "number": i%2 + 1, "token": strings.Repeat(strconv.Itoa(i+1), 64), "state": "visible"})
			}
			result["windows"] = windows
		case "/api/sandboxes/" + sb.ID + "/window-close", "/api/sandboxes/" + sb.ID + "/window-show":
			var body map[string]string
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 {
				t.Error("incorrect window")
			}
			if body["token"] == strings.Repeat("5", 64) && strings.HasSuffix(p, "-close") {
				desktopClosed.Store(true)
			} else if body["token"] != strings.Repeat("2", 64) {
				t.Error("wrong token")
			} else if strings.HasSuffix(p, "-close") {
				closed.Add(1)
			} else {
				shown.Add(1)
			}
			result["ok"] = true
		case "/api/sandboxes/" + sb.ID + "/terminal":
			launches.Add(1)
			result["ok"] = true
		}
		writeJSON(w, http.StatusOK, result)
	}))
	server.Start()
	defer server.Close()
	defer close(gate)
	url := server.URL + "/#token=" + app.Token()
	dir := t.TempDir()
	// Chromium bypasses a proxy for loopback by default. Any nonlocal HTTP
	// request must stop at this fixture, which never forwards traffic.
	block := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer block.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, engine.Exe, "--headless=new", "--no-first-run", "--no-default-browser-check",
		"--disable-gpu", "--disable-extensions", "--disable-sync", "--disable-component-update", "--disable-background-networking",
		"--proxy-server="+block.URL, "--user-data-dir="+dir, "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "about:blank")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			<-done
		}
	}()
	// Connect only to the port announced in this test's fresh profile.
	var page string
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline) && page == ""; {
		time.Sleep(100 * time.Millisecond)
		data, e := os.ReadFile(filepath.Join(dir, "DevToolsActivePort"))
		if e != nil {
			continue
		}
		line, _, _ := strings.Cut(string(data), "\n")
		port, e := strconv.Atoi(strings.TrimSpace(line))
		if e != nil || port <= 0 || port > 65535 {
			continue
		}
		host := fmt.Sprintf("127.0.0.1:%d", port)
		resp, e := (&http.Client{Timeout: time.Second}).Get("http://" + host + "/json/list")
		if e != nil {
			continue
		}
		var tabs []struct{ Type, URL, WebSocketDebuggerURL string }
		e = json.NewDecoder(resp.Body).Decode(&tabs)
		resp.Body.Close()
		if e != nil {
			continue
		}
		for _, tab := range tabs {
			if tab.Type == "page" && tab.URL == "about:blank" && strings.HasPrefix(tab.WebSocketDebuggerURL, "ws://"+host+"/devtools/page/") {
				page = tab.WebSocketDebuggerURL
			}
		}
	}
	if page == "" {
		t.Fatal("temporary headless page unavailable")
	}
	ws, _, err := websocket.DefaultDialer.DialContext(ctx, page, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	defer ws.WriteJSON(map[string]any{"id": 99999, "method": "Browser.close"})
	id := 0
	call := func(method string, params map[string]any) string {
		t.Helper()
		id++
		ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		if e := ws.WriteJSON(map[string]any{"id": id, "method": method, "params": params}); e != nil {
			t.Fatal(e)
		}
		for {
			var m struct {
				ID     int
				Method string
				Error  struct{ Message string }
				Result struct {
					Result           struct{ Value string }
					ExceptionDetails json.RawMessage
				}
				Params struct {
					ExceptionDetails struct{ Exception struct{ Description string } }
				}
			}
			if e := ws.ReadJSON(&m); e != nil {
				t.Fatal(e)
			}
			if m.Method == "Runtime.exceptionThrown" {
				t.Errorf("UI exception: %s", m.Params.ExceptionDetails.Exception.Description)
			}
			if m.ID != id {
				continue
			}
			if strings.Contains(m.Error.Message, "context") {
				return ""
			}
			if m.Error.Message != "" || len(m.Result.ExceptionDetails) > 0 {
				t.Fatalf("UI check error %s: %s", m.Error.Message, m.Result.ExceptionDetails)
			}
			return m.Result.Result.Value
		}
	}
	eval := func(expr string) string {
		t.Helper()
		return call("Runtime.evaluate", map[string]any{"expression": "(()=>{const q=s=>document.querySelector(s), text=s=>q(s)?.innerText?.trim()||'';" + expr + "})()", "returnByValue": true})
	}
	wait := func(label, condition string) {
		t.Helper()
		for deadline := time.Now().Add(7 * time.Second); time.Now().Before(deadline); {
			if eval("return ("+condition+")?'yes':''") == "yes" {
				t.Log("PASS", label)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal(label, eval("return text('#progress-sub')+text('.sandbox-card .client-count')+text('#claude-cli-summary')+q('#claude-cli-status')?.textContent+detail.tab"), attempts.Load(), repairs.Load())
	}
	call("Runtime.enable", nil)
	click := func(selector string) {
		t.Helper()
		raw := eval(fmt.Sprintf(`const node=q(%q); if(!node||node.disabled||node.hidden)return 'disabled or hidden';
  node.scrollIntoView({block:'center',inline:'center',behavior:'instant'});
  const b=node.getBoundingClientRect(),x=b.left+b.width/2,y=b.top+b.height/2;
  if(!node.contains(document.elementFromPoint(x,y)))return 'obstructed';
  return JSON.stringify([x,y]);`, selector))
		var xy [2]float64
		if json.Unmarshal([]byte(raw), &xy) != nil {
			t.Fatalf("click %s: %s", selector, raw)
		}
		for _, kind := range []string{"mousePressed", "mouseReleased"} {
			call("Input.dispatchMouseEvent", map[string]any{"type": kind, "x": xy[0], "y": xy[1], "button": "left", "clickCount": 1})
		}
	}
	for i, lang := range []string{"zh-CN", "en-US"} {
		b.english.Store(i > 0)
		call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 820, "height": 600, "deviceScaleFactor": 1, "mobile": false})
		call("Page.navigate", map[string]any{"url": strings.Replace(url, "/#", "/?view="+lang+"#", 1)})
		wait("dashboard "+lang, "document.documentElement.lang==='"+lang+"'&&q('.sidebar-sandbox')&&q('#view-sandboxes:not([hidden])')")
		wait("normal mode shows only window count", `text('.client-count').includes('5')&&!text('.client-count').includes('CLI')&&!window.leeDiagnostics`)
		eval(`for(let n=0;n<10;n++)q('#brand-version').click()`)
		for n := 0; n < 9; n++ {
			click("#brand-version")
		}
		wait("untrusted clicks and nine taps leave diagnostics off", `!window.leeDiagnostics`)
		click("#brand-version")
		wait("auto check and five windows", `text('.client-count').includes('5')&&text('.client-count').includes('CLI')`)
		eval(`state.exitMonitor={by_sandbox:{sbx_d57:{sandbox_id:"sbx_d57",degraded:true,surfaces:{
			browser:{id:"browser",ok:true,ip:"203.0.113.1"},terminal:{id:"terminal",degraded:true,guest_issue:"guest_proxy_unreachable",error:"TEST_TIMEOUT"}
		}}}};renderExitMonitorTop()`)
		wait("separate local WSL error in header", `q('#top-exit-ip').textContent.includes('WSL') && !q('#top-exit-ip').textContent.includes('TEST_TIMEOUT')&&q('#top-exit-chip').title.includes('TEST_TIMEOUT')`)
		eval(`state.exitMonitor.by_sandbox.sbx_d57.surfaces.browser={id:'browser',degraded:true};renderExitMonitorTop()`)
		wait("mixed failure not attributed solely to WSL", `!q('#top-exit-ip').textContent.includes('WSL')&&q('#top-exit-chip').classList.contains('is-warn')`)
		eval(`state.exitMonitor=null`)
		click(".sandbox-card .client-count")
		wait("two terminals, two browsers and desktop", `q('#clients-dialog[open]')&&q('#clients-body').querySelectorAll('.client-row').length===7&&!text('#clients-body').includes('2'.repeat(64))`)
		click("#clients-body .client-row:nth-child(3) button")
		wait("show target", `!q('#clients-dialog').open`)
		click(".sandbox-card .client-count")
		click("#clients-body .client-row:nth-child(3) button:last-child")
		wait("only one closed", `q('#clients-body').querySelectorAll('.client-row').length===6&&text('.client-count').includes('4')`)
		click("#clients-dialog button[type=submit]")
		click(".sidebar-sandbox")
		wait("detail wake", `q('#detail-dialog[open]')&&q('#detail-tabs button')&&!q('#detail-login').disabled&&!q('#detail-power').disabled&&!q('#detail-browser').disabled&&text('#detail-desktop').includes('Claude Desktop')&&text('#detail-clients').includes('4')`)
		click("#detail-clients button")
		wait("dialog fits", `q('#clients-dialog[open]')&&q('#clients-dialog').scrollWidth<=q('#clients-dialog').clientWidth+1`)
		click("#clients-body .client-row:first-child button:last-child")
		wait("new terminal", `!q('#clients-dialog').open&&!q('#detail-terminal').disabled`)
		click("#detail-desktop")
		wait("desktop launch", `!q('#progress-dialog').open&&!q('#detail-desktop').disabled`)
		select {
		case gate <- struct{}{}:
		case <-time.After(2 * time.Second):
			t.Fatal("missing startup check")
		}
		wait("network permission, clients remain available", `q('#detail-clients .client-warning')&&!q('#detail-power').disabled&&!q('#detail-desktop').disabled&&!q('#detail-browser').disabled&&!q('#detail-terminal').disabled`)
		click("#detail-clients button")
		wait("desktop row", `q('#clients-dialog[open]')&&text('#clients-body').includes('Claude Desktop')`)
		click("#clients-body .client-row:nth-child(5) button:last-child")
		wait("desktop no longer running", `text('#detail-clients').includes('3')&&!text('#detail-desktop').includes(document.documentElement.lang==='en-US'?'Show':'唤醒')`)
		click("#clients-dialog button[type=submit]")
		click("#detail-tabs button:nth-child(4)")
		wait("settings reuse failed network probe", `q('#claude-cli-status')?.textContent.includes('test')&&text('#claude-cli-summary').includes('CLI')`)
		click("#detail-close")
		click(".sandbox-card .sandbox-actions button:nth-child(4)")
		wait("repair offer", `q('#progress-dialog[open]')&&q('#progress-existing:not([hidden])')&&text('#progress-sub').includes('TEST_PERMISSION')&&text('#progress-sub').includes('Temporary fixture rule')`)
		eval("state.clients.get('sbx_d57').checkedAt-=330000")
		click("#progress-existing")
		wait("cancelled repair leaves network warning", `text('#progress-sub').includes('Test cancelled')&&text('#progress-sub').includes('Rollback verified')&&q('.sandbox-card .client-warning')&&!q('#progress-retry').disabled`)
		click("#progress-retry")
		wait("second offer", `q('#progress-existing:not([hidden])')`)
		click("#progress-existing")
		wait("local success cannot authorize launch after upstream timeout", `text('#progress-sub').includes('HTTP 407')&&text('#progress-sub').includes('TLS_TIMEOUT_FIXTURE')&&q('.sandbox-card .client-warning')&&!q('#progress-retry').disabled`)
		if attempts.Load() != int32(i*5+2) {
			t.Fatal("local connection alone initiated a CLI launch")
		}
		click("#progress-retry")
		wait("fresh offer", `q('#progress-existing:not([hidden])')`)
		click("#progress-existing")
		wait("repair and launch", `!q('#progress-dialog').open&&!q('.sandbox-card .client-warning')&&!q('.client-count').disabled`)
		click(".sandbox-card .client-count")
		wait("local and upstream results shown together", `text('#clients-body').includes('HTTP 407')&&text('#clients-body').includes('API HTTP 401')`)
		click("#clients-dialog button[type=submit]")
		if attempts.Load() != int32(i*5+4) || repairs.Load() != int32(i+1)*3 || wakes.Load() != int32(i+1) {
			t.Fatalf("unexpected repair/launch counts %d %d %d", attempts.Load(), repairs.Load(), wakes.Load())
		}
		if retries.Load() != int32(i*4+3) || localChecks.Load() != int32(i+1) {
			t.Fatalf("expected fresh checks before expired and cancelled grants, got %d retry and %d local", retries.Load(), localChecks.Load())
		}
		if probes.Load() != int32(i+1) || shown.Load() != int32(i+1) || closed.Load() != 1 || launches.Load() != int32(i+1) {
			t.Fatalf("unexpected counts %d %d %d %d", probes.Load(), shown.Load(), closed.Load(), launches.Load())
		}
		closed.Store(0)
		desktopClosed.Store(false)
		allowed.Store(false)
		noGrant.Store(true)
		click(".sandbox-card .sandbox-actions button:nth-child(4)")
		wait("latest probe replaces first timeout without offering a stale repair", `q('#progress-dialog[open]')&&text('#progress-sub').includes('TEST_GATE')&&text('#progress-sub').includes('172.24.112.1:52136')&&q('#progress-existing').hidden&&!q('#progress-network').hidden`)
		noGrant.Store(false)
		if attempts.Load() != int32(i+1)*5 || retries.Load() != int32(i+1)*4 || repairs.Load() != int32(i+1)*3 {
			t.Fatal("unexpected retry when policy not verified")
		}
	}
}
