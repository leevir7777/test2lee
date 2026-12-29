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

// Keep all preferences in memory. The normal server renders and serves its
// actual assets. No host discovery, diagnostics, updates or WSL are needed.
type workspace17Backend struct {
	*fakeBackend
	english atomic.Bool
}

func (b *workspace17Backend) Prefs() Prefs {
	lang := "zh-CN"
	if b.english.Load() {
		lang = "en-US"
	}
	return Prefs{Language: lang, Theme: "system", CloseBehavior: "ask", DefaultLocale: "zh_CN.UTF-8", DefaultTimezone: "Asia/Shanghai"}
}

func workspace17Fixture(t *testing.T) string {
	t.Helper()
	b := &workspace17Backend{fakeBackend: newFakeBackend(t)}
	service, sb := resourceFixture24(t, StatusStopped)
	service.runtime.scriptFn = func(*Sandbox, string) (string, error) { return validResources24, nil }
	resourceAPI := NewServer(service)
	sb.Name = "新建沙箱"
	sb.Status = StatusStopped
	b.sandboxes = []*Sandbox{sb}
	app := NewServer(b)
	server := httptest.NewUnstartedServer(nil)
	app.port = server.Listener.Addr().(*net.TCPAddr).Port
	assets := app.buildHandler()
	server.Config.Handler = app.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		// Exercise both former startup races. On the initial page recovery
		// is slow. After the language switch, the deferred admin script is slow.
		if (p == "/api/recovery" && !b.english.Load()) || (p == "/admin.js" && r.URL.Query().Get("lang") == "en-US") {
			time.Sleep(300 * time.Millisecond)
		}
		if !strings.HasPrefix(p, "/api/") || p == "/api/recovery" || p == "/api/sandboxes" ||
			p == "/api/egresses" || strings.HasPrefix(p, "/api/i18n/") || p == "/api/sandboxes/"+sb.ID+"/settings" {
			assets.ServeHTTP(w, r)
			return
		}
		var result any = map[string]any{}
		switch p {
		case "/api/setup/rootfs/download", "/api/setup/browser/download":
			var choice map[string]string
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&choice) != nil || len(choice) != 1 {
				http.Error(w, "download request", 400)
				return
			}
			app.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
				log("Fixture")
				if choice["egress_id"] != "node-test" {
					return nil, fmt.Errorf("selected route unavailable")
				}
				reportSetup(ctx, setupProgress{Phase: "connecting", Attempt: 1})
				reportSetup(ctx, setupProgress{Phase: "downloading", Written: 1024, Total: 4096, Speed: 1024})
				time.Sleep(1200 * time.Millisecond)
				reportSetup(ctx, setupProgress{Phase: "verifying"})
				time.Sleep(550 * time.Millisecond)
				reportSetup(ctx, setupProgress{Phase: "installing"})
				time.Sleep(550 * time.Millisecond)
				return map[string]any{}, nil
			})
			return
		case "/api/sandboxes/" + sb.ID + "/resources":
			r.SetPathValue("id", sb.ID)
			switch r.Method {
			case http.MethodGet:
				resourceAPI.getResources(w, r)
			case http.MethodPut:
				resourceAPI.putResourceAdmission(w, r)
			default:
				http.Error(w, "resource method", http.StatusMethodNotAllowed)
			}
			return
		case "/api/prefs":
			if r.Method == http.MethodPost {
				var update Prefs
				if err := json.NewDecoder(r.Body).Decode(&update); err != nil || update.Language != "en-US" {
					http.Error(w, "invalid test preferences", 400)
					return
				}
				b.english.Store(true)
			}
			result = map[string]any{"prefs": b.Prefs()}
		case "/api/setup/environment":
			result = map[string]any{"environment": map[string]any{"ready": true, "setup": map[string]any{"ready": true, "items": []any{}}}}
		case "/api/storage/locations":
			result = map[string]any{"default_root": "D:\\Sandbox", "builtin_root": "C:\\Sandbox", "drives": []any{}}
		case "/api/desktop/status":
			result = map[string]any{"ready": true, "package_ready": true, "package_version": "20.3155.1.0"}
		case "/api/sandboxes/" + sb.ID + "/features":
			var req struct {
				Features []string `json:"features"`
			}
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Features) != 1 || req.Features[0] != "desktop" {
				http.Error(w, "expected only desktop", 400)
				return
			}
			result = map[string]any{"features": []string{"terminal", "desktop"}}
		}
		writeJSON(w, http.StatusOK, result)
	}))
	server.Start()
	t.Cleanup(server.Close)
	return server.URL + "/#tab=admin&token=" + app.Token()
}

func TestWorkspace17Browser(t *testing.T) {
	if os.Getenv("LEE_TEST_WORKSPACE_BROWSER") != "1" {
		t.Skip("set LEE_TEST_WORKSPACE_BROWSER=1 for the isolated Lee-Chromium UI check")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") || browserBinary(engine.Exe) == "" {
		t.Fatal("independent Lee-Chromium required")
	}
	url := workspace17Fixture(t)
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
		t.Fatalf("%s failed. Visible text: %s", label, eval("return text('body').slice(0,550)"))
	}
	checkEnglish := func() {
		t.Helper()
		// Exclude the user-supplied sandbox name and its generated avatar.
		remaining := eval(`return text('body').replaceAll('新建沙箱','').split('\n').filter(line=>line.trim()!=='新' && /\p{Script=Han}/u.test(line)).join(' | ').slice(0,360)`)
		if remaining != "" {
			t.Errorf("untranslated visible labels: %s", remaining)
		}
	}
	checkResourceControls := func(lang string) {
		t.Helper()
		eval(`q('#detail-tabs button:last-child').click();q('#detail-subtabs button:last-child').click()`)
		wait("resource controls "+lang, `q('.ad-resource input[name=min_cpus]') && q('.ad-resource .ad-pill')`)
		eval(`q('.ad-resource summary').closest('details').open=true`)
		for _, w := range []int{820, 1120, 1440} {
			call("Emulation.setDeviceMetricsOverride", map[string]any{"width": w, "height": 750, "deviceScaleFactor": 1, "mobile": false})
			if r := eval(`return Array.from(document.querySelectorAll('.ad-resource,.ad-resource .ad-kv-row,.ad-resource .ad-form-grid,.ad-resource .field,.ad-resource .detail-actions')).every(n=>n.scrollWidth<=n.clientWidth+1)?'ok':'overflow'`); r != "ok" {
				t.Fatalf("resource controls %s width=%d %s", lang, w, r)
			}
		}
		if lang == "zh-CN" {
			eval(`q('.ad-resource [name=min_cpus]').value='1025';q('.ad-resource .btn-primary').click()`)
			wait("out-of-range value not saved", `text('.ad-resource [role=status]').includes('1024')`)
			eval(`q('.ad-resource [name=min_cpus]').value='14';q('.ad-resource .btn-primary').click()`)
			wait("sandbox-specific resource requirement blocked at 12 logical processors", `q('.ad-resource .ad-pill-danger') && q('.ad-resource [name=min_cpus]').value==='14'`)
		} else {
			wait("saved requirement survived language change", `q('.ad-resource .ad-pill-danger') && q('.ad-resource [name=min_cpus]').value==='14'`)
			if eval(`return /\p{Script=Han}/u.test(text('.ad-resource'))?'untranslated':''`) != "" {
				t.Fatal("resource controls not localized")
			}
			eval(`q('.ad-resource [name=min_cpus]').value='2';q('.ad-resource .btn-primary').click()`)
			wait("resource check ready", `q('.ad-resource .ad-pill-ok') && q('.ad-resource [name=min_cpus]').value==='2'`)
			eval(`q('.ad-resource [name=min_cpus]').value='0';q('.ad-resource .btn-primary').click()`)
			wait("disabled all conditions", `q('.ad-resource .ad-pill-muted') && q('.ad-resource [name=min_cpus]').value==='0'`)
		}
		eval(`q('#detail-tabs button:first-child').click()`)
		wait("back to overview", `q('#dash-meters')`)
	}
	checkFooter := func(lang string) {
		t.Helper()
		// Include a real mousedown, since the nonmodal detail panel closes on
		// clicks outside the sandbox. Confirm each hit reaches the visible control.
		click := func(selector string) {
			t.Helper()
			ok := eval(fmt.Sprintf(`const b=q(%q),r=b.getBoundingClientRect();
const target=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);
if(!b.contains(target)) return 'obstructed '+target?.id;
for(const type of ['mousedown','mouseup','click'])target.dispatchEvent(new MouseEvent(type,{bubbles:true,cancelable:true}));
return 'ok'`, selector))
			if ok != "ok" {
				t.Fatal(selector, ok)
			}
		}
		for _, size := range [][4]int{{820, 620, 100, 100}, {960, 670, 125, 100}, {1120, 720, 150, 125}, {1280, 768, 100, 100}, {1440, 900, 125, 100}, {1680, 940, 100, 100}, {820, 600, 125, 125}} {
			call("Emulation.setDeviceMetricsOverride", map[string]any{"width": size[0], "height": size[1], "deviceScaleFactor": float64(size[2]) / 100, "mobile": false})
			eval(fmt.Sprintf(`document.documentElement.style.zoom='%d%%';q('#log-body').textContent='local log\n'.repeat(40);`, size[3]))
			if size[3] > 100 {
				eval(`q('#status-timezone').textContent='Sandbox-'.repeat(6)+' America/Argentina/ComodRivadavia · en_US.UTF-8';
q('#status-exit-text').textContent='Sandbox · 2001:db8:1000:2000:3000:4000:5000:6000 · Example region'`)
			}
			for _, open := range []bool{false, true, false} {
				if open {
					click("#status-log-toggle")
				} else if eval(`return q('#status-log-toggle').getAttribute('aria-expanded')`) == "true" {
					click("#log-toggle")
				}
				result := eval(fmt.Sprintf(`const d=q('#detail-dialog'),f=q('.status-bar'),l=q('#log-panel'),body=q('#detail-body'),s=q('.sidebar'), rect=n=>n.getBoundingClientRect();
if(!d.open||!!l.offsetHeight!==%t)return 'wrong panel state';
const end=l.offsetHeight?rect(l).top:rect(f).top;
if(Math.abs(rect(d).bottom-end)>1||Math.abs(rect(f).bottom-innerHeight)>1||Math.abs(rect(s).right-rect(d).left)>1||rect(d).top!==0)return 'bounds '+[rect(d).top,rect(d).bottom,end,rect(f).bottom,innerHeight];
for(const node of [d,f,body,q('.sheet'),q('.detail-quick'),q('#detail-tabs'),...f.querySelectorAll('.status-item,.status-item span:not(.status-dot)')]){
 if(!node.offsetWidth||!node.offsetHeight||node.scrollWidth>node.clientWidth+1)return 'clipped '+(node.id||node.className)+' '+[node.scrollWidth,node.clientWidth];
}
if(body.clientHeight<35)return 'body height '+body.clientHeight;
body.scrollTop=body.scrollHeight;
if(body.scrollHeight>body.clientHeight+2 && Math.abs(body.scrollHeight-body.scrollTop-body.clientHeight)>2)return 'scroll';
body.scrollTop=0;
if(l.offsetHeight && rect(l).bottom>rect(f).top+1)return 'log overlap';
return 'ok'`, open))
				if result != "ok" {
					t.Errorf("footer %s %v expanded=%v: %s", lang, size, open, result)
				}
			}
			t.Logf("checked detail, scrolling, footer and log %s width=%d scale=%d%% zoom=%d%%", lang, size[0], size[2], size[3])
		}
		// Use the renderer's normal data path for a long selection. The fixture
		// never checks a real exit, opens a sandbox or runs a guest command.
		call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 820, "height": 520, "deviceScaleFactor": 1.25, "mobile": false})
		eval(`document.documentElement.style.zoom='125%'; q('#detail-tabs button:nth-child(4)').click()`)
		wait("CLI settings "+lang, `q('.catalog-cat') && q('.catalog-main')`)
		click("#status-log-toggle")
		compact := eval(`const old={sandboxes:state.sandboxes,liveExit:state.liveExit,selectedId:state.selectedId};
const sb={...detail.sb,name:'LongSandbox-'.repeat(5),status:'running',egress_id:'qa',timezone:'America/Argentina/ComodRivadavia',locale:'en_US.UTF-8'};
const exit={sandbox_id:sb.id,egress_id:sb.egress_id,ok:true,source:'sandbox-strict',country_code:'JP',city:'Tokyo-Chiyoda-Kasumigaseki',ip:'2001:0db8:0123:feef:10bc:1234:abcd:1234'};
try {
 Object.assign(state,{sandboxes:[sb],selectedId:sb.id,liveExit:{by_sandbox:{[sb.id]:exit}}});
 renderSidebarSandboxes();renderHeroAndStatus();
 const row=q('.sidebar-sandbox'),address=q('.sidebar-sandbox-ip'),footer=q('.status-bar'),d=q('#detail-dialog'),scroll=q('.sidebar-scroll');
 if(!row.title.includes(sb.name)||!row.title.includes(exit.city)||!row.title.includes(exit.ip)||!q('#status-sandboxes').title.includes(sb.name))return 'full selection or place missing';
 for(const n of [address,q('#status-exit-text')]){
  const flag=n.querySelector('img');if(flag?.getAttribute('src')!=='/flags/jp.svg'||!flag.nextSibling?.textContent.startsWith(exit.ip))return 'flag or IP missing';
 }
 if(!text('#status-timezone').includes(sb.timezone)||!text('#status-timezone').includes(sb.locale))return 'timezone or locale missing';
 if(address.getBoundingClientRect().bottom>scroll.getBoundingClientRect().bottom+1||address.scrollWidth>address.clientWidth+1)return 'clipped sidebar IP';
 if(!q('#log-panel').offsetHeight||d.clientHeight<145||Math.abs(footer.getBoundingClientRect().bottom-innerHeight)>1)return 'insufficient detail height with log '+d.clientHeight;
 if(document.documentElement.lang==='en-US'&&/\p{Script=Han}/u.test(text('.catalog-nav')))return 'untranslated categories';
 for(const n of [footer,q('#detail-body'),q('.catalog-pane'),q('.catalog-main')])if(n.scrollWidth>n.clientWidth+1)return 'horizontal overflow '+n.className;
 for(const n of document.querySelectorAll('.catalog-cat')){
  n.scrollIntoView({block:'nearest',behavior:'instant'});
  const r=n.getBoundingClientRect();if(!n.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2)))return 'unreachable category';
 }
 return 'ok';
}finally{Object.assign(state,old);renderSidebarSandboxes();renderHeroAndStatus();q('.sheet').scrollTop=0}`)
		if compact != "ok" {
			t.Errorf("compact sidebar, footer and CLI %s: %s", lang, compact)
		}
		click("#log-toggle")
		eval(`document.documentElement.style.zoom='';q('#detail-tabs button:nth-child(5)').click();q('#detail-subtabs button:nth-child(2)').click()`)
		wait("cleanup mode description fits "+lang, `(()=>{const select=q('#detail-body select:has(option[value="reset"])');return select?.clientWidth>0&&select.scrollWidth<=select.clientWidth+1})()`)
		click("#detail-tabs button:first-child")
		wait("overview after compact layout "+lang, `q('#dash-meters')`)
		call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 820, "height": 600, "deviceScaleFactor": 1.25, "mobile": false})
		eval(`document.documentElement.style.zoom='125%'`)
		// Synthetic reports exercise the actual layout at 820x600 and 125% zoom.
		// Do not click the probe buttons or use any public site.
		layout := eval(`const body=q('#detail-body');
const noBase={ok:false,state:'incomplete',baseline_ok:false,baseline_error:'tls_failed',baseline_attempts:3,elapsed_ms:31415,
 pages:Array(2).fill({state:'no_baseline',http:200,first_ms:123})};
const five={...noBase,baseline_ok:true,baseline_error:'',pages:[{state:'http_error',http:403},{state:'http_error',http:429},
 {state:'settings_changed',http:200},{state:'invalid_document',http:200},{state:'matched',http:200}]};
const report=section('Layout',browserCheckDetails(noBase),browserCheckDetails(five,true));
body.append(report);
try{
 const notes=report.querySelectorAll('.note');
 if(notes.length!==2||!notes[0].innerText.includes('2/2')||notes[0].innerText.includes('0/2')||
    !notes[1].innerText.includes('2/5')||!notes[1].innerText.includes('1/5'))return 'summary counts';
 for(const n of [body,report,...report.querySelectorAll('.browser-check-result,.note,.pairs,.pair,.pair-k,.pair-v')]){
  if(!n.offsetWidth||!n.offsetHeight||n.scrollWidth>n.clientWidth+1)return 'clipped '+n.className+' '+[n.scrollWidth,n.clientWidth];
  if(n!==body&&n.scrollHeight>n.clientHeight+1)return 'vertical clip '+n.className;
 }
 body.scrollTop=body.scrollHeight;
 if(report.getBoundingClientRect().bottom>body.getBoundingClientRect().bottom+2)return 'cannot scroll to bottom';
 return 'ok';
}finally{report.remove();body.scrollTop=0}`)
		if layout != "ok" {
			t.Errorf("browser layout %s: %s", lang, layout)
		} else {
			t.Logf("PASS browser layout %s two and five sites at 820x600 and 125%% zoom", lang)
		}
		eval(`document.documentElement.style.zoom='';q('#log-body').replaceChildren()`)
		call("Emulation.clearDeviceMetricsOverride", map[string]any{})
		click("#tab-setup")
		wait("sidebar opens settings from detail", `!q('#detail-dialog').open && q('#view-setup').offsetWidth>0`)
		click(".sidebar-sandbox")
		wait("sidebar reopens sandbox", `q('#detail-dialog').open && q('#detail-tabs').children.length===6`)
		eval(`detail.sb.features=['terminal'];syncDetailHeader();renderDetail()`)
		wait("terminal-only tools "+lang, `q('#detail-browser').hidden && !q('#detail-terminal').hidden && q('#detail-desktop').hidden && !q('#detail-add-feature').hidden`)
		click("#detail-add-feature")
		wait("existing tool locked "+lang, `q('#feature-dialog').open && q('#feature-choices input[value=terminal]').disabled`)
		click("#feature-choices input[value=desktop]")
		click("#feature-submit")
		wait("add desktop without browser "+lang, `!q('#feature-dialog').open && !q('#detail-desktop').hidden && q('#detail-browser').hidden`)
		eval(`delete detail.sb.features;syncDetailHeader();renderDetail()`)
		click("#sidebar-new")
		wait("new sandbox dialog from detail", `!q('#detail-dialog').open && q('#create-dialog').open`)
		eval(`q('#create-name').value='Test';q('#create-choices input[value=terminal]').click()`)
		click("#create-submit")
		wait("prevent empty selection "+lang, `!q('#create-error').hidden && createPage===0`)
		click("#create-choices input[value=browser]")
		click("#create-choices input[value=desktop]")
		click("#create-submit")
		wait("select route "+lang, `createPage===1 && !q('#create-back').hidden`)
		eval(`q('input[name=egress-mode][value=link]').click();q('#create-link').value='fixture'`)
		click("#create-submit")
		wait("review chosen tools and storage "+lang, `createPage===2 && text('#create-review').includes('Test') && selectedTools('create').join(',')==='browser,desktop' && q('#create-storage select').offsetWidth>0`)
		if lang == "en-US" {
			if text := eval(`return text('#create-dialog').split('\n').filter(s=>/\p{Script=Han}/u.test(s)).join(',')`); text != "" {
				t.Errorf("wizard translation: %s", text)
			}
		}
		click("#create-back")
		click("#create-back")
		wait("preserve choices on back "+lang, `createPage===0 && selectedTools('create').join(',')==='browser,desktop'`)
		click("#create-cancel")
		click("#tab-admin")
		wait("management after closing new sandbox", `!q('#create-dialog').open && q('#view-admin:not([hidden]) select option[value="en-US"]')`)
	}
	call("Runtime.enable", nil)
	call("Page.navigate", map[string]any{"url": url})
	wait("Chinese management tab after delayed recovery", `document.documentElement.lang==='zh-CN' && q('#tab-admin[aria-selected="true"]') && q('#view-admin:not([hidden]) select option[value="en-US"]')`)
	wait("Chinese sandbox list", `q('.sidebar-sandbox')`)
	eval(`q('#tab-setup').click(); state.egresses=[{name:'Only route',id:'node-test'}];renderEnvironment()`)
	wait("one node selected before WSL", `q('#env-route-select')?.value==='node-test' && !q('#env-route-select')?.disabled`)
	eval(`q('#env-transfer-rootfs').closest('li').querySelector('button').click()`)
	wait("rootfs visible progress, bytes, ETA and route", `q('#env-transfer-rootfs progress')?.position===0.25 && text('#env-transfer-rootfs').includes('25%') && text('#env-transfer-rootfs').includes('Only route') && text('#env-transfer-rootfs').includes('预计剩余') && q('#env-route-select').disabled`)
	eval(`q('#tab-sandboxes').click();q('#tab-setup').click()`)
	wait("rootfs verification after changing tabs", `text('#env-transfer-rootfs').includes('正在校验文件')`)
	wait("install is not marked done at download completion", `text('#env-transfer-rootfs').includes('正在安装') && state.envBusy`)
	wait("rootfs complete", `text('#env-transfer-rootfs').includes('安装完成') && !state.envBusy`)
	eval(`state.egresses=[{name:'A',id:'a'},{name:'B',id:'b'}];renderEnvironment()`)
	wait("stale node requires new selection", `q('#env-route-select').value==='-'`)
	eval(`const sel=q('#env-route-select');sel.value='b';sel.dispatchEvent(new Event('change'));q('#env-transfer-rootfs').closest('li').querySelector('button').click()`)
	wait("failed route shows offline import button", `q('#env-transfer-rootfs button') && text('#env-transfer-rootfs').includes('selected route unavailable') && !state.envBusy`)
	eval(`q('#env-transfer-rootfs button').click()`)
	wait("offline import shortcut", `document.activeElement===q('#setup-rootfs')`)
	eval(`state.egresses=[]; state.downloadRoute=null; state.transfer=null;renderEnvironment();q('#tab-admin').click()`)
	eval(`const proof=el('div',{id:'country-render-test'}); document.body.append(proof);
for(const country_code of ['JP','US']) {
 const ip='203.0.113.8',node=el('span',{text:ip});proof.append(node);
 markExitIP(node,{ok:true,source:'sandbox-strict',ip,country_code});
}
`)
	wait("both local flags decoded by Chromium before their addresses", `q('#country-render-test').children.length===2 && [...q('#country-render-test').children].every(n=>n.firstElementChild?.tagName==='IMG'&&n.firstElementChild.complete&&n.firstElementChild.naturalWidth>0&&n.firstElementChild.offsetWidth===16&&n.textContent==='203.0.113.8')`)
	eval(`q('#country-render-test').remove()`)
	eval(`q('.sidebar-sandbox').click()`)
	wait("Chinese sandbox details", `q('#detail-dialog[open]') && text('#detail-tabs').includes('总览') && text('#detail-body').includes('资源占用')`)
	checkResourceControls("zh-CN")
	checkFooter("zh-CN")
	eval(`q('#view-admin option[value="en-US"]').parentElement.value='en-US';[...q('#view-admin').querySelectorAll('button')].find(b=>b.textContent==='保存设置').click()`)
	wait("saved language, admin tab and token survive delayed admin registration", `document.documentElement.lang==='en-US' && location.hash.startsWith('#tab=admin&token=') && q('#tab-admin[aria-selected="true"]') && text('#page-title')==='Management' && text('#view-admin').toLowerCase().includes('preferences') && q('#view-admin:not([hidden]) option[value="en-US"]:checked')`)
	checkEnglish()
	eval("q('#tab-sandboxes').click()")
	wait("English dashboard and untranslated user name", `q('#view-sandboxes:not([hidden])') && text('#tab-sandboxes')==='Dashboard' && text('#new-sandbox')==='New sandbox' && text('.sidebar-sandbox-name')==='新建沙箱' && text('.sandbox-name')==='新建沙箱' && text('.sandbox-avatar')==='新'`)
	for _, width := range []int{820, 960, 1120, 1280, 1440, 1680} {
		call("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": 750, "deviceScaleFactor": 1, "mobile": false})
		actual := eval(`let row=q('.sidebar-sandbox'), ip=q('.sidebar-sandbox-ip'), name=q('.sidebar-sandbox-name');
const clipped=['.topbar','.topbar-actions','.sidebar-top','.status-bar','.content','.sidebar-scroll'].filter(s=>q(s).scrollWidth>q(s).clientWidth+1);
if(clipped.length) return 'overflow '+clipped.join(',');
if(!ip||!name||q('.sidebar-account')||row.offsetHeight<60||ip.getBoundingClientRect().top<name.getBoundingClientRect().bottom) return 'row';
let s={id:'a',status:'running',egress_id:'new'}, item={sandbox_id:'a',egress_id:'new',ip:'203.0.113.1',ok:true};
let old=state.liveExit;state.liveExit={by_sandbox:{a:item}};
try {if(sidebarAddress(s)!==item.ip||sidebarAddress({...s,status:'stopped'})===item.ip||sidebarAddress({...s,egress_id:'other'})===item.ip)return 'route';item.stale=true;if(sidebarAddress(s)===item.ip)return 'stale';}finally{state.liveExit=old}
return 'ok'`)
		if actual != "ok" {
			t.Errorf("workbench width %d: %s", width, actual)
		} else {
			t.Logf("sidebar and workbench layout passed at %d px", width)
		}
	}
	call("Emulation.clearDeviceMetricsOverride", map[string]any{})
	checkEnglish()
	eval("q('#tab-setup').click()")
	wait("English settings", `text('#page-title')==='Settings' && text('#view-setup').toLowerCase().includes('environment and installation')`)
	checkEnglish()
	eval(`state.egresses=[{name:'First',id:'node-test'},{name:'Second',id:'two'}]; state.downloadRoute=null;renderEnvironment()`)
	wait("multiple nodes require a selection", `q('#env-route-select').value==='-'`)
	eval(`q('#env-optional summary').click()`)
	wait("optional browser setup", `q('#env-optional').open`)
	eval(`const sel=q('#env-route-select');sel.value='node-test';sel.dispatchEvent(new Event('change'));q('#env-transfer-browser').closest('li').querySelector('button').click()`)
	wait("English engine progress", `q('#env-transfer-browser progress')?.position===0.25 && text('#env-transfer-browser').includes('Downloading')`)
	for _, width := range []int{780, 960, 1300} {
		call("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": 750, "deviceScaleFactor": 1, "mobile": false})
		if actual := eval(`return ['#env-route','#env-wizard','#env-transfer-browser'].filter(s=>q(s).scrollWidth>q(s).clientWidth+1).join(',')`); actual != "" {
			t.Fatalf("download overflow at %d: %s", width, actual)
		}
	}
	wait("engine installed", `text('#env-transfer-browser').includes('Installed') && !state.envBusy`)
	eval(`state.egresses=[]; state.downloadRoute=null;state.transfer=null;renderEnvironment()`)
	eval("q('.sidebar-sandbox').click()")
	wait("English sandbox details and untranslated title", `q('#detail-dialog[open]') && text('#detail-title')==='新建沙箱' && text('#detail-tabs').includes('Overview') && text('#detail-body').toLowerCase().includes('resource usage')`)
	checkEnglish()
	checkResourceControls("en-US")
	checkFooter("en-US")
}
