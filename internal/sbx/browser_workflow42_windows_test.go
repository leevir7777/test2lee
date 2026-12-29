//go:build windows

package sbx

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Opt-in, visible Chromium test. Only the distribution's running state and
// the choice of the HTTPS probe endpoint are synthetic. Both sing-box cores,
// their authenticated controllers, the browser processes, native bookmark
// stores and private pipes are real. No WSL or remote node is required.
const workflowPage42 = "http://lee-check.invalid/route"
const workflowMarker42 = "https://bookmarks42.invalid/only-in-a"

type workflowBox42 struct {
	s       *Service
	sb      *Sandbox
	ports   Ports
	tls     *httptest.Server
	offline atomic.Bool
	hits    atomic.Int32
	req     browserLocaleRequest
	cdp     *tzCDP
}

// This is the only outbound in the temporary sing-box config. It implements
// one synthetic site and one fixed loopback TLS destination. Never dial an
// address supplied by the peer, resolve a name or forward other traffic.
func (b *workflowBox42) accept(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	var buf [260]byte
	read := func(n int) bool { _, e := io.ReadFull(c, buf[:n]); return e == nil }
	if !read(2) || buf[0] != 5 || !read(int(buf[1])) {
		return
	}
	_, _ = c.Write([]byte{5, 0})
	if !read(4) || buf[0] != 5 || buf[1] != 1 {
		return
	}
	var host string
	switch buf[3] {
	case 1:
		if !read(4) {
			return
		}
		host = net.IP(buf[:4]).String()
	case 3:
		if !read(1) {
			return
		}
		n := int(buf[0])
		if !read(n) {
			return
		}
		host = string(buf[:n])
	default:
		return
	}
	if !read(2) {
		return
	}
	port := int(buf[0])*256 + int(buf[1])
	secure := host == "127.0.0.1" && port == b.tls.Listener.Addr().(*net.TCPAddr).Port
	if b.offline.Load() || !secure && (host != "lee-check.invalid" || port != 80) {
		_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	if secure {
		up, err := net.DialTimeout("tcp4", b.tls.Listener.Addr().String(), time.Second)
		if err != nil {
			return
		}
		defer up.Close()
		_ = up.SetDeadline(time.Now().Add(5 * time.Second))
		go func() { _, _ = io.Copy(up, c); up.Close() }()
		_, _ = io.Copy(c, up)
		return
	}
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	defer req.Body.Close()
	if req.Host != "lee-check.invalid" || req.URL.Path != "/route" {
		return
	}
	body := "<html><head><title>" + b.sb.Name + "</title></head><body>Lee browser QA</body></html>"
	b.hits.Add(1)
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func newWorkflowBox42(t *testing.T, ctx context.Context, s *Service, core, name, seed string) *workflowBox42 {
	t.Helper()
	sb := NewSandbox(name)
	sb.Status, sb.FingerprintSeed, sb.Locale, sb.Timezone = StatusRunning, seed, "en_US.UTF-8", "Asia/Tokyo"
	b := &workflowBox42{s: s, sb: sb}
	b.tls = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, name) }))
	t.Cleanup(b.tls.Close)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go b.accept(c)
		}
	}()
	outbound := map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": ln.Addr().(*net.TCPAddr).Port, "version": "5"}
	node := &Egress{ID: "eg_" + randomHex(8), Name: name, ProxyConfigJSON: jsonText(outbound), CreatedAt: now(), UpdatedAt: now()}
	sb.CustomEgressID, sb.ProxyConfigJSON = node.ID, node.ProxyConfigJSON
	r34must(t, s.Store.CreateEgress(node))
	r34must(t, s.Store.CreateSandbox(sb))
	r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox))
	b.ports, err = s.Paths.EnsurePorts(sb.ID)
	r34must(t, err)
	dir := s.Paths.BrowserDir(sb.ID)
	config := filepath.Join(dir, "host-singbox.json")
	outbound["tag"] = "proxy-out"
	// No direct or DNS outbound. The only upstream is the local fixture.
	data := map[string]any{
		"inbounds": []singboxInbound{
			{Type: "socks", Tag: "browser-socks-in", Listen: "127.0.0.1", ListenPort: b.ports.BrowserSocks},
			{Type: "mixed", Tag: GuestInboundTag, Listen: "127.0.0.1", ListenPort: b.ports.VMSocks, Users: []map[string]any{{"username": "test", "password": randomHex(12)}}},
		},
		"outbounds":    []any{outbound},
		"route":        map[string]any{"final": "proxy-out"},
		"experimental": map[string]any{"clash_api": map[string]any{"external_controller": fmt.Sprintf("127.0.0.1:%d", b.ports.ClashAPI), "secret": clashSecret(sb)}},
	}
	r34must(t, os.WriteFile(config, []byte(jsonText(data)), 0600))
	proc, err := StartProxy(ctx, core, config, b.ports, WithProxyIdentity(sb.ID, proxyGeneration(sb), proxyRoleSingbox))
	r34must(t, err)
	t.Cleanup(func() {
		if err := proc.Stop(); err != nil {
			t.Error(err)
		}
	})
	r34must(t, s.verifyLaunchRoute(sb, b.ports))
	t.Cleanup(func() { b.close(t) })
	return b
}

// Use only the original pipe for shutdown.
func (b *workflowBox42) close(t *testing.T) {
	t.Helper()
	if b.cdp == nil {
		return
	}
	conn := b.cdp
	b.cdp = nil
	if b.req.ownsPipe() {
		conn.send("Browser.close", nil)
	}
	conn.close()
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if !processAlive(b.req.PID) {
			return
		}
	}
	t.Error("temporary browser did not close gracefully")
}

func (b *workflowBox42) open(t *testing.T, ctx context.Context) {
	t.Helper()
	p, err := b.s.OpenBrowser(ctx, b.sb.ID, nil)
	r34must(t, err)
	if p != b.ports {
		t.Fatal("browser returned different ports")
	}
	dir := b.s.Paths.BrowserDir(b.sb.ID)
	if b.cdp == nil {
		engine, err := b.s.selectedEngine(b.sb)
		r34must(t, err)
		pid, _ := browserRecord(dir)
		b.req = browserLocaleRequest{PID: pid, Created: processCreationMS(pid), Debug: p.Debug, Exe: engine.Exe, Want: expectedBrowserLaunch(b.sb, browserProfileDir(b.s.Paths, b.sb.ID), p)}
		r34must(t, b.req.verify())
		b.cdp = b.req.control().session
	}
	r34must(t, b.req.verify())
	if !browserLocaleReady(dir, b.req.PID, p.Debug) {
		t.Fatal("wrong browser or missing private session")
	}
}

// Inspect only this temporary browser. Map each page target to its native
// window and reject a new tab masquerading as a separate window.
func (b *workflowBox42) windows(t *testing.T, count int) map[string]int {
	t.Helper()
	if !b.req.ownsPipe() {
		t.Fatal("lost temporary browser ownership")
	}
	var list struct {
		TargetInfos []struct{ TargetID, Type string }
	}
	r34must(t, json.Unmarshal(b.cdp.send("Target.getTargets", nil), &list))
	ids := map[string]int{}
	seen := map[int]bool{}
	for _, page := range list.TargetInfos {
		if page.Type != "page" {
			continue
		}
		var window struct{ WindowID int }
		r34must(t, json.Unmarshal(b.cdp.send("Browser.getWindowForTarget", map[string]any{"targetId": page.TargetID}), &window))
		if window.WindowID == 0 || seen[window.WindowID] {
			t.Fatal("missing or duplicate native window")
		}
		seen[window.WindowID] = true
		ids[page.TargetID] = window.WindowID
	}
	if len(ids) != count {
		t.Fatalf("expected %d distinct windows, got %d", count, len(ids))
	}
	return ids
}

func (b *workflowBox42) attach(t *testing.T, id string) string {
	t.Helper()
	b.cdp.mu.Lock()
	defer b.cdp.mu.Unlock()
	for session, page := range b.cdp.pages {
		if page.targetID == id {
			return session
		}
	}
	t.Fatal("target is not bound to this pipe")
	return ""
}

func (b *workflowBox42) navigate(t *testing.T, session, target string) {
	t.Helper()
	if target != "chrome://bookmarks/" && target != workflowPage42+"?second" {
		t.Fatal("non-fixture navigation")
	}
	var out struct{ FrameID, ErrorText string }
	r34must(t, json.Unmarshal(b.cdp.sendSession(session, "Page.navigate", map[string]any{"url": target}), &out))
	if out.FrameID == "" || out.ErrorText != "" {
		t.Fatal("temporary navigation failed")
	}
}

func (b *workflowBox42) read(t *testing.T, session, expression string) string {
	t.Helper()
	for deadline := time.Now().Add(7 * time.Second); time.Now().Before(deadline); time.Sleep(75 * time.Millisecond) {
		raw := b.cdp.sendSession(session, "Runtime.evaluate", map[string]any{"expression": expression, "returnByValue": true, "awaitPromise": true})
		var reply struct{ Result struct{ Value string } }
		if json.Unmarshal(raw, &reply) == nil && reply.Result.Value != "" {
			return reply.Result.Value
		}
	}
	t.Fatal("timeout reading temporary browser page")
	return ""
}

func (b *workflowBox42) bookmark(t *testing.T, session string, add bool, want int) {
	t.Helper()
	b.navigate(t, session, "chrome://bookmarks/")
	if b.read(t, session, `location.protocol==="chrome:" && document.readyState==="complete" && document.querySelector("bookmarks-app") && chrome.bookmarks?.getTree ? "ready" : ""`) != "ready" {
		t.Fatal("bookmark manager unavailable")
	}
	// Mutate exactly once. Polling a creation expression risks duplicates.
	const api = `(async()=>{const bar=(await chrome.bookmarks.getTree())[0].children[0];`
	if add {
		raw := b.cdp.sendSession(session, "Runtime.evaluate", map[string]any{"expression": api + `return (await chrome.bookmarks.create({parentId:bar.id,title:"Temporary QA",url:"` + workflowMarker42 + `"})).url})()`, "returnByValue": true, "awaitPromise": true})
		var reply struct{ Result struct{ Value string } }
		if json.Unmarshal(raw, &reply) != nil || reply.Result.Value != workflowMarker42 {
			t.Fatal("native bookmark creation failed")
		}
	}
	result := b.read(t, session, api+`return bar.children.length+"|"+bar.children.filter(x=>x.url==="`+workflowMarker42+`").length})()`)
	if result != fmt.Sprintf("%d|%d", 3+want, want) {
		t.Fatalf("unexpected native bookmark counts %s", result)
	}
}

func TestBrowserWorkflow42Windows(t *testing.T) {
	if os.Getenv("LEE_QA_BROWSER42") != "1" {
		t.Skip("opt in to temporary visible browser windows")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source := Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")}
	engine, err := FindEngine(source)
	r34must(t, err)
	r34must(t, checkBrowserLaunchEngine(engine))
	if !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") {
		t.Fatal("expected independent Lee browser")
	}
	core := filepath.Join(source.Local, "host-tools", "sing-box", "sing-box.exe")
	if rt := os.Getenv("LEE_TEST_RUNTIME_BIN"); rt != "" {
		core = filepath.Join(rt, "sing-box-windows-amd64.exe")
	}
	s := newV030Service(t)
	if sameBrowserProfilePath(s.Paths.Local, source.Local) {
		t.Fatal("test directory is not isolated")
	}
	r34must(t, installEngine(s.Paths, filepath.Dir(engine.Exe), engine.Version))
	a := newWorkflowBox42(t, ctx, s, core, "boxA", "1234")
	b := newWorkflowBox42(t, ctx, s, core, "boxB", "5678")
	s.runtime = &Runtime{Paths: s.Paths, runningFn: func(name string) (bool, error) { return name == a.sb.DistroName() || name == b.sb.DistroName(), nil }}
	oldHook, oldPages := r07BrowserDataPlaneHook, LaunchURLs
	t.Cleanup(func() { r07BrowserDataPlaneHook, LaunchURLs = oldHook, oldPages })
	LaunchURLs = []string{workflowPage42}
	r07BrowserDataPlaneHook = func(ctx context.Context, sb *Sandbox, p Ports) GuestDataPlaneResult {
		for _, box := range []*workflowBox42{a, b} {
			if sb.ID == box.sb.ID && p == box.ports {
				conf := box.tls.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				return probeSOCKS5HTTPS(ctx, fmt.Sprintf("127.0.0.1:%d", p.BrowserSocks), "", "", box.tls.URL, box.sb.Name, conf, 4*time.Second)
			}
		}
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed}
	}
	first := func(box *workflowBox42) string {
		box.open(t, ctx)
		for id := range box.windows(t, 1) {
			return box.attach(t, id)
		}
		t.Fatal("no first page")
		return ""
	}
	const profile = `[document.title,localStorage.getItem("qa42"),globalThis.__LEE_FP__?.seed,navigator.language,Intl.DateTimeFormat().resolvedOptions().timeZone,navigator.hardwareConcurrency,screen.width,screen.height].join("|")`
	page := func(expr string) string {
		return `location.hostname==="lee-check.invalid" && document.readyState==="complete" && globalThis.__LEE_FP__?.seed ? (` + expr + `) : ""`
	}
	one := first(a)
	expected := a.read(t, one, page(`localStorage.setItem("qa42","marker"),`+profile))
	if !strings.HasPrefix(expected, "boxA|marker|1234|en-US|Asia/Tokyo|") {
		t.Fatal("first page or fingerprint mismatch")
	}
	old := a.windows(t, 1)
	a.open(t, ctx)
	two := ""
	opened := a.windows(t, 2)
	for id, window := range opened {
		if old[id] == 0 {
			two = a.attach(t, id)
		} else if old[id] != window {
			t.Fatal("initial window changed")
		}
	}
	if two == "" || a.read(t, one, page(profile)) != expected {
		t.Fatal("first page not preserved")
	}
	a.navigate(t, two, workflowPage42+"?second")
	if a.read(t, two, page(profile)) != expected || a.hits.Load() < 2 {
		t.Fatal("new window has different profile or route")
	}
	t.Log("Service.OpenBrowser produced two distinct windows with one PID, storage, language, zone, device and verified local route")
	a.bookmark(t, one, true, 1)
	a.bookmark(t, two, false, 1)
	other := first(b)
	if b.req.PID == a.req.PID || !strings.HasPrefix(b.read(t, other, page(profile)), "boxB||5678|en-US|Asia/Tokyo|") || b.hits.Load() < 1 {
		t.Fatal("cross-sandbox profile or route leak")
	}
	b.bookmark(t, other, false, 0)
	t.Log("live native bookmark propagated between A windows and was absent in independent browser B")
	a.offline.Store(true)
	_, err = s.OpenBrowser(ctx, a.sb.ID, nil)
	if err == nil || !strings.Contains(err.Error(), "proxy_unavailable") || s.verifyLaunchRoute(a.sb, a.ports) != nil {
		t.Fatal("dead data plane was not rejected with a healthy controller")
	}
	for id, window := range a.windows(t, 2) {
		if opened[id] != window {
			t.Fatal("failed open disturbed the original pages")
		}
	}
	b.windows(t, 1)
	t.Log("offline SOCKS route denied new window and retained both existing windows plus independent peer")
	a.offline.Store(false)
	a.close(t)
	report, err := s.GetBookmarks(a.sb.ID)
	r34must(t, err)
	if !report.Available || report.Count != 4 {
		t.Fatal("saved native bookmarks unavailable in Lee")
	}
	reopened := first(a)
	if a.read(t, reopened, page(profile)) != expected {
		t.Fatal("reopening lost browser storage")
	}
	a.bookmark(t, reopened, false, 1)
	t.Log("Lee bookmark report and native manager agreed after close and relaunch")
}
