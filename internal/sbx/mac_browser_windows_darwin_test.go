package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Exercise ShowBrowser's production process, listener, route and database
// checks. The real bundled sing-box has only one outbound, the loopback
// SOCKS responder. No external resolver, direct route or guest is needed.
func startBrowserShowRoute(t *testing.T, p Paths, sb *Sandbox, upstream int) (*Service, Ports) {
	t.Helper()
	db, err := OpenStore(filepath.Join(p.Roaming, "state.db"))
	r34must(t, err)
	t.Cleanup(func() { db.Close() })
	s := &Service{Paths: p, Store: db}
	return s, addMacShowRoute(t, s, sb, upstream)
}

func addMacShowRoute(t *testing.T, s *Service, sb *Sandbox, upstream int) Ports {
	t.Helper()
	p, db := s.Paths, s.Store
	eg := &Egress{ID: NewEgressID(), Name: "local check", CreatedAt: now(), UpdatedAt: now()}
	out := map[string]any{"type": "socks", "version": "5", "server": "127.0.0.1", "server_port": upstream}
	eg.ProxyConfigJSON = jsonText(out)
	r34must(t, db.CreateEgress(eg))
	sb.CustomEgressID = eg.ID
	sb.ProxyConfigJSON = eg.ProxyConfigJSON
	r34must(t, db.CreateSandbox(sb))
	r34must(t, s.writeKernelSetting(sb.ID, KernelSingbox))
	ports, err := p.EnsurePorts(sb.ID)
	r34must(t, err)
	out["tag"] = "proxy-out"
	user, password := vmSocksCredential(sb)
	cfg := map[string]any{
		"experimental": map[string]any{"clash_api": map[string]any{
			"external_controller": fmt.Sprintf("127.0.0.1:%d", ports.ClashAPI),
			"secret":              clashSecret(sb),
		}},
		"inbounds": []singboxInbound{
			{Type: "socks", Tag: "browser-socks-in", Listen: "127.0.0.1", ListenPort: ports.BrowserSocks},
			{Type: "mixed", Tag: GuestInboundTag, Listen: "127.0.0.1", ListenPort: ports.VMSocks,
				Users: []map[string]any{{"username": user, "password": password}}},
		},
		"outbounds": []map[string]any{out},
		"route":     map[string]any{"final": "proxy-out"},
	}
	config := filepath.Join(p.BrowserDir(sb.ID), "host-singbox.json")
	r34must(t, os.WriteFile(config, []byte(jsonText(cfg)), 0600))
	core := bundledAsset("sing-box")
	if core == "" {
		t.Fatal("missing bundled sing-box")
	}
	px, err := StartProxy(t.Context(), core, config, ports, WithProxyIdentity(sb.ID, proxyGeneration(sb), proxyRoleSingbox))
	r34must(t, err)
	t.Cleanup(func() {
		if err := px.Stop(); err != nil {
			t.Error(err)
		}
	})
	r34must(t, s.verifyLaunchRoute(sb, ports))
	sb.Status = StatusRunning
	r34must(t, db.SaveSandbox(sb))
	return ports
}

func TestMacBundledBrowserShowSelection(t *testing.T) {
	sb := &Sandbox{ID: "a", CreatedAt: "current"}
	req := browserLocaleRequest{PID: 7, Created: 7501}
	windows := []macBrowserWindow{
		{id: 1, state: "minimized", tabs: []string{"x"}},
		{id: 2, state: "normal", tabs: []string{"y", "z"}},
	}
	first, second := windows[0].identity(sb, req), windows[1].identity(sb, req)
	for _, tc := range []struct {
		views []macBrowserWindow
		pick  *clientWindowID
		want  clientWindowID
	}{{windows, nil, second}, {windows[:1], nil, first}, {windows, &first, first}} {
		if got, err := selectMacBrowserWindow(sb, req, tc.views, tc.pick); err != nil || got != tc.want {
			t.Fatalf("wrong window selection: %v", err)
		}
	}
	if _, err := selectMacBrowserWindow(sb, req, nil, nil); !errors.Is(err, errBrowserShowNoWindow) {
		t.Fatalf("empty selection: %v", err)
	}
	for _, change := range []func(*clientWindowID){
		func(id *clientWindowID) { id.box = "b" },
		func(id *clientWindowID) { id.created = "previous" },
		func(id *clientWindowID) { id.pid++ },
		func(id *clientWindowID) { id.born++ },
		func(id *clientWindowID) { id.cookie++ },
	} {
		other := second
		change(&other)
		if _, err := selectMacBrowserWindow(sb, req, windows, &other); !errors.Is(err, errBrowserShowChanged) {
			t.Fatalf("foreign or stale window fell back to a different window: %v", err)
		}
	}
}

func TestMacBundledBrowserSingleWindowHistory(t *testing.T) {
	sb := &Sandbox{ID: "a", CreatedAt: "now"}
	req := browserLocaleRequest{PID: 7, Created: 7001}
	window := macBrowserWindow{id: 22, tabs: []string{"first"}}
	view := window.identity(sb, req)
	var h macWindowHistory
	if h.offScreen(view, 1, 0, "maximized", false) {
		t.Fatal("headless or never-visible window identified as minimized")
	}
	for _, state := range []string{"normal", "maximized"} {
		if h.offScreen(view, 1, 1, state, false) || !h.offScreen(view, 1, 0, state, false) {
			t.Fatal("missed a previously visible, single hidden window", state)
		}
		if h.offScreen(view, 1, -1, state, false) || h.offScreen(view, 1, 0, state, true) ||
			h.offScreen(view, 1, 0, "fullscreen", false) || h.offScreen(view, 1, 0, "", false) {
			t.Fatal("unverified window, app hiding or fullscreen transition treated as minimization")
		}
	}
	for _, change := range []func(*clientWindowID){
		func(id *clientWindowID) { id.box = "other" },
		func(id *clientWindowID) { id.created = "previous" },
		func(id *clientWindowID) { id.pid++ },
		func(id *clientWindowID) { id.born++ },
		func(id *clientWindowID) { id.view.Handle++ },
		func(id *clientWindowID) { id.cookie++ },
	} {
		changed := view
		change(&changed)
		h.offScreen(view, 1, 1, "maximized", false)
		if h.offScreen(changed, 1, 0, "maximized", false) {
			t.Fatal("reused a different window's visibility")
		}
	}
	for _, counts := range [][2]int{{2, 0}, {2, 1}, {1, 2}, {0, 0}} {
		h.offScreen(view, 1, 1, "maximized", false)
		if h.offScreen(view, counts[0], counts[1], "maximized", false) || h.offScreen(view, 1, 0, "maximized", false) {
			t.Fatal("ambiguous window count kept a stale visibility record", counts)
		}
	}
}

func TestMacBundledBrowserShowLocks(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("inactive")
	r34must(t, s.Store.CreateSandbox(sb))
	check := func(want error) {
		t.Helper()
		if err := s.ShowBrowser(t.Context(), sb.ID); !errors.Is(err, want) {
			t.Fatalf("ShowBrowser returned %v, expected %v", err, want)
		}
	}
	check(errBrowserShowMissing)
	s.browserMu.Lock()
	check(ErrSandboxOpBusy)
	s.browserMu.Unlock()
	dir := s.Paths.BrowserDir(sb.ID)
	r34must(t, os.MkdirAll(dir, 0700))
	r34must(t, os.WriteFile(filepath.Join(dir, browserPIDFile), []byte("invalid"), 0600))
	release, err := s.acquireSandboxOpLock(sb.ID, "check", "")
	r34must(t, err)
	check(ErrSandboxOpBusy)
	r34must(t, release())
	release, err = acquireBrowserProfileLock(dir, "check", "")
	r34must(t, err)
	check(ErrSandboxOpBusy)
	r34must(t, release())
	check(errBrowserShowIdentity)
	s.setBrowserCloseMark(sb.ID, &browserCloseMark{Pending: true})
	check(errBrowserShowClosing)
}

// WindowServer can remove the window from its on-screen list before AppKit
// finishes minimizing it. Wait for two consecutive matching samples after the
// transition. The original process, pipe, tab set and window must all survive.
func requireMacBrowserView(t *testing.T, parent context.Context, s *Service, sb *Sandbox, c *browserControl, view clientWindowID, want string, screens int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	w := browserDocumentWatch{session: c.session}
	stable := 0
	for {
		r34must(t, c.req.verify())
		if c.req.control() != c || s.macWindowControl(sb) != c || !c.ready.Load() {
			t.Fatal("browser ownership changed during the window transition")
		}
		rows := s.macBrowserWindows(ctx, sb)
		state := ""
		if len(rows) > 0 {
			if len(rows) != 1 || rows[0].id != view {
				t.Fatal("browser window or its original tab set changed during the transition")
			}
			state = rows[0].State
		}
		bounds := macWindowBounds(ctx, &w, uint32(view.view.Handle))
		visible := macBrowserScreens(c.req.PID, 0)
		// On macOS a minimized zoomed window retains its maximized bounds.
		// Accept that representation only after the same original window
		// was proven on-screen and its native visibility loss was confirmed.
		consistent := want == "visible" && macVisibleBounds(bounds)
		if want == "hidden" {
			consistent = bounds == "minimized"
			if raw, ok := macWindowHistories.Load(c); ok && !consistent {
				h := raw.(*macWindowHistory)
				h.mu.Lock()
				consistent = h.seen == view && len(rows) == 1 && visible == 0 && (bounds == "normal" || bounds == "maximized")
				h.mu.Unlock()
			}
		}
		if state == want && visible == screens && consistent && !macBrowserHidden(c.req.PID, false) {
			stable++
			if stable >= 2 {
				r34must(t, c.req.verify())
				t.Logf("Same managed window confirmed %s, bounds=%s, WindowServer=%d", state, bounds, visible)
				return
			}
		} else {
			stable = 0
		}
		select {
		case <-ctx.Done():
			t.Fatalf("window never settled as %s: count=%d, state=%q, bounds=%q, WindowServer=%d, app hidden=%t", want, len(rows), state, bounds, visible, macBrowserHidden(c.req.PID, false))
		case <-time.After(120 * time.Millisecond):
		}
	}
}

// Only the remaining managed window in the GUI run is minimized. Require
// both WindowServer and the private pipe to confirm the same window returns.
func checkMacBrowserRestore(t *testing.T, s *Service, sb *Sandbox, c *browserControl) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	rows := s.macBrowserWindows(ctx, sb)
	if len(rows) != 1 || rows[0].State != "visible" {
		t.Fatal("could not identify the remaining visible browser window")
	}
	view := rows[0].id
	requireMacBrowserView(t, ctx, s, sb, c, view, "visible", 1)
	w := browserDocumentWatch{session: c.session}
	if !w.call(ctx, "", "Browser.setWindowBounds", map[string]any{
		"windowId": view.view.Handle, "bounds": map[string]string{"windowState": "minimized"}}, &struct{}{}) {
		t.Fatal("could not minimize the managed test window")
	}
	requireBrowserScreens(t, c.req, 0)
	requireMacBrowserView(t, ctx, s, sb, c, view, "hidden", 0)
	r34must(t, s.ShowBrowser(ctx, sb.ID))
	requireBrowserScreens(t, c.req, 1)
	requireMacBrowserView(t, ctx, s, sb, c, view, "visible", 1)
	t.Log("WindowServer confirmed minimize and ShowBrowser restore of the same managed window")
}

// Called after the packaged Chromium has loaded the local SOCKS fixture and
// created a second window. Uses the real private pipe, with no public port.
func checkMacBrowserWindows(t *testing.T, s *Service, sb *Sandbox, c *browserControl) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	rows := s.macBrowserWindows(ctx, sb)
	if len(rows) != 2 || rows[0].id == rows[1].id {
		t.Fatalf("expected two distinct browser windows, got %d", len(rows))
	}
	if n := len(s.macBrowserWindows(ctx, &Sandbox{ID: "other-sandbox"})); n != 0 {
		t.Fatal("foreign browser exposed")
	}
	r34must(t, s.ShowBrowser(ctx, sb.ID))
	if shown := s.macBrowserWindows(ctx, sb); len(shown) != 2 || shown[0].id != rows[0].id || shown[1].id != rows[1].id {
		t.Fatal("ShowBrowser replaced or opened a window")
	}
	t.Log("ShowBrowser verified the live sandbox route and preserved both existing windows")
	wrong := rows[0].id
	wrong.cookie++
	if e := c.macWindowAction(ctx, sb, wrong, true); !errors.Is(e, errClientWindowChanged) {
		t.Fatal("stale selection accepted")
	}
	wrong = rows[1].id
	wrong.box = "foreign"
	if e := c.macWindowAction(ctx, sb, wrong, false); !errors.Is(e, errClientWindowChanged) {
		t.Fatal("foreign window accepted")
	}
	r34must(t, s.controlMacBrowserWindow(ctx, rows[1].id, false))
	var tab struct{ TargetID string }
	r34must(t, json.Unmarshal(c.session.send("Target.createTarget", map[string]any{"url": "about:blank"}), &tab))
	if tab.TargetID == "" {
		t.Fatal("failed to create extra tab")
	}
	views, e := c.macWindowList(ctx)
	r34must(t, e)
	if len(views) != 2 {
		t.Fatalf("expected two browser windows after opening new tab, got %d", len(views))
	}
	var target, keep, old clientWindowID
	for i, v := range views {
		if len(v.tabs) == 2 {
			target = v.identity(sb, c.req)
			old = rows[i].id
		} else {
			keep = v.identity(sb, c.req)
		}
	}
	if old == target || target.box == "" || keep.box == "" {
		t.Fatal("new tab did not invalidate the previous close request")
	}
	if e := c.macWindowAction(ctx, sb, old, true); !errors.Is(e, errClientWindowChanged) {
		t.Fatal("old selection closed a changed window")
	}
	r34must(t, c.macWindowAction(ctx, sb, target, true))
	after := s.macBrowserWindows(ctx, sb)
	if len(after) != 1 || after[0].id != keep {
		t.Fatal("wrong browser window closed")
	}
	if e := c.macWindowAction(ctx, sb, target, true); !errors.Is(e, errClientWindowChanged) {
		t.Fatal("closed window accepted twice")
	}
	r34must(t, c.macWindowAction(ctx, sb, keep, false))
	t.Log("Verified single-window focus and multi-tab close, sibling preservation and stale selection rejection")
}
