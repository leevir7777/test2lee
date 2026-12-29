package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"time"
)

// A window belongs to the browser process holding our inherited pipe. Never
// attach to a port or use an application name, a title or an AppleScript.
type macBrowserWindow struct {
	id    uint32
	state string
	tabs  []string
}

func (v macBrowserWindow) identity(sb *Sandbox, req browserLocaleRequest) clientWindowID {
	// A tab can be moved or replaced while the user confirms a close. Invalidate
	// that selection if the set changed. Never send target IDs to the webview.
	digest := sha256.Sum256([]byte(strings.Join(v.tabs, "\x00")))
	return clientWindowID{box: sb.ID, created: sb.CreatedAt, kind: "browser", pid: req.PID, born: req.Created,
		view: browserUpdateWindow{Handle: uintptr(v.id)}, cookie: uintptr(binary.BigEndian.Uint64(digest[:8]))}
}

func (s *Service) macWindowControl(sb *Sandbox) *browserControl {
	dir := s.Paths.BrowserDir(sb.ID)
	pid, started := browserRecord(dir)
	if pid <= 0 || started <= 0 {
		return nil
	}
	ports, e := s.Paths.LookupPorts(sb.ID)
	if e != nil || ports.Debug <= 0 {
		return nil
	}
	c := browserControlFor(dir, pid, ports.Debug)
	if c == nil || !c.ready.Load() || c.req.Created/1000 != started || c.req.verify() != nil {
		return nil
	}
	return c
}

func macWindowForTarget(ctx context.Context, w *browserDocumentWatch, target string) (uint32, string) {
	var b struct {
		WindowID uint32
		Bounds   struct{ WindowState string }
	}
	if !w.call(ctx, "", "Browser.getWindowForTarget", map[string]any{"targetId": target}, &b) {
		return 0, ""
	}
	return b.WindowID, b.Bounds.WindowState
}

func (c *browserControl) macWindowList(ctx context.Context) ([]macBrowserWindow, error) {
	var list struct {
		TargetInfos []struct{ Type, Subtype, TargetID string }
	}
	w := browserDocumentWatch{session: c.session}
	if !w.call(ctx, "", "Target.getTargets", nil, &list) || list.TargetInfos == nil {
		return nil, errClientWindowChanged
	}
	byID := map[uint32]*macBrowserWindow{}
	for _, tab := range list.TargetInfos {
		if tab.Type != "page" || tab.Subtype != "" || tab.TargetID == "" {
			continue
		}
		id, state := macWindowForTarget(ctx, &w, tab.TargetID)
		if id == 0 {
			return nil, errClientWindowChanged
		}
		if byID[id] == nil {
			byID[id] = &macBrowserWindow{id: id, state: state}
		}
		byID[id].tabs = append(byID[id].tabs, tab.TargetID)
	}
	out := make([]macBrowserWindow, 0, len(byID))
	for _, window := range byID {
		slices.Sort(window.tabs)
		out = append(out, *window)
	}
	slices.SortFunc(out, func(a, b macBrowserWindow) int { return int(a.id) - int(b.id) })
	if c.req.control() != c {
		return nil, errClientWindowChanged
	}
	return out, nil
}

func (s *Service) macBrowserWindows(ctx context.Context, sb *Sandbox) []clientWindow {
	c := s.macWindowControl(sb)
	if c == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	windows, e := c.macWindowList(ctx)
	if e != nil {
		return nil
	}
	hidden := macBrowserHidden(c.req.PID, false)
	out := make([]clientWindow, 0, len(windows))
	for _, v := range windows {
		state := "visible"
		if hidden || v.state == "minimized" {
			state = "hidden"
		}
		out = append(out, clientWindow{id: v.identity(sb, c.req), State: state})
	}
	return out
}

// showBrowser already holds browserMu, the sandbox operation lock and the
// profile lock, in that order. Never re-enter controlMacBrowserWindow here.
// Select before the final route check, then revalidate the exact process,
// inherited pipe, window and tab set in macWindowAction after it.
func prepareBrowserShow(ctx context.Context, sb *Sandbox, req browserLocaleRequest, pick *clientWindowID) (func() error, error) {
	c := req.control()
	if c == nil || !c.ready.Load() {
		return nil, errBrowserShowIdentity
	}
	scan, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	windows, err := c.macWindowList(scan)
	if err != nil {
		return nil, errBrowserShowChanged
	}
	id, err := selectMacBrowserWindow(sb, req, windows, pick)
	if err != nil {
		return nil, err
	}
	return func() error {
		if req.control() != c || !c.ready.Load() {
			return errBrowserShowChanged
		}
		action, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		return c.macWindowAction(action, sb, id, false)
	}, nil
}

func selectMacBrowserWindow(sb *Sandbox, req browserLocaleRequest, windows []macBrowserWindow, pick *clientWindowID) (clientWindowID, error) {
	var fallback clientWindowID
	for _, window := range windows {
		if window.id == 0 || len(window.tabs) == 0 {
			continue
		}
		id := window.identity(sb, req)
		if pick != nil {
			if id == *pick {
				return id, nil
			}
			continue
		}
		if window.state != "minimized" {
			return id, nil
		}
		if fallback.box == "" {
			fallback = id
		}
	}
	if pick != nil {
		return clientWindowID{}, errBrowserShowChanged
	}
	if fallback.box == "" {
		return clientWindowID{}, errBrowserShowNoWindow
	}
	return fallback, nil
}

func (s *Service) controlMacBrowserWindow(ctx context.Context, id clientWindowID, closing bool) error {
	if !s.browserMu.TryLock() {
		return ErrSandboxOpBusy
	}
	defer s.browserMu.Unlock()
	release, e := s.acquireSandboxOpLock(id.box, "client-window", "")
	if e != nil {
		return e
	}
	defer release()
	sb, e := s.Store.GetSandbox(id.box)
	if e != nil || sb == nil || sb.ID != id.box || sb.CreatedAt != id.created {
		return errClientWindowChanged
	}
	dir := s.Paths.BrowserDir(sb.ID)
	unlock, e := acquireBrowserProfileLock(dir, "client-window", "")
	if e != nil {
		return e
	}
	defer unlock()
	if state, e := loadBrowserCloseState(dir); e != nil || state != nil && state.Phase != BrowserPhaseClosed {
		return errBrowserShowClosing
	}
	if mark := s.browserCloseMark(sb.ID); mark != nil && (mark.Closing || mark.Pending) {
		return errBrowserShowClosing
	}
	c := s.macWindowControl(sb)
	if c == nil || c.req.PID != id.pid || c.req.Created != id.born {
		return errClientWindowChanged
	}
	// A broken or changed route must not prevent the user closing a window.
	if !closing {
		p, e := s.Paths.LookupPorts(sb.ID)
		if e != nil || c.req.Want != expectedBrowserLaunch(sb, browserProfileDir(s.Paths, sb.ID), p) {
			return errBrowserSettingsChanged
		}
		route, ok := s.liveRoute(ctx, sb)
		if !ok || route.Proxy.Process.PID <= 0 || s.confirmBrowserRoute(ctx, sb, p, route) != nil {
			return errBrowserShowRoute
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return c.macWindowAction(ctx, sb, id, closing)
}

func (c *browserControl) macWindowAction(ctx context.Context, sb *Sandbox, id clientWindowID, closing bool) error {
	windows, e := c.macWindowList(ctx)
	if e != nil {
		return e
	}
	w := browserDocumentWatch{session: c.session}
	for _, v := range windows {
		if v.identity(sb, c.req) != id {
			continue
		}
		if ctx.Err() != nil || c.req.verify() != nil {
			return errClientWindowChanged
		}
		if closing {
			for _, tab := range v.tabs {
				if e := c.macCloseTab(ctx, &w, v.id, tab); e != nil {
					return e
				}
			}
			return nil
		}
		if v.state == "minimized" && !w.call(ctx, "", "Browser.setWindowBounds", map[string]any{
			"windowId": v.id, "bounds": map[string]string{"windowState": "normal"}}, &struct{}{}) {
			return errBrowserShowRestore
		}
		if now, _ := macWindowForTarget(ctx, &w, v.tabs[0]); now != v.id || c.req.control() != c {
			return errClientWindowChanged
		}
		macBrowserHidden(c.req.PID, true)
		if !w.call(ctx, "", "Target.activateTarget", map[string]any{"targetId": v.tabs[0]}, &struct{}{}) {
			return errClientWindowChanged
		}
		// A reply only acknowledges the request. AppKit may still be
		// unminimizing or unhiding the app. Never issue a second activation.
		end := time.Now().Add(2 * time.Second)
		for {
			now, state := macWindowForTarget(ctx, &w, v.tabs[0])
			if now != v.id || c.req.control() != c {
				return errClientWindowChanged
			}
			if state != "" && state != "minimized" && !macBrowserHidden(c.req.PID, false) {
				return nil
			}
			if time.Now().After(end) {
				return errBrowserShowRestore
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(60 * time.Millisecond):
			}
		}
	}
	return errClientWindowChanged
}

func (c *browserControl) macCloseTab(ctx context.Context, w *browserDocumentWatch, window uint32, tab string) error {
	// Page.close respects beforeunload. Never close the browser process or
	// fall back to forced target destruction if there is an unsaved document.
	s := c.session
	s.mu.Lock()
	var sid string
	for id, p := range s.pages {
		if p.kind == "page" && p.targetID == tab {
			sid = id
			break
		}
	}
	s.mu.Unlock()
	if sid == "" || c.req.control() != c {
		return errClientWindowChanged
	}
	if current, _ := macWindowForTarget(ctx, w, tab); current != window {
		return errClientWindowChanged
	}
	w.call(ctx, sid, "Page.close", nil, &struct{}{})
	deadline := time.NewTimer(1500 * time.Millisecond)
	defer deadline.Stop()
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		s.mu.Lock()
		gone := s.pages[sid] == nil
		s.mu.Unlock()
		if gone || !processAlive(c.req.PID) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("请在浏览器窗口中确认关闭，或刷新后重试")
		case <-tick.C:
		}
	}
}
