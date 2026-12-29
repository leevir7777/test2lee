package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"
)

var (
	errBrowserShowMissing    = errors.New("请先打开此沙箱的浏览器，再显示已有窗口")
	errBrowserShowClosing    = errors.New("浏览器正在关闭或关闭状态不明，请刷新后重试")
	errBrowserShowIdentity   = errors.New("无法核实此沙箱的浏览器进程、会话或资料归属，请刷新后重试")
	errBrowserShowRoute      = errors.New("沙箱已停止或当前代理线路无法核实，请检查沙箱和网络状态")
	errBrowserShowNoWindow   = errors.New("找不到可显示的浏览器窗口，请刷新后重试")
	errBrowserShowChanged    = errors.New("浏览器窗口已变化，请刷新后重试")
	errBrowserShowRestore    = errors.New("浏览器窗口未能恢复，请从任务栏打开")
	errBrowserShowRestored   = errors.New("浏览器窗口已恢复，但 Windows 未将其置于前台，请从任务栏切换")
	errBrowserShowForeground = errors.New("Windows 未将浏览器窗口置于前台，请从任务栏切换")
)

// ShowBrowser only requests activation of an existing window. Never delegate
// to OpenBrowser, extension updates, CDP, guest startup or profile repair.
func (s *Service) ShowBrowser(ctx context.Context, id string) error {
	return s.showBrowser(ctx, id, nil)
}
func (s *Service) showBrowser(ctx context.Context, id string, pick *clientWindowID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.browserMu.TryLock() {
		return ErrSandboxOpBusy
	}
	defer s.browserMu.Unlock()
	sb, err := s.lookupSandbox(id)
	if err != nil {
		return err
	}
	dir := s.Paths.BrowserDir(sb.ID)
	// A lock creates its parent directory. Leave a never-opened profile alone.
	if _, err := os.Lstat(filepath.Join(dir, browserPIDFile)); errors.Is(err, os.ErrNotExist) {
		return errBrowserShowMissing
	} else if err != nil {
		return errBrowserShowIdentity
	}
	release, err := s.acquireSandboxOpLock(sb.ID, "browser-show", "")
	if err != nil {
		return err
	}
	defer release()
	unlock, err := acquireBrowserProfileLock(dir, "browser-show", "")
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	closeState, err := loadBrowserCloseState(dir)
	if err != nil || closeState != nil && closeState.Phase != BrowserPhaseClosed {
		return errBrowserShowClosing
	}
	if m := s.browserCloseMark(sb.ID); m != nil && (m.Closing || m.Pending) {
		return errBrowserShowClosing
	}
	pid, started := browserRecord(dir)
	p, err := s.Paths.LookupPorts(sb.ID)
	if err != nil || pid <= 0 || started <= 0 || p.Debug <= 0 || p.BrowserSocks <= 0 {
		return errBrowserShowIdentity
	}
	route, ok := s.liveRoute(ctx, sb)
	if !ok || route.Status != StatusRunning || route.Proxy.Socks != p.BrowserSocks || route.Proxy.Process.PID <= 0 {
		return errBrowserShowRoute
	}
	engine, err := s.selectedEngine(sb)
	if err != nil || checkBrowserLaunchEngine(engine) != nil {
		return errBrowserShowIdentity
	}
	req := browserLocaleRequest{
		PID: pid, Created: processCreationMS(pid), Debug: p.Debug, Exe: engine.Exe,
		Want: expectedBrowserLaunch(sb, browserProfileDir(s.Paths, sb.ID), p),
	}
	if req.Created/1000 != started || req.verify() != nil {
		return errBrowserShowIdentity
	}
	views, err := browserUpdateWindows(req)
	if err != nil || len(views) == 0 {
		return errBrowserShowNoWindow
	}
	// The local selector can change while windows are enumerated. Verify the
	// original process, launch configuration and active route before showing.
	if err := s.confirmBrowserRoute(ctx, sb, p, route); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errBrowserShowRoute
	}
	if current, err := s.Paths.LookupPorts(sb.ID); err != nil || current != p || req.verify() != nil {
		return errBrowserShowChanged
	}
	if pick != nil {
		if sb.ID != pick.box || sb.CreatedAt != pick.created || req.PID != pick.pid || req.Created != pick.born || !slices.Contains(views, pick.view) {
			return errBrowserShowChanged
		}
		views = []browserUpdateWindow{pick.view}
	}
	return activateBrowserWindow(ctx, req, views, pick)
}

// Native operations are deliberately limited to one verified top-level
// window. No window titles, browser pages or debugger requests are involved.
type browserShowActions struct {
	valid      func(browserUpdateWindow) bool
	minimized  func(uintptr) bool
	foreground func() uintptr
	restore    func(uintptr)
	activate   func(uintptr)
}

func (a browserShowActions) show(ctx context.Context, views []browserUpdateWindow) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(views) == 0 {
		return errBrowserShowNoWindow
	}
	// Prefer an already active window. Otherwise avoid unminimizing a second
	// window when the sandbox already has a visible one.
	target := views[0]
	front := a.foreground()
	for _, v := range views {
		if v.Handle == front {
			target = v
			break
		}
		if a.minimized(target.Handle) && !a.minimized(v.Handle) {
			target = v
		}
	}
	if !a.valid(target) {
		return errBrowserShowChanged
	}
	restored, requested := false, false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !a.valid(target) {
			return errBrowserShowChanged
		}
		switch {
		case a.minimized(target.Handle):
			if restored || requested {
				return errBrowserShowRestore
			}
			a.restore(target.Handle)
			restored = true
		case a.foreground() == target.Handle:
			return nil
		case requested:
			if restored {
				return errBrowserShowRestored
			}
			return errBrowserShowForeground
		default:
			a.activate(target.Handle)
			requested = true
		}
		// ShowWindowAsync and foreground transitions complete on the owning
		// UI thread. Never retry activation or circumvent foreground policy.
		for i := 0; i < 15; i++ {
			if !a.valid(target) {
				return errBrowserShowChanged
			}
			if !a.minimized(target.Handle) && (!requested || a.foreground() == target.Handle) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(35 * time.Millisecond):
			}
		}
	}
}
