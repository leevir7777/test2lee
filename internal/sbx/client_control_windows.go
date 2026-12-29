package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"golang.org/x/sys/windows"
)

// A reused HWND in the same browser thread can pass PID, time and class
// checks. This non-secret marker disappears with the native window.
var (
	windowMarker = windows.StringToUTF16Ptr("LeeSandbox.Window." + randomHex(16))
	windowRead   = desktopUI.NewProc("GetPropW")
	windowMark   = desktopUI.NewProc("SetPropW")
)

func windowCookie(h uintptr) uintptr {
	v, _, _ := windowRead.Call(h, uintptr(unsafe.Pointer(windowMarker)))
	return v
}
func markWindow(h uintptr) uintptr {
	if v := windowCookie(h); v != 0 {
		return v
	}
	v := uintptr(randomUint32())<<32 | uintptr(randomUint32()) | 1
	if ok, _, _ := windowMark.Call(h, uintptr(unsafe.Pointer(windowMarker)), v); ok == 0 {
		return 0
	}
	return v
}
func (id clientWindowID) matchesView() bool {
	v, ok := browserUpdateWindowFor(id.pid, id.view.Handle)
	return ok && v == id.view && id.cookie != 0 && windowCookie(v.Handle) == id.cookie
}
func (id clientWindowID) matchesBox(sb *Sandbox) bool {
	return sb.ID == id.box && sb.CreatedAt == id.created
}
func (s *Service) collectWindows(ctx context.Context, sb *Sandbox) ([]clientWindow, error) {
	rows := []clientWindow{}
	add := func(kind string, pid int, born int64, state string, v browserUpdateWindow, cookie uintptr) {
		rows = append(rows, clientWindow{id: clientWindowID{sb.ID, sb.CreatedAt, kind, pid, born, v, cookie}, State: state})
	}
	dir := s.Paths.BrowserDir(sb.ID)
	if r, e := s.desktopRestartRecord(sb.ID); e == nil && liveDesktopStartMS(r.PID) == r.CreatedMS {
		profile := filepath.Join(claudeinject.DefaultManagedDir(dir), "user-data")
		root, _ := monitoredClients.Load(profile)
		if root == (clientRoot{r.PID, r.CreatedMS}) || ownsDesktopProcess(r.PID, r.CreatedMS, profile, processExecutablePath(r.PID)) {
			state := desktopWindowState(r.PID, r.CreatedMS)
			if state != "visible" && state != "minimized" && state != "hidden" {
				state = "background"
			}
			add("desktop", r.PID, r.CreatedMS, state, browserUpdateWindow{}, 0)
		}
	}
	if pid, start := browserRecord(dir); pid > 0 && start > 0 {
		born := liveDesktopStartMS(pid)
		if born > 0 && born/1000 == start && isBrowserExecutable(processExecutablePath(pid)) {
			root, _ := monitoredClients.Load(dir)
			if root != (clientRoot{pid, born}) {
				ids, e := clientJobMembers(dir)
				if e == nil && slices.Contains(ids, pid) && processProfileState(pid, browserProfileDir(s.Paths, sb.ID)) == 1 {
					watchClientJob(dir, pid, born)
					root, _ = monitoredClients.Load(dir)
				}
			}
			if root == (clientRoot{pid, born}) {
				views, _ := enumerateBrowserWindows(pid, func() bool { return liveDesktopStartMS(pid) == born })
				for _, v := range views {
					if cookie := markWindow(v.Handle); cookie != 0 {
						state := "visible"
						if icon, _, _ := desktopMinimized.Call(v.Handle); icon != 0 {
							state = "minimized"
						}
						add("browser", pid, born, state, v, cookie)
					}
				}
			}
		}
	}
	procs, e := terminalSnapshot()
	if e != nil {
		return nil, e
	}
	scope := terminalScope(s.Paths, sb.ID)
	self, e := os.Executable()
	if e != nil {
		return nil, e
	}
	worker := filepath.Join(filepath.Dir(self), "sandbox.exe")
	for pid, p := range procs {
		if !strings.EqualFold(windows.UTF16ToString(p.ExeFile[:]), "sandbox.exe") {
			continue
		}
		h, e := windows.OpenEvent(windows.SYNCHRONIZE, false, terminalEvent("disconnect."+scope, pid))
		if e != nil {
			continue
		}
		windows.CloseHandle(h)
		if born := liveDesktopStartMS(pid); born > 0 && strings.EqualFold(processExecutablePath(pid), worker) {
			add("terminal", pid, born, "running", browserUpdateWindow{}, 0)
		}
	}
	slices.SortStableFunc(rows, func(a, b clientWindow) int {
		if a.id.kind != b.id.kind {
			return strings.Compare(a.id.kind, b.id.kind)
		}
		if a.id.born < b.id.born {
			return -1
		}
		if a.id.born > b.id.born {
			return 1
		}
		return a.id.pid - b.id.pid
	})
	return rows, ctx.Err()
}

func (s *Service) controlWindow(ctx context.Context, id clientWindowID, closing bool, log func(string)) error {
	if id.kind == "browser" {
		if !closing {
			return s.showBrowser(ctx, id.box, &id)
		}
		if !s.browserMu.TryLock() {
			return ErrSandboxOpBusy
		}
		defer s.browserMu.Unlock()
	}
	unlock, e := s.acquireSandboxOpLock(id.box, "client-window", "")
	if e != nil {
		return e
	}
	defer unlock()
	sb, e := s.Store.GetSandbox(id.box)
	if e != nil || !id.matchesBox(sb) || liveDesktopStartMS(id.pid) != id.born {
		return errClientWindowChanged
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	switch id.kind {
	case "desktop":
		target, e := s.desktopForExit(ctx, sb)
		if e != nil {
			return e
		}
		if target == nil || target.rec.PID != id.pid || target.rec.CreatedMS != id.born || target.helpersOnly || target.legacyHelpers {
			return errClientWindowChanged
		}
		if !closing {
			ev := s.watchDesktopRoute(ctx, sb, "", 0)
			if ev.MainPID != id.pid || ev.MainStarted != id.born || ev.observedExe != target.exe {
				return errClientWindowChanged
			}
			_, e := s.reuseSignedDesktop(sb, ev, s.activeDesktop(sb.ID), s.restoreDesktopWindow, log)
			return e
		}
		target.label = exitDisplayName(sb) + " (" + sb.ID + ")"
		confirm, _ := ctx.Value(stopConfirmationKey{}).(func(string) bool)
		e = s.stopDesktopForExit(ctx, sb, target, workbenchExitProgress{confirmForce: confirm, report: log, english: s.Prefs().Language == "en-US"})
		if errors.Is(e, ErrWorkbenchExitCancelled) {
			return errors.New(s.restartMessage("已取消强制结束。", "Force quit cancelled."))
		}
		return e
	case "browser":
		return s.closeBrowserWindow(ctx, id)
	case "terminal":
		if closing {
			return s.disconnectTerminal(ctx, id)
		}
	}
	return errClientWindowChanged
}

func (s *Service) closeBrowserWindow(ctx context.Context, id clientWindowID) error {
	dir := s.Paths.BrowserDir(id.box)
	release, e := acquireBrowserProfileLock(dir, "window-close", "")
	if e != nil {
		return e
	}
	defer release()
	h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(id.pid))
	if e != nil {
		return errBrowserShowChanged
	}
	defer windows.CloseHandle(h)
	main := restartMain{pid: id.pid, h: h, started: id.born, exe: processExecutablePath(id.pid), profile: browserProfileDir(s.Paths, id.box)}
	if !isBrowserExecutable(main.exe) || !browserShutdownMatch(ctx, main) {
		return errBrowserShowIdentity
	}
	pid, start := browserRecord(dir)
	if pid != id.pid || start != id.born/1000 || ctx.Err() != nil || !main.matchesHandle() || !id.matchesView() {
		return errBrowserShowChanged
	}
	if ok, _, _ := browserPostClose.Call(id.view.Handle, 0x0010, 0, 0); ok == 0 {
		return errBrowserShowChanged
	}
	for i := 0; i < 50; i++ {
		if !id.matchesView() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(60 * time.Millisecond):
		}
	}
	return errors.New(s.restartMessage("窗口尚未关闭，请检查浏览器中的确认提示。", "Window still open. Check for a browser confirmation."))
}

func (s *Service) disconnectTerminal(ctx context.Context, id clientWindowID) error {
	self, e := os.Executable()
	if e != nil {
		return e
	}
	h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(id.pid))
	if e != nil {
		return errClientWindowChanged
	}
	defer windows.CloseHandle(h)
	worker := restartMain{h: h, pid: id.pid, started: id.born, exe: filepath.Join(filepath.Dir(self), "sandbox.exe")}
	stop, e := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, terminalEvent("disconnect."+terminalScope(s.Paths, id.box), id.pid))
	if e != nil {
		return errClientWindowChanged
	}
	defer windows.CloseHandle(stop)
	if ctx.Err() != nil || !worker.matchesHandle() {
		return errClientWindowChanged
	}
	if e := windows.SetEvent(stop); e != nil {
		return e
	}
	if done, e := worker.wait(ctx, 5*time.Second); e != nil {
		return e
	} else if !done {
		return errors.New("终端会话尚未退出，请刷新后重试")
	}
	return nil
}
