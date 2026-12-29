package sbx

import (
	"context"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"golang.org/x/sys/windows"
)

var (
	desktopUI         = windows.NewLazySystemDLL("user32.dll")
	desktopFind       = desktopUI.NewProc("FindWindowExW")
	desktopPID        = desktopUI.NewProc("GetWindowThreadProcessId")
	desktopOwner      = desktopUI.NewProc("GetWindow")
	desktopRect       = desktopUI.NewProc("GetWindowRect")
	desktopVisible    = desktopUI.NewProc("IsWindowVisible")
	desktopMinimized  = desktopUI.NewProc("IsIconic")
	desktopShow       = desktopUI.NewProc("ShowWindowAsync")
	desktopForeground = desktopUI.NewProc("SetForegroundWindow")
)

func desktopWindowMatches(h uintptr, main int) bool {
	var pid uint32
	thread, _, _ := desktopPID.Call(h, uintptr(unsafe.Pointer(&pid)))
	return thread != 0 && int(pid) == main
}

type desktopWindowChoice struct {
	handle uintptr
	state  string
}

// Ignore owned dialogs and small helper windows. Never select among multiple
// candidates by guessing which one is the user's active session.
func (choice *desktopWindowChoice) add(h uintptr, width, height int32, owned, visible, minimized bool) {
	if owned || (!minimized && (width < 280 || height < 180)) || choice.state == "multiple" {
		return
	}
	if choice.handle != 0 {
		*choice = desktopWindowChoice{state: "multiple"}
		return
	}
	choice.handle = h
	switch {
	case !visible:
		choice.state = "hidden"
	case minimized:
		choice.state = "minimized"
	default:
		choice.state = "visible"
	}
}

// Inspect only the known Claude process. Do not read titles, documents or
// user input. This path never changes window state, including on cache reads.
func findDesktopWindow(pid int, started int64) desktopWindowChoice {
	if pid <= 0 || started <= 0 || processCreationMS(pid) != started || !strings.EqualFold(filepath.Base(processExecutablePath(pid)), "claude.exe") {
		return desktopWindowChoice{state: "exited"}
	}
	class, err := windows.UTF16PtrFromString("Chrome_WidgetWin_1")
	if err != nil {
		return desktopWindowChoice{state: "unknown"}
	}
	var last uintptr
	choice := desktopWindowChoice{state: "none"}
	for n := 0; n < 4096; n++ {
		h, _, _ := desktopFind.Call(0, last, uintptr(unsafe.Pointer(class)), 0)
		if h == 0 {
			if processCreationMS(pid) != started {
				return desktopWindowChoice{state: "exited"}
			}
			if choice.handle != 0 && !desktopWindowMatches(choice.handle, pid) {
				return desktopWindowChoice{state: "unknown"}
			}
			return choice
		}
		if h == last {
			return desktopWindowChoice{state: "unknown"}
		}
		last = h
		if !desktopWindowMatches(h, pid) {
			continue
		}
		owner, _, _ := desktopOwner.Call(h, 4) // GW_OWNER
		var rect struct{ left, top, right, bottom int32 }
		ok, _, _ := desktopRect.Call(h, uintptr(unsafe.Pointer(&rect)))
		if ok == 0 {
			return desktopWindowChoice{state: "unknown"}
		}
		icon, _, _ := desktopMinimized.Call(h)
		visible, _, _ := desktopVisible.Call(h)
		choice.add(h, rect.right-rect.left, rect.bottom-rect.top, owner != 0, visible != 0, icon != 0)
	}
	return desktopWindowChoice{state: "unknown"}
}

func desktopWindowState(pid int, started int64) string {
	return findDesktopWindow(pid, started).state
}

// Reuse only a main window that belongs to this exact sandbox launch.
func (s *Service) restoreDesktopWindow(sb *Sandbox, ev desktopRouteEvidence) bool {
	if sb == nil || !ev.Running || ev.MainPID < 1 || ev.MainStarted <= 0 || ev.observedRoute == "" || desktopLaunchCheck(ev, sb) != nil {
		return false
	}
	install, err := claudeinject.Locate()
	if err != nil {
		return false
	}
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
	if !ownsDesktopProcess(ev.MainPID, ev.MainStarted, profile, install.Exe) {
		return false
	}
	target := findDesktopWindow(ev.MainPID, ev.MainStarted).handle
	// Install lookup and window enumeration can outlive a proxy restart.
	if target == 0 || !s.sameDesktopRoute(context.Background(), sb, ev.observedPorts, ev.observedRoute) ||
		!desktopWindowMatches(target, ev.MainPID) || processCreationMS(ev.MainPID) != ev.MainStarted {
		return false
	}
	return restoreOwnedDesktop(target, ev.MainPID, ev.MainStarted)
}

func restoreOwnedDesktop(target uintptr, pid int, started int64) bool {
	h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if e != nil {
		return false
	}
	defer windows.CloseHandle(h)
	valid := func() bool {
		return target != 0 && liveDesktopStartMS(pid) == started && desktopWindowMatches(target, pid)
	}
	if !valid() {
		return false
	}
	if icon, _, _ := desktopMinimized.Call(target); icon != 0 {
		desktopShow.Call(target, 9) // SW_RESTORE
	} else if v, _, _ := desktopVisible.Call(target); v == 0 {
		desktopShow.Call(target, 5) // SW_SHOW preserves maximized windows
	}
	for n := 0; n < 15; n++ {
		if !valid() {
			return false
		}
		v, _, _ := desktopVisible.Call(target)
		icon, _, _ := desktopMinimized.Call(target)
		if v != 0 && icon == 0 {
			desktopForeground.Call(target) // Windows may choose to flash the taskbar instead.
			time.Sleep(80 * time.Millisecond)
			v, _, _ = desktopVisible.Call(target)
			icon, _, _ = desktopMinimized.Call(target)
			return valid() && v != 0 && icon == 0
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}
