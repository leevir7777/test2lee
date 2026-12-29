//go:build windows

package claudeinject

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Request WM_CLOSE only on an unowned top-level Electron window belonging to
// a still-live checked process. Never broadcast or address windows by title.
// Background helpers have no such window; wait for their parent to exit.
func requestDesktopClose(targets []maintenanceTarget) ([]int, error) {
	return requestCloseForClass(targets, "Chrome_WidgetWin_1")
}

// The window class is fixed by the production entry point. Tests register
// their own unique class so the message path never touches a real app.
func requestCloseForClass(targets []maintenanceTarget, className string) ([]int, error) {
	const (
		gwOwner = 4
		wmClose = 0x0010
	)
	ui := windows.NewLazySystemDLL("user32.dll")
	find := ui.NewProc("FindWindowExW")
	owner := ui.NewProc("GetWindow")
	post := ui.NewProc("PostMessageW")
	if find.Find() != nil || owner.Find() != nil || post.Find() != nil {
		return nil, errUnverifiedProcess
	}
	class, err := windows.UTF16PtrFromString(className)
	if err != nil {
		return nil, err
	}
	byPID := make(map[uint32]maintenanceTarget, len(targets))
	for _, target := range targets {
		byPID[uint32(target.pid)] = target
	}
	// Collect before posting. Closing a window while traversing the list
	// can invalidate the previous handle used by FindWindowExW.
	var windowsToClose []windows.HWND
	var last uintptr
	for {
		h, _, _ := find.Call(0, last, uintptr(unsafe.Pointer(class)), 0)
		if h == 0 {
			break
		}
		if h == last || len(windowsToClose) >= 4096 {
			return nil, errUnverifiedProcess
		}
		windowsToClose = append(windowsToClose, windows.HWND(h))
		last = h
	}
	var requested []int
	sent := map[uint32]bool{}
	for _, hwnd := range windowsToClose {
		var pid uint32
		tid, err := windows.GetWindowThreadProcessId(hwnd, &pid)
		if err != nil || tid == 0 {
			continue
		}
		entry, ok := byPID[pid]
		if !ok {
			continue
		}
		if parent, _, _ := owner.Call(uintptr(hwnd), gwOwner); parent != 0 {
			continue
		}
		if exited, err := entry.wait(0); err != nil {
			return requested, err
		} else if exited {
			continue
		}
		var current uint32
		if thread, e := windows.GetWindowThreadProcessId(hwnd, &current); e != nil || current != pid || thread != tid {
			continue
		}
		if ok, _, e := post.Call(uintptr(hwnd), wmClose, 0, 0); ok == 0 {
			return requested, e
		}
		if !sent[pid] {
			sent[pid] = true
			requested = append(requested, entry.pid)
		}
	}
	return requested, nil
}
