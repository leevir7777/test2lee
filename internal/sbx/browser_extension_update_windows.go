//go:build windows

package sbx

import (
	"context"
	"golang.org/x/sys/windows"
	"runtime"
	"slices"
	"time"
	"unsafe"
)

var browserPostClose = desktopUI.NewProc("PostMessageW")

// Enumerate visible top-level Chrome windows only; no title, document or
// debugging target is read. Sorting makes ordinary changes of focus harmless.
func browserUpdateWindows(req browserLocaleRequest) ([]browserUpdateWindow, error) {
	if req.verify() != nil {
		return nil, errUpdateWindowsChanged
	}
	return enumerateBrowserWindows(req.PID, req.ownsPipe)
}
func enumerateBrowserWindows(pid int, valid func() bool) ([]browserUpdateWindow, error) {
	class, e := windows.UTF16PtrFromString("Chrome_WidgetWin_1")
	if e != nil {
		return nil, errUpdateWindowsChanged
	}
	defer runtime.KeepAlive(class)
	var last uintptr
	var views []browserUpdateWindow
	for n := 0; n < 4096; n++ {
		h, _, _ := desktopFind.Call(0, last, uintptr(unsafe.Pointer(class)), 0)
		if h == 0 {
			if len(views) == 0 || !valid() {
				return nil, errUpdateWindowsChanged
			}
			slices.SortFunc(views, func(a, b browserUpdateWindow) int {
				if a.Handle < b.Handle {
					return -1
				}
				if a.Handle > b.Handle {
					return 1
				}
				return 0
			})
			for i := 1; i < len(views); i++ {
				if views[i-1].Handle == views[i].Handle {
					return nil, errUpdateWindowsChanged
				}
			}
			return views, nil
		}
		if h == last {
			return nil, errUpdateWindowsChanged
		}
		last = h
		if item, ok := browserUpdateWindowFor(pid, h); ok {
			views = append(views, item)
		}
	}
	return nil, errUpdateWindowsChanged
}
func browserUpdateWindowFor(pid int, h uintptr) (browserUpdateWindow, bool) {
	var actual uint32
	thread, err := windows.GetWindowThreadProcessId(windows.HWND(h), &actual)
	if err != nil || thread == 0 || int(actual) != pid {
		return browserUpdateWindow{}, false
	}
	if parent, _, _ := desktopOwner.Call(h, 4); parent != 0 {
		return browserUpdateWindow{}, false
	}
	if show, _, _ := desktopVisible.Call(h); show == 0 {
		return browserUpdateWindow{}, false
	}
	return browserUpdateWindow{h, thread}, true
}

// Request close through the same mechanism as the window close button.
// Keep the original process handle for the wait. A pending download or a
// before-unload dialog must never trigger a forceful fallback.
func requestBrowserUpdateExit(ctx context.Context, req browserLocaleRequest, views []browserUpdateWindow) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(views) == 0 || browserPostClose.Find() != nil {
		return errUpdateWindowsChanged
	}
	h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(req.PID))
	if e != nil {
		return errUpdateWindowsChanged
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil || created.Nanoseconds()/int64(time.Millisecond) != req.Created {
		return errUpdateWindowsChanged
	}
	actual, e := browserUpdateWindows(req)
	if e != nil || !slices.Equal(actual, views) {
		return errUpdateWindowsChanged
	}
	for _, v := range views {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		state, e := windows.WaitForSingleObject(h, 0)
		if e != nil || state != uint32(windows.WAIT_TIMEOUT) {
			return errUpdateWindowsChanged
		}
		if cur, ok := browserUpdateWindowFor(req.PID, v.Handle); !ok || cur != v {
			return errUpdateWindowsChanged
		}
		if sent, _, _ := browserPostClose.Call(v.Handle, 0x0010, 0, 0); sent == 0 {
			return errUpdateWindowsOpen
		}
	}
	for ctx.Err() == nil {
		state, e := windows.WaitForSingleObject(h, 100)
		if e != nil {
			return errUpdateWindowsOpen
		}
		if state == windows.WAIT_OBJECT_0 {
			return nil
		}
		if state != uint32(windows.WAIT_TIMEOUT) {
			return errUpdateWindowsOpen
		}
	}
	return errUpdateWindowsOpen
}
