package sbx

import (
	"context"
	"time"

	"golang.org/x/sys/windows"
)

var browserForegroundWindow = desktopUI.NewProc("GetForegroundWindow")

func activateBrowserWindow(ctx context.Context, req browserLocaleRequest, views []browserUpdateWindow, pick *clientWindowID) error {
	// Keep a handle to the original process for the entire activation so PID
	// reuse cannot turn a stale request into one for a different browser.
	process, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(req.PID))
	if err != nil {
		return errBrowserShowChanged
	}
	defer windows.CloseHandle(process)
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(process, &created, &exited, &kernel, &user) != nil ||
		created.Nanoseconds()/int64(time.Millisecond) != req.Created || !req.ownsPipe() {
		return errBrowserShowChanged
	}
	a := browserShowActions{
		valid: func(v browserUpdateWindow) bool {
			state, e := windows.WaitForSingleObject(process, 0)
			if e != nil || state != uint32(windows.WAIT_TIMEOUT) {
				return false
			}
			current, ok := browserUpdateWindowFor(req.PID, v.Handle)
			return ok && current == v && (pick == nil || pick.matchesView())
		},
		minimized:  func(h uintptr) bool { v, _, _ := desktopMinimized.Call(h); return v != 0 },
		foreground: func() uintptr { h, _, _ := browserForegroundWindow.Call(); return h },
		restore:    func(h uintptr) { desktopShow.Call(h, 9) }, // SW_RESTORE
		activate:   func(h uintptr) { desktopForeground.Call(h) },
	}
	return a.show(ctx, views)
}
