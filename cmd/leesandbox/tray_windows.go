//go:build windows

package main

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
)

var (
	trayControls = windows.NewLazySystemDLL("comctl32.dll")
	trayNotify   = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconW")
)

const (
	trayEvent = 0x8000 + 0x61
	trayShow  = 1
	trayQuit  = 2
)

type notifyIconData struct {
	size               uint32
	hwnd               uintptr
	id, flags, message uint32
	icon               uintptr
	tip                [128]uint16
	state, mask        uint32
	info               [256]uint16
	version            uint32
	title              [64]uint16
	infoFlags          uint32
	guid               windows.GUID
	balloon            uintptr
}

type workbenchTray struct {
	hwnd                                     unsafe.Pointer
	svc                                      *sbx.Service
	srv                                      *sbx.Server
	dispatch                                 func(func())
	cancelExit                               context.CancelFunc
	icon                                     notifyIconData
	taskbar, callback                        uintptr
	added, dialog, stopping, allowed, ending bool
}

func installWorkbenchTray(hwnd unsafe.Pointer, svc *sbx.Service, srv *sbx.Server, dispatch func(func())) (*workbenchTray, error) {
	t := &workbenchTray{hwnd: hwnd, svc: svc, srv: srv, dispatch: dispatch}
	handle := uintptr(hwnd)
	t.taskbar, _, _ = user32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(winText("TaskbarCreated"))))
	t.callback = windows.NewCallback(t.message)
	ok, _, _ := trayControls.NewProc("SetWindowSubclass").Call(handle, t.callback, 1, 0)
	if ok == 0 {
		return nil, errors.New("无法注册窗口关闭处理程序")
	}
	icon, _, _ := user32.NewProc("SendMessageW").Call(handle, 0x7f, 1, 0)
	if icon == 0 {
		icon, _, _ = user32.NewProc("GetClassLongPtrW").Call(handle, ^uintptr(13))
	}
	if icon == 0 {
		icon, _, _ = user32.NewProc("LoadIconW").Call(0, 32512)
	}
	t.icon = notifyIconData{size: uint32(unsafe.Sizeof(t.icon)), hwnd: handle, id: 1, flags: 7, message: trayEvent, icon: icon}
	label, _ := windows.UTF16FromString(windowTitle)
	copy(t.icon.tip[:], label)
	t.add()
	return t, nil
}

func (t *workbenchTray) add() bool {
	if !t.added {
		ok, _, _ := trayNotify.Call(0, uintptr(unsafe.Pointer(&t.icon)))
		t.added = ok != 0
	}
	return t.added
}

func (t *workbenchTray) remove() {
	if t.added {
		trayNotify.Call(2, uintptr(unsafe.Pointer(&t.icon)))
		t.added = false
	}
}

func (t *workbenchTray) message(hwnd, msg, wp, lp, subclass, ref uintptr) uintptr {
	switch msg {
	case 0x10: // WM_CLOSE
		if !t.allowed {
			if t.stopping || t.dialog || t.ending {
				return 0
			}
			if !t.svc.WorkbenchUpdatePending() {
				t.close(false)
				return 0
			}
		}
	case 0x11: // WM_QUERYENDSESSION
		t.ending = true
		return 1
	case 0x16: // WM_ENDSESSION
		t.ending = wp != 0
		if t.ending {
			t.remove()
		}
	case 0x82: // WM_NCDESTROY
		if t.cancelExit != nil {
			t.cancelExit()
		}
		t.remove()
		trayControls.NewProc("RemoveWindowSubclass").Call(hwnd, t.callback, subclass)
	case trayEvent:
		if wp == 1 && !t.dialog && !t.stopping && !t.ending {
			switch lp & 0xffff {
			case 0x202, 0x203, 0x400, 0x401:
				bringToFront(t.hwnd)
			case 0x205, 0x7b:
				t.menu()
			}
		}
		return 0
	default:
		if t.taskbar != 0 && msg == t.taskbar {
			t.added = false
			if !t.add() {
				bringToFront(t.hwnd)
			}
			return 0
		}
	}
	r, _, _ := trayControls.NewProc("DefSubclassProc").Call(hwnd, msg, wp, lp)
	return r
}

func (t *workbenchTray) menu() {
	m, _, _ := user32.NewProc("CreatePopupMenu").Call()
	if m == 0 {
		bringToFront(t.hwnd)
		return
	}
	defer user32.NewProc("DestroyMenu").Call(m)
	en := t.svc.Prefs().Language == "en-US"
	add := user32.NewProc("AppendMenuW")
	add.Call(m, 0, trayShow, uintptr(unsafe.Pointer(winText(trayText(en, "打开 Lee Sandbox", "Open Lee Sandbox")))))
	add.Call(m, 0x800, 0, 0)
	add.Call(m, 0, trayQuit, uintptr(unsafe.Pointer(winText(trayText(en, "退出并停止沙箱", "Exit and stop sandboxes")))))
	var point struct{ x, y int32 }
	user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&point)))
	h := uintptr(t.hwnd)
	procSetForeground.Call(h)
	id, _, _ := user32.NewProc("TrackPopupMenu").Call(m, 0x102, uintptr(point.x), uintptr(point.y), 0, h, 0)
	user32.NewProc("PostMessageW").Call(h, 0, 0, 0)
	switch id {
	case trayShow:
		bringToFront(t.hwnd)
	case trayQuit:
		t.close(true)
	}
}

func (t *workbenchTray) close(fromMenu bool) {
	if enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(uintptr(t.hwnd)); enabled == 0 {
		return
	}
	if t.dialog || t.stopping || t.ending {
		return
	}
	t.dialog = true
	defer func() { t.dialog = false }()
	prefs := t.svc.Prefs()
	en := prefs.Language == "en-US"
	mode, remember := prefs.CloseBehavior, false
	h := uintptr(t.hwnd)
	if fromMenu {
		bringToFront(t.hwnd)
		if !trayConfirm(h, en, trayText(en, "退出 Lee Sandbox？", "Exit Lee Sandbox?"), exitWarning(en), trayText(en, "退出并停止", "Exit and stop")) {
			return
		}
		mode = "exit"
	} else if mode != "tray" && mode != "exit" {
		mode, remember = askWorkbenchClose(h, en)
	}
	if mode == "" || t.ending || !ownWorkbenchWindow(h) {
		return
	}
	if mode == "tray" && !t.add() {
		trayNotice(h, en, trayText(en, "托盘暂时不可用", "Notification area unavailable"), trayText(en, "已保留工作台窗口。", "The workbench remains open."))
		return
	}
	if remember && t.svc.Store != nil {
		prefs.CloseBehavior = mode
		if _, err := t.svc.UpdatePrefs(prefs); err != nil {
			trayNotice(h, en, trayText(en, "未能保存关闭偏好", "Could not save your preference"), err.Error())
		}
	}
	if mode == "tray" {
		procShowWindow.Call(h, 0)
		return
	}
	if t.svc.Store == nil {
		trayNotice(h, en, trayText(en, "无法确认安全退出", "Unable to verify shutdown"), trayText(en, "恢复模式下无法核实沙箱归属。请先恢复数据库，再重试退出。可暂时最小化到托盘。", "Recovery mode cannot verify sandbox ownership. Restore the database before retrying exit. You can minimize to the tray in the meantime."))
		return
	}
	t.stopping = true
	if windowMinimized(h) {
		bringToFront(t.hwnd)
	}
	progress := showExitProgress(h, en)
	if progress == nil {
		t.stopping = false
		trayNotice(h, en, trayText(en, "未能安全退出", "Unable to exit safely"), trayText(en, "无法打开退出进度窗口，已保留工作台。", "Could not open the exit progress window. The workbench remains open."))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.cancelExit = cancel
	// Only UI callbacks may read or replace progress.
	confirm := func(spec sbx.Dialog) bool {
		return dispatchExitConfirmation(ctx, t.dispatch, func() bool {
			if t.ending || !ownWorkbenchWindow(h) || progress == nil || progress != currentDialog.Load() {
				return false
			}
			progress.dismissProgress()
			answer, err := showWorkbenchDialog(ctx, h, spec)
			if err != nil || !answer.Accepted || ctx.Err() != nil || t.ending || !ownWorkbenchWindow(h) {
				return false
			}
			progress = showExitProgress(h, en)
			return progress != nil
		})
	}
	go func() {
		err := t.srv.ExitWorkbenchWithClients(ctx, func(status string) {
			t.dispatch(func() {
				if ctx.Err() == nil {
					progress.progress(status)
				}
			})
		}, func(name string) bool { return confirm(forceDesktopSpec(en, name)) },
			func(name string) bool { return confirm(forceBrowserSpec(en, name)) })
		cancel()
		t.dispatch(func() {
			t.cancelExit = nil
			progress.dismissProgress()
			if !ownWorkbenchWindow(h) {
				return
			}
			t.completeStop(err, t.finish, func() {
				t.dialog = true
				defer func() { t.dialog = false }()
				bringToFront(t.hwnd)
				if !errors.Is(err, sbx.ErrWorkbenchExitCancelled) {
					trayNotice(h, en, trayText(en, "未能安全退出", "Unable to exit safely"), exitFailureText(en, err))
				}
			})
		})
	}()
}

// A queued request can expire before Dispatch runs. Once the UI takes it,
// let the dialog's context timer close it before posting more work. A modal
// Win32 loop can consume WebView thread messages without running Dispatch.
func dispatchExitConfirmation(ctx context.Context, dispatch func(func()), prompt func() bool) bool {
	if ctx.Err() != nil {
		return false
	}
	var claimed atomic.Bool
	result := make(chan bool, 1)
	dispatch(func() {
		if claimed.CompareAndSwap(false, true) {
			result <- ctx.Err() == nil && prompt()
		}
	})
	select {
	case accepted := <-result:
		return accepted && ctx.Err() == nil
	case <-ctx.Done():
		if !claimed.CompareAndSwap(false, true) {
			<-result
		}
		return false
	}
}

// WM_QUERYENDSESSION can be followed by a cancelled sign-out. Never drop
// the user's completed exit or leave the retry guard set on failure.
func (t *workbenchTray) completeStop(err error, finish, warn func()) {
	if err == nil {
		finish()
		return
	}
	t.stopping = false
	if !t.ending {
		warn()
	}
}

func (t *workbenchTray) finish() {
	t.allowed = true
	user32.NewProc("PostMessageW").Call(uintptr(t.hwnd), 0x10, 0, 0)
}

func exitFailureText(en bool, err error) string {
	detail := err.Error()
	if errors.Is(err, context.DeadlineExceeded) {
		detail = trayText(en, "等待操作结束超时。请检查正在进行的下载或沙箱任务，完成后重试。", "Timed out waiting for operations to finish. Check for active downloads or sandbox tasks and try again when they finish.")
	}
	return trayText(en, "已保留工作台。请处理以下问题后重试退出。\r\n", "The workbench remains open. Resolve the issue below and try exiting again.\r\n") + detail
}
