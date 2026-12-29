//go:build windows

package main

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
)

func TestWorkbenchCancelledSignOut61(t *testing.T) {
	for _, ending := range []bool{true, false} {
		tray := &workbenchTray{ending: ending, stopping: true}
		finished, warned := false, false
		finish := func() { finished = true }
		warn := func() { warned = true }
		for _, err := range []error{errors.New("busy"), sbx.ErrWorkbenchDesktopUnverified, sbx.ErrWorkbenchExitCancelled, context.DeadlineExceeded} {
			tray.stopping, warned = true, false
			tray.completeStop(err, finish, warn)
			if finished || tray.stopping || warned == ending {
				t.Fatal("failed stop lost retry or warned during sign-out")
			}
		}
		tray.stopping = true
		tray.completeStop(nil, finish, warn)
		if !finished {
			t.Fatal("completed user exit lost during sign-out")
		}
	}
}

func TestWorkbenchNativeClose61(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if unsafe.Sizeof(uintptr(0)) == 8 && unsafe.Sizeof(notifyIconData{}) != 976 {
		t.Fatal("unexpected NOTIFYICONDATA layout", unsafe.Sizeof(notifyIconData{}))
	}
	// EndDialog from WM_INITDIALOG, before the template can be displayed.
	callback := windows.NewCallback(func(hwnd, msg, wp, lp uintptr) uintptr {
		if msg == 0x110 {
			for _, child := range []uintptr{closeTray, closeExit, closeCancel, closeRemember} {
				h, _, _ := user32.NewProc("GetDlgItem").Call(hwnd, child)
				if h == 0 {
					user32.NewProc("EndDialog").Call(hwnd, 0)
					return 1
				}
			}
			user32.NewProc("CheckDlgButton").Call(hwnd, closeRemember, 1)
			d := currentDialog.Load()
			d.hwnd = hwnd
			handled := workbenchDialogMessage(hwnd, 0x111, lp, d.child(lp))
			if handled == 0 {
				user32.NewProc("EndDialog").Call(hwnd, 0)
			}
			return 1
		}
		return 0
	})
	module, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	for _, en := range []bool{false, true} {
		for _, choice := range []uintptr{closeTray, closeExit, closeCancel} {
			d := &nativeDialog{ctx: t.Context(), spec: closeSpec(en)}
			currentDialog.Store(d)
			words := workbenchTemplate(d.spec)
			result, _, err := user32.NewProc("DialogBoxIndirectParamW").Call(module, uintptr(unsafe.Pointer(&words[0])), 0, callback, choice)
			runtime.KeepAlive(words)
			d.release()
			want := choice
			if choice != closeCancel {
				want |= closeChecked
			}
			if result != want {
				t.Fatalf("dialog %v action %d result %d error %v", en, choice, result, err)
			}
		}
	}
}

func TestExitFailureText(t *testing.T) {
	for _, en := range []bool{false, true} {
		text := exitFailureText(en, context.DeadlineExceeded)
		if strings.Contains(text, "deadline exceeded") || !strings.Contains(text, trayText(en, "超时", "Timed out")) {
			t.Fatal(text)
		}
		if msg := exitFailureText(en, errors.New("busy")); !strings.Contains(msg, "busy") {
			t.Fatal(msg)
		}
	}
}

func TestDesktopExitDialogs(t *testing.T) {
	for _, en := range []bool{false, true} {
		if !strings.Contains(closeSpec(en).Text, exitWarning(en)) || !strings.Contains(exitWarning(en), trayText(en, "由 Lee 启动的 Claude Desktop", "Claude Desktop instances launched by Lee")) {
			t.Fatal(closeSpec(en))
		}
		browser := forceBrowserSpec(en, "sandbox 1")
		if browser.Kind != "confirm" || browser.English != en || !strings.Contains(browser.Text, "sandbox 1") || !strings.Contains(browser.Text, trayText(en, "下载", "downloads")) {
			t.Fatal(browser)
		}
		force := forceDesktopSpec(en, "sandbox 1")
		if force.Kind != "confirm" || force.English != en || force.Action != trayText(en, "强制结束", "Force quit") {
			t.Fatal(force)
		}
		for _, part := range []string{"sandbox 1", trayText(en, "主进程和辅助进程", "including helpers"), trayText(en, "不会删除资料", "Saved data will be kept"), trayText(en, "未保存", "Unsaved"), trayText(en, "取消会停止后续操作", "Cancel stops further shutdown steps")} {
			if !strings.Contains(force.Text, part) {
				t.Fatal(force)
			}
		}
		for _, part := range []string{"WSL", trayText(en, "终端", "terminals"), trayText(en, "后台进程", "background processes")} {
			if !strings.Contains(exitWarning(en), part) {
				t.Fatal(exitWarning(en))
			}
		}
	}
}

func TestDispatchExitConfirmation(t *testing.T) {
	immediate := func(f func()) { f() }
	for _, choice := range []bool{true, false} {
		if dispatchExitConfirmation(t.Context(), immediate, func() bool { return choice }) != choice {
			t.Fatalf("lost choice %v", choice)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var queued func()
	if dispatchExitConfirmation(ctx, func(f func()) { queued = f; cancel() }, func() bool { t.Fatal("stale dialog"); return true }) {
		t.Fatal("expired request accepted")
	}
	queued()
	if dispatchExitConfirmation(ctx, func(func()) { t.Fatal("dispatched after cancellation") }, func() bool { return true }) {
		t.Fatal("cancelled request accepted")
	}
	ctx, cancelDuring := context.WithCancel(t.Context())
	defer cancelDuring()
	if dispatchExitConfirmation(ctx, immediate, func() bool { cancelDuring(); return true }) {
		t.Fatal("late confirmation accepted")
	}
}

func TestExitConfirmationTimeoutDuringDialog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		closed := make(chan struct{})
		accepted := dispatchExitConfirmation(ctx, func(f func()) { go f() }, func() bool {
			<-ctx.Done()
			// Simulate the next WM_TIMER closing the modal loop.
			time.Sleep(250 * time.Millisecond)
			close(closed)
			return true
		})
		if accepted || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatal("accepted a timed-out confirmation")
		}
		select {
		case <-closed:
		default:
			t.Fatal("worker resumed before the modal loop ended")
		}
	})
}

func TestCloseReentry64(t *testing.T) {
	for _, tray := range []*workbenchTray{{dialog: true}, {stopping: true}, {ending: true}} {
		if tray.message(0, 0x10, 0, 0, 0, 0) != 0 || tray.message(0, trayEvent, 1, 0x205, 0, 0) != 0 || tray.allowed {
			t.Fatal("unexpected nested close or tray menu")
		}
	}
}
