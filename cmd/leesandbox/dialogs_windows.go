//go:build windows

package main

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync/atomic"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
)

var errWorkbenchDialog = errors.New("desktop dialog unavailable")

func bindWorkbenchDialogs(srv *sbx.Server, owner uintptr, dispatch func(func())) func() {
	closed := make(chan struct{})
	srv.SetDialogHandler(func(ctx context.Context, d sbx.Dialog) (sbx.DialogResult, error) {
		type response struct {
			answer sbx.DialogResult
			err    error
		}
		result := make(chan response, 1)
		dispatch(func() {
			enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(owner)
			visible, _, _ := user32.NewProc("IsWindowVisible").Call(owner)
			if ctx.Err() != nil || !ownWorkbenchWindow(owner) || enabled == 0 || visible == 0 || windowMinimized(owner) {
				result <- response{err: errWorkbenchDialog}
				return
			}
			answer, err := showWorkbenchDialog(ctx, owner, d)
			result <- response{answer, err}
		})
		select {
		case r := <-result:
			return r.answer, r.err
		case <-ctx.Done():
			return sbx.DialogResult{}, ctx.Err()
		case <-closed:
			return sbx.DialogResult{}, errWorkbenchDialog
		}
	})
	return func() { srv.SetDialogHandler(nil); close(closed) }
}

const (
	dialogAccept  = 1
	dialogCancel  = 2
	dialogHeading = 101
	dialogBody    = 102
	dialogEdit    = 103
	dialogTargets = 104
	dialogDismiss = 105
	dialogLimit   = 30000
)

type nativeDialog struct {
	ctx         context.Context
	spec        sbx.Dialog
	answer      sbx.DialogResult
	owner, hwnd uintptr
	failed      bool
	dialogStyle
}

// Only one active prompt. A single shared callback avoids allocating an
// unreleasable Windows thunk on each invocation.
var currentDialog atomic.Pointer[nativeDialog]
var nativeCallback = windows.NewCallback(workbenchDialogMessage)
var dialogModule, _, _ = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)

func showWorkbenchDialog(ctx context.Context, owner uintptr, spec sbx.Dialog) (sbx.DialogResult, error) {
	d := &nativeDialog{ctx: ctx, spec: spec}
	ret := d.run(owner)
	if d.failed || ctx.Err() != nil || (ret != dialogAccept && ret != dialogCancel) {
		return sbx.DialogResult{}, errWorkbenchDialog
	}
	if ret != dialogAccept {
		return sbx.DialogResult{}, nil
	}
	return d.answer, nil
}

func (d *nativeDialog) run(owner uintptr) uintptr {
	if !currentDialog.CompareAndSwap(nil, d) {
		return 0
	}
	defer d.release()
	return d.create(owner, "DialogBoxIndirectParamW")
}

func (d *nativeDialog) create(owner uintptr, proc string) uintptr {
	d.owner = owner
	words := workbenchTemplate(d.spec)
	ret, _, _ := user32.NewProc(proc).Call(dialogModule, uintptr(unsafe.Pointer(&words[0])), owner, nativeCallback, 0)
	runtime.KeepAlive(words)
	return ret
}

func (d *nativeDialog) release() {
	d.releaseFonts()
	currentDialog.CompareAndSwap(d, nil)
}

func dialogSections(spec sbx.Dialog) (string, string) {
	// Only the host sets Action and builds the immutable target list.
	if spec.Action != "" {
		if body, items, ok := strings.Cut(spec.Text, "\n\n"); ok {
			return body, items
		}
	}
	return spec.Text, ""
}

func workbenchTemplate(spec sbx.Dialog) []uint16 {
	// A borderless Win32 popup, positioned in device pixels at WM_INITDIALOG.
	// Standard push buttons, check boxes and edit controls preserve native
	// accessibility, focus, password masking and dialog-key semantics.
	str := func(s string) []uint16 { v, _ := windows.UTF16FromString(s); return v }
	style := uint32(0x82000840) // WS_POPUP | WS_CLIPCHILDREN | DS_CENTER | DS_SETFONT
	words := []uint16{uint16(style), uint16(style >> 16), 0, 0, 0, 0, 0, 220, 80, 0, 0}
	words = append(words, str(windowTitle)...)
	words = append(words, 10)
	words = append(words, str("Segoe UI")...)
	item := func(id, kind uint16, style uint32, label string) {
		words[4]++
		if len(words)%2 != 0 {
			words = append(words, 0)
		}
		words = append(words, uint16(style), uint16(style>>16), 0, 0, 0, 0, 1, 1, id, 0xffff, kind)
		words = append(words, str(label)...)
		words = append(words, 0)
	}
	item(dialogHeading, 0x82, 0x50000080, "")
	if spec.Kind == "progress" {
		item(dialogBody, 0x81, 0x50000844, "") // read-only live status
		return words
	}
	body, targets := dialogSections(spec)
	if body != "" {
		item(dialogBody, 0x81, 0x50200844, "")
	} // read-only multiline
	if targets != "" {
		item(dialogTargets, 0x81, 0x50200844, "")
	}
	if spec.Kind == "input" || spec.Kind == "secret" {
		style := uint32(0x50010080)
		if spec.Kind == "secret" {
			style |= 0x20
		}
		item(dialogEdit, 0x81, style, "")
	}
	cancel := trayText(spec.English, "取消", "Cancel")
	if spec.Kind == "close" {
		item(closeRemember, 0x80, 0x50010003, trayText(spec.English, "记住选择，可在设置中更改", "Remember my choice (change it in Settings)"))
		item(dialogCancel, 0x80, 0x50010000, cancel)
		item(closeExit, 0x80, 0x50010000, trayText(spec.English, "退出并停止", "Exit and stop"))
		item(closeTray, 0x80, 0x50010001, trayText(spec.English, "最小化到托盘", "Minimize to tray"))
	} else {
		action := spec.Action
		if action == "" {
			action = trayText(spec.English, "确定", "OK")
		}
		secondary, primary := uint32(0x50010000), uint32(0x50010001)
		if spec.Kind == "confirm" {
			secondary, primary = primary, secondary
		}
		if spec.Kind != "notice" {
			item(dialogCancel, 0x80, secondary, cancel)
		}
		item(dialogAccept, 0x80, primary, action)
	}
	item(dialogDismiss, 0x80, 0x50000000, trayText(spec.English, "关闭", "Close"))
	return words
}

func (d *nativeDialog) child(id uintptr) uintptr {
	v, _, _ := user32.NewProc("GetDlgItem").Call(d.hwnd, id)
	return v
}

func sendDialogMessage(hwnd, msg, wp, lp uintptr) uintptr {
	v, _, _ := user32.NewProc("SendMessageW").Call(hwnd, msg, wp, lp)
	return v
}

func (d *nativeDialog) initialize() bool {
	ms := uintptr(250)
	if d.spec.Kind == "progress" {
		ms = 32
	}
	timer, _, _ := user32.NewProc("SetTimer").Call(d.hwnd, 1, ms, 0)
	if timer == 0 || d.ctx.Err() != nil {
		return false
	}
	setText := func(id uintptr, s string) bool {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
		r, _, _ := user32.NewProc("SetDlgItemTextW").Call(d.hwnd, id, uintptr(unsafe.Pointer(winText(s))))
		return r != 0
	}
	body, targets := dialogSections(d.spec)
	if !setText(dialogHeading, d.spec.Title) || body != "" && !setText(dialogBody, body) || targets != "" && !setText(dialogTargets, targets) {
		return false
	}
	focus := uintptr(dialogAccept)
	switch d.spec.Kind {
	case "progress":
		focus = 0
	case "confirm":
		focus = dialogCancel
	case "close":
		focus = closeTray
	case "input", "secret":
		focus = dialogEdit
		sendDialogMessage(d.child(dialogEdit), 0xc5, dialogLimit, 0)
		if !setText(dialogEdit, d.spec.Initial) {
			return false
		}
	}
	if !d.styleWindow() {
		return false
	}
	if d.spec.Kind == "secret" {
		sendDialogMessage(d.child(dialogEdit), 0xcc, 0x25cf, 0)
	} // EM_SETPASSWORDCHAR
	if focus == dialogEdit {
		sendDialogMessage(d.child(dialogEdit), 0xb1, 0, ^uintptr(0))
	}
	if focus != 0 {
		user32.NewProc("SetFocus").Call(d.child(focus))
	}
	return true
}

func workbenchDialogMessage(hwnd, msg, wp, lp uintptr) uintptr {
	d := currentDialog.Load()
	if d == nil || d.hwnd != 0 && d.hwnd != hwnd {
		return 0
	}
	end := func(id uintptr) uintptr { user32.NewProc("EndDialog").Call(hwnd, id); return 1 }
	fail := func() uintptr { d.failed = true; return end(dialogCancel) }
	progress := d.spec.Kind == "progress"
	switch msg {
	case 0x110: // WM_INITDIALOG
		d.hwnd = hwnd
		if !d.initialize() {
			if progress {
				d.failed = true
				return 0
			}
			return fail()
		}
		return 0
	case 0x82: // WM_NCDESTROY
		d.hwnd = 0
	case 0x113: // WM_TIMER
		if progress {
			d.animate()
			return 1
		}
		if d.ctx.Err() != nil {
			return end(dialogCancel)
		}
	case 0x10: // WM_CLOSE
		if progress {
			return 1
		}
		return end(dialogCancel)
	case 0x111: // WM_COMMAND
		if progress {
			return 1
		}
		if wp == dialogCancel || wp == dialogDismiss {
			return end(dialogCancel)
		}
		if wp>>16 != 0 {
			if wp&0xffff == dialogEdit {
				d.repaint(d.field)
			}
			return 0
		}
		if lp == 0 || lp != d.child(wp) || d.ctx.Err() != nil {
			return 0
		}
		if d.spec.Kind == "close" && (wp == closeTray || wp == closeExit) {
			if sendDialogMessage(d.child(closeRemember), 0xf0, 0, 0) == 1 {
				wp |= closeChecked
			}
			return end(wp)
		}
		if wp != dialogAccept {
			return 0
		}
		if d.spec.Kind == "input" || d.spec.Kind == "secret" {
			buf := make([]uint16, dialogLimit+1)
			n, _, _ := user32.NewProc("GetDlgItemTextW").Call(hwnd, dialogEdit, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			size, _, _ := user32.NewProc("GetWindowTextLengthW").Call(d.child(dialogEdit))
			defer clear(buf)
			if n != size || n >= dialogLimit {
				return fail()
			}
			d.answer.Value = windows.UTF16ToString(buf[:n])
		}
		d.answer.Accepted = true
		return end(dialogAccept)
	}
	if d.hwnd != 0 {
		return d.styleMessage(msg, wp, lp)
	}
	return 0
}
