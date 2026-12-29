//go:build windows

package main

import (
	"context"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
)

const (
	closeTray     = 110
	closeExit     = 111
	closeRemember = 112
	closeCancel   = dialogCancel
	closeChecked  = 0x1000
)

func trayText(en bool, zh, us string) string {
	if en {
		return us
	}
	return zh
}

func winText(s string) *uint16 {
	ptr, _ := windows.UTF16PtrFromString(s)
	return ptr
}

func exitWarning(en bool) string {
	return trayText(en, "请先保存工作。退出将关闭所有 Lee 沙箱的浏览器、终端和由 Lee 启动的 Claude Desktop（含后台进程），停止沙箱 WSL 和代理，并核实退出结果。",
		"Save your work first. Lee will close sandbox browsers, terminals and Claude Desktop instances launched by Lee, including background processes. It will stop sandbox WSL distributions and proxies, then verify shutdown.")
}

func closeSpec(en bool) sbx.Dialog {
	return sbx.Dialog{Kind: "close", English: en,
		Title: trayText(en, "关闭 Lee Sandbox？", "Close Lee Sandbox?"),
		Text:  trayText(en, "最小化到托盘可保留当前会话。\n", "Minimize to the tray to keep your sessions running.\n") + exitWarning(en)}
}

func forceDesktopSpec(en bool, name string) sbx.Dialog {
	return sbx.Dialog{Kind: "confirm", English: en,
		Title: trayText(en, "强制结束 Claude Desktop？", "Force quit Claude Desktop?"),
		Text: trayText(en,
			"沙箱「"+name+"」中的 Claude Desktop 仍在运行。强制结束仅影响此沙箱中已核实的 Claude 主进程和辅助进程，不会删除资料。未保存的内容可能丢失。取消会停止后续操作，已关闭的窗口不会重新打开。",
			"Claude Desktop is still running in sandbox “"+name+"”. Only verified Claude processes for this sandbox, including helpers, will be forced to quit. Saved data will be kept. Unsaved work may be lost. Cancel stops further shutdown steps without reopening closed windows."),
		Action: trayText(en, "强制结束", "Force quit")}
}

func forceBrowserSpec(en bool, name string) sbx.Dialog {
	return sbx.Dialog{Kind: "confirm", English: en, Title: trayText(en, "强制结束浏览器？", "Force quit the browser?"),
		Text: trayText(en, "沙箱「"+name+"」的浏览器或后台进程仍在运行。仅强制结束已核实属于此沙箱的浏览器进程。未保存的页面内容和下载可能丢失。取消会停止后续操作，已关闭的窗口不会重新打开。",
			"The browser or its background processes are still running in sandbox “"+name+"”. Only verified browser processes for this sandbox will be forced to quit. Unsaved changes and downloads may be lost. Cancel stops further shutdown steps without reopening closed windows."),
		Action: trayText(en, "强制结束", "Force quit")}
}

func askWorkbenchClose(hwnd uintptr, en bool) (string, bool) {
	d := &nativeDialog{ctx: context.Background(), spec: closeSpec(en)}
	id := d.run(hwnd)
	switch id &^ closeChecked {
	case closeTray:
		return "tray", id&closeChecked != 0
	case closeExit:
		return "exit", id&closeChecked != 0
	}
	return "", false
}

func trayConfirm(hwnd uintptr, en bool, title, text, action string) bool {
	answer, err := showWorkbenchDialog(context.Background(), hwnd, sbx.Dialog{
		Kind: "confirm", English: en, Title: title, Text: text, Action: action,
	})
	return err == nil && answer.Accepted
}

func trayNotice(hwnd uintptr, en bool, title, text string) {
	_, err := showWorkbenchDialog(context.Background(), hwnd, sbx.Dialog{
		Kind: "notice", English: en, Title: title, Text: text,
	})
	if err != nil && ownWorkbenchWindow(hwnd) && currentDialog.Load() == nil {
		// Emergency fallback only if Windows couldn't create our dialog.
		user32.NewProc("MessageBoxW").Call(hwnd, uintptr(unsafe.Pointer(winText(text))), uintptr(unsafe.Pointer(winText(title))), 0x10)
	}
}

func progressSpec(en bool) sbx.Dialog {
	return sbx.Dialog{Kind: "progress", English: en,
		Title: trayText(en, "正在退出 Lee Sandbox", "Closing Lee Sandbox"),
		Text:  trayText(en, "正在检查会话…", "Checking sessions…")}
}

// Modeless so the WebView message pump continues to run Dispatch. Windows
// owns the HWND on this thread. The worker only sends immutable strings.
func showExitProgress(owner uintptr, en bool) *nativeDialog {
	d := &nativeDialog{ctx: context.Background(), spec: progressSpec(en)}
	if !currentDialog.CompareAndSwap(nil, d) {
		return nil
	}
	hwnd := d.create(owner, "CreateDialogIndirectParamW")
	if hwnd == 0 || d.failed {
		d.dismissProgress()
		return nil
	}
	user32.NewProc("EnableWindow").Call(owner, 0)
	procShowWindow.Call(hwnd, 5)
	user32.NewProc("UpdateWindow").Call(hwnd)
	return d
}

func (d *nativeDialog) progress(text string) {
	if d == nil || d != currentDialog.Load() || d.hwnd == 0 || text == "" {
		return
	}
	d.spec.Text = text
	user32.NewProc("SetDlgItemTextW").Call(d.hwnd, dialogBody, uintptr(unsafe.Pointer(winText(text))))
	// Grow for unusually long display names, without resizing on each status.
	if n := sendDialogMessage(d.child(dialogBody), 0xba, 0, 0); int(n) > d.statusLines {
		d.layout(workbenchMetrics(d.hwnd))
		d.repaint(d.frame)
	}
	user32.NewProc("UpdateWindow").Call(d.child(dialogBody))
}

func (d *nativeDialog) dismissProgress() {
	if d == nil || d != currentDialog.Load() {
		return
	}
	if d.hwnd != 0 {
		if ownWorkbenchWindow(d.owner) {
			user32.NewProc("EnableWindow").Call(d.owner, 1)
		}
		user32.NewProc("DestroyWindow").Call(d.hwnd)
	}
	d.release()
}
