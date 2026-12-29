//go:build windows

package main

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// Local preview is opt-in. PrintWindow only targets this test's freshly
// created modeless dialog and never reads the desktop or other applications.
func TestWorkbenchNativePreview(t *testing.T) {
	targets := strings.Builder{}
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&targets, "\n•  项目环境 %02d  [dev-team-%02d]", i, i)
	}
	cases := map[string]sbx.Dialog{
		"close":         closeSpec(false),
		"close-en":      closeSpec(true),
		"progress":      progressSpec(false),
		"progress-long": progressSpec(true),
		"delete":        {Kind: "confirm", Title: "批量删除 12 个沙箱", Action: "删除", Text: "先备份工作区，再删除运行环境、浏览器资料和沙箱记录。保留持久化数据和全局备份。\n" + targets.String()},
		"delete-en":     {Kind: "confirm", English: true, Title: "Confirm permanent deletion", Action: "Delete permanently", Text: "This cannot be undone. Permanently delete this sandbox and its persistent data without making a new backup?\n\n•  Development  [example-dev]"},
		"secret":        {Kind: "secret", Title: "输入密码", Text: "请输入连接到代理服务器的密码。"},
		"input":         {Kind: "input", Title: "修改沙箱名称", Initial: "设计项目"},
		"notice":        {Kind: "notice", Title: "未能安全退出", Text: "已保留工作台。\r\n请等待操作结束后再退出。"},
		"long":          {Kind: "notice", English: true, Title: "Lee Sandbox", Text: strings.Repeat("A long message for a scrollable dialog. ", 100)},
		"exit":          {Kind: "confirm", Title: "退出 Lee Sandbox？", Text: exitWarning(false), Action: "退出并停止"},
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			d := &nativeDialog{ctx: t.Context(), spec: spec}
			if !currentDialog.CompareAndSwap(nil, d) {
				t.Fatal("dialog busy")
			}
			defer d.release()
			h := d.create(0, "CreateDialogIndirectParamW")
			if h == 0 || d.failed {
				t.Fatal("dialog creation failed")
			}
			defer user32.NewProc("DestroyWindow").Call(h)
			if spec.Kind == "progress" {
				for _, status := range []string{"正在关闭「开发环境」的浏览器…", "正在清理「开发环境」的网络连接…", "正在停止沙箱「开发环境」…"} {
					d.progress(status)
					if buttonText(d.child(dialogBody)) != status {
						t.Fatal("stale progress")
					}
				}
				if name == "progress-long" {
					d.progress("Cleaning up network connections for “" + strings.Repeat("W", 48) + "”…")
					if count := sendDialogMessage(d.child(dialogBody), 0xba, 0, 0); int(count) > d.statusLines || count < 3 {
						t.Fatalf("clipped long status: %d lines, %d visible", count, d.statusLines)
					}
				}
				d.step = 15
				if workbenchDialogMessage(h, 0x10, 0, 0) == 0 || workbenchDialogMessage(h, 0x111, dialogCancel, 0) == 0 {
					t.Fatal("progress dismissed before completion")
				}
			}
			if spec.Kind == "secret" {
				user32.NewProc("SetDlgItemTextW").Call(h, dialogEdit, uintptr(unsafe.Pointer(winText("fixture"))))
			}
			if spec.Kind == "close" || spec.Kind == "confirm" || spec.Kind == "input" || spec.Kind == "secret" {
				want := uintptr(dialogCancel)
				if spec.Kind == "close" {
					want = closeTray
				}
				if spec.Kind == "input" || spec.Kind == "secret" {
					want = dialogEdit
				}
				if focused, _, _ := getFocus.Call(); focused != d.child(want) {
					t.Fatalf("wrong initial focus %x, want %x", focused, d.child(want))
				}
			}
			if name == "delete" || name == "long" {
				id := uintptr(dialogBody)
				if name == "delete" {
					id = dialogTargets
				}
				style, _, _ := user32.NewProc("GetWindowLongW").Call(d.child(id), ^uintptr(15))
				if style&0x210000 != 0x210000 {
					t.Fatalf("missing keyboard scrolling: %x", style)
				}
			}
			path := os.Getenv("LEE_TEST_DIALOG_CAPTURE")
			if path != "" {
				printTestDialog(t, d, filepath.Join(path, name+".png"))
			}
			screen := workbenchMetrics(h)
			screen.dpi = 144
			if !d.layout(screen) {
				t.Fatal("DPI change failed")
			}
			if name == "input" && buttonText(d.child(dialogEdit)) != spec.Initial {
				t.Fatal("initial value lost during DPI change")
			}
			if path != "" && (name == "close" || name == "delete-en" || name == "progress") {
				printTestDialog(t, d, filepath.Join(path, name+"-150.png"))
			}
		})
	}
}

func printTestDialog(t *testing.T, d *nativeDialog, path string) {
	t.Helper()
	if d != currentDialog.Load() || !ownWorkbenchWindow(d.hwnd) {
		t.Fatal("invalid fixture")
	}
	width, height := d.frame.Right, d.frame.Bottom
	dc, _, _ := user32.NewProc("GetDC").Call(d.hwnd)
	defer user32.NewProc("ReleaseDC").Call(d.hwnd, dc)
	mem, _, _ := dialogGDI.NewProc("CreateCompatibleDC").Call(dc)
	defer dialogGDI.NewProc("DeleteDC").Call(mem)
	bitmap, _, _ := dialogGDI.NewProc("CreateCompatibleBitmap").Call(dc, uintptr(width), uintptr(height))
	defer deleteGDI.Call(bitmap)
	old, _, _ := selectGDI.Call(mem, bitmap)
	procShowWindow.Call(d.hwnd, 4) // SW_SHOWNOACTIVATE
	user32.NewProc("RedrawWindow").Call(d.hwnd, 0, 0, 0x185)
	dialogDWM.NewProc("DwmFlush").Call()
	ok, _, _ := user32.NewProc("PrintWindow").Call(d.hwnd, mem, 0)
	selectGDI.Call(mem, old)
	if ok == 0 {
		t.Fatal("PrintWindow failed")
	}
	img := image.NewRGBA(image.Rect(0, 0, int(width), int(height)))
	header := [10]int32{40, width, -height, 32<<16 | 1}
	n, _, _ := dialogGDI.NewProc("GetDIBits").Call(mem, bitmap, 0, uintptr(height), uintptr(unsafe.Pointer(&img.Pix[0])), uintptr(unsafe.Pointer(&header)), 0)
	if n != uintptr(height) {
		t.Fatal("GetDIBits failed")
	}
	for i := 0; i < len(img.Pix); i += 4 {
		img.Pix[i], img.Pix[i+2], img.Pix[i+3] = img.Pix[i+2], img.Pix[i], 255
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := png.Encode(file, img); err != nil {
		t.Fatal(err)
	}
}

// Run with the screenshot fixture only: showExitProgress displays a real
// owned popup. No WebView, tray icon, backend or other process is involved.
func TestExitProgressOwnership(t *testing.T) {
	if os.Getenv("LEE_TEST_DIALOG_CAPTURE") == "" {
		t.Skip("requires opt-in desktop preview")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	owner, _, err := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(winText("STATIC"))), uintptr(unsafe.Pointer(winText("Lee Sandbox fixture"))), 0x80000000, 0, 0, 800, 560, 0, 0, dialogModule, 0)
	if owner == 0 {
		t.Fatal(err)
	}
	defer user32.NewProc("DestroyWindow").Call(owner)
	enabled := func() bool { on, _, _ := user32.NewProc("IsWindowEnabled").Call(owner); return on != 0 }
	d := showExitProgress(owner, false)
	if d == nil {
		t.Fatal("missing progress")
	}
	defer d.dismissProgress()
	parent, _, _ := user32.NewProc("GetWindow").Call(d.hwnd, 4)
	if parent != owner || enabled() || showExitProgress(owner, false) != nil {
		t.Fatal("incorrect owner, enabled state or reentrancy")
	}
	sendDialogMessage(d.hwnd, 0x10, 0, 0)
	sendDialogMessage(d.hwnd, 0x111, dialogCancel, 0)
	if !ownWorkbenchWindow(d.hwnd) || enabled() {
		t.Fatal("accidentally dismissed")
	}
	for _, line := range []string{"正在关闭「开发环境」的浏览器…", "正在停止沙箱「开发环境」…", "正在清理「开发环境」的网络连接…"} {
		d.progress(line)
		if buttonText(d.child(dialogBody)) != line {
			t.Fatal("owned window status did not update")
		}
	}
	d.dismissProgress()
	d.progress("late")
	if !enabled() || d.hwnd != 0 || currentDialog.Load() != nil {
		t.Fatal("owner not restored")
	}
}
