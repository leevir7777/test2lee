//go:build windows

package main

import (
	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
	"runtime"
	"testing"
	"unsafe"
)

// Instantiate only invisible modeless controls. No WebView, service or
// deletion route is attached, and the tests never inject a click.
func TestNativeDialogControls(t *testing.T) {
	for _, kind := range []string{"confirm", "input", "secret", "notice"} {
		t.Run(kind, func(t *testing.T) {
			// Each subtest runs in its own goroutine.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			d := &nativeDialog{ctx: t.Context(), spec: sbx.Dialog{Title: "Fixture", Kind: kind, Text: "Test\n\nData"}}
			if kind == "confirm" {
				d.spec.Action = "Fixture"
			}
			if !currentDialog.CompareAndSwap(nil, d) {
				t.Fatal("unexpected active dialog")
			}
			defer currentDialog.Store(nil)
			words := workbenchTemplate(d.spec)
			if words[1]&0x1000 != 0 {
				t.Fatal("test dialog must stay hidden")
			}
			m, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
			hwnd, _, err := user32.NewProc("CreateDialogIndirectParamW").Call(m, uintptr(unsafe.Pointer(&words[0])), 0, nativeCallback, 0)
			runtime.KeepAlive(words)
			if hwnd == 0 {
				t.Fatal(err)
			}
			defer func() {
				user32.NewProc("DestroyWindow").Call(hwnd)
				if d.font != 0 {
					d.releaseFonts()
				}
			}()
			if d.failed || d.answer.Accepted {
				t.Fatal("invalid initial state")
			}
			id, _, _ := user32.NewProc("SendMessageW").Call(hwnd, 0x400, 0, 0) // DM_GETDEFID
			want := uintptr(dialogAccept)
			if kind == "confirm" {
				want = dialogCancel
			}
			if id&0xffff != want {
				t.Fatalf("default button %x", id)
			}
			edit, _, _ := user32.NewProc("GetDlgItem").Call(hwnd, dialogEdit)
			if (edit != 0) != (kind == "secret" || kind == "input") {
				t.Fatal("wrong editor")
			}
			if edit != 0 {
				ch, _, _ := user32.NewProc("SendMessageW").Call(edit, 0xd2, 0, 0) // EM_GETPASSWORDCHAR
				if (ch != 0) != (kind == "secret") {
					t.Fatal("wrong password mode")
				}
			}
		})
	}
}
