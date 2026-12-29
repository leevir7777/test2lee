//go:build windows

package main

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The second launcher owns this temporary label. No parent, modal dialog
// or focus transfer: the existing workbench remains fully interactive.
// A click dismisses the label, otherwise its timer closes it automatically.
func showVersionNotice(text string) {
	if text == "" {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	foreground, _, _ := user32.NewProc("GetForegroundWindow").Call()
	screen := workbenchMetrics(foreground)
	px := func(dip int) int { return (dip*screen.dpi + 48) / 96 }
	width, height := min(screen.width, px(630)), min(screen.height, px(110))
	x := screen.left + (screen.width-width)/2
	y := screen.top + max(0, screen.height-height-px(40))
	class, _ := windows.UTF16PtrFromString("STATIC")
	message, err := windows.UTF16PtrFromString("\r\n" + text)
	if err != nil {
		return
	}
	const (
		noActivateToolTopmost = 0x08000000 | 0x80 | 0x8
		popupBorder           = 0x80000000 | 0x00800000
		centerNotifyNoPrefix  = 0x01 | 0x100 | 0x80
		showNoActivate        = 4
	)
	hwnd, _, _ := user32.NewProc("CreateWindowExW").Call(noActivateToolTopmost,
		uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(message)), popupBorder|centerNotifyNoPrefix,
		uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0, 0, 0, 0)
	if hwnd == 0 {
		return
	}
	defer user32.NewProc("DestroyWindow").Call(hwnd)
	// A thread timer still fires if the label is destroyed independently.
	timer, _, _ := user32.NewProc("SetTimer").Call(0, 0, 7500, 0)
	if timer == 0 {
		return
	}
	defer user32.NewProc("KillTimer").Call(0, timer)
	procShowWindow.Call(hwnd, showNoActivate)
	var msg struct {
		hwnd           windows.HWND
		id             uint32
		wParam, lParam uintptr
		time           uint32
		x, y           int32
		private        uint32
	}
	get, dispatch := user32.NewProc("GetMessageW"), user32.NewProc("DispatchMessageW")
	for {
		ok, _, _ := get.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ok) <= 0 {
			return
		}
		switch msg.id {
		case 0x0113, 0x0201, 0x0204, 0x0010: // WM_TIMER, mouse down or WM_CLOSE
			return
		}
		dispatch.Call(uintptr(unsafe.Pointer(&msg)))
	}
}
