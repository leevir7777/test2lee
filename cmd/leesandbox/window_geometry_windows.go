//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	getDpiForSystem   = user32.NewProc("GetDpiForSystem")
	getDpiForWindow   = user32.NewProc("GetDpiForWindow")
	monitorFromWindow = user32.NewProc("MonitorFromWindow")
	getMonitorInfo    = user32.NewProc("GetMonitorInfoW")
	getSystemMetrics  = user32.NewProc("GetSystemMetrics")
	adjustFrame       = user32.NewProc("AdjustWindowRectEx")
	adjustFrameDPI    = user32.NewProc("AdjustWindowRectExForDpi")
	setWindowPos      = user32.NewProc("SetWindowPos")
	getClientRect     = user32.NewProc("GetClientRect")
	getPlacement      = user32.NewProc("GetWindowPlacement")
	isIconic          = user32.NewProc("IsIconic")
	isZoomed          = user32.NewProc("IsZoomed")
)

const (
	swMaximize = 3
	swRestore  = 9
)

type workbenchSize struct {
	Width     int  `json:"width_dip"`
	Height    int  `json:"height_dip"`
	Maximized bool `json:"maximized"`
}

func (s workbenchSize) valid() bool {
	return s.Width >= 240 && s.Height >= 160 && s.Width <= 32768 && s.Height <= 32768
}

type workbenchScreen struct {
	left, top, width, height int
	frameWidth, frameHeight  int
	dpi                      int
}

type workbenchLayout struct {
	x, y, width, height int
	minWidth, minHeight int
	maximized           bool
}

func (s workbenchScreen) layout(saved workbenchSize) workbenchLayout {
	px := func(dip int) int { return (dip*s.dpi + 48) / 96 }
	width, height := windowWidth, windowHeight
	if saved.valid() {
		width, height = saved.Width, saved.Height
	}
	w, h := px(width)+s.frameWidth, px(height)+s.frameHeight
	p := workbenchLayout{
		minWidth:  min(s.width, px(minWidth)+s.frameWidth),
		minHeight: min(s.height, px(minHeight)+s.frameHeight),
		maximized: saved.Maximized && saved.valid(),
	}
	// Keep a usable normal rectangle even on displays that start maximized.
	// Respect an explicitly restored window on subsequent starts.
	if !saved.valid() && (w > s.width || h > s.height) {
		p.maximized = true
	}
	if p.maximized && !saved.valid() {
		w, h = min(w, s.width-px(48)), min(h, s.height-px(48))
	}
	p.width = min(s.width, max(p.minWidth, w))
	p.height = min(s.height, max(p.minHeight, h))
	p.x = s.left + (s.width-p.width)/2
	p.y = s.top + (s.height-p.height)/2
	return p
}

func (p workbenchLayout) preference(s workbenchScreen) workbenchSize {
	return clientPreference(p.width-s.frameWidth, p.height-s.frameHeight, s.dpi, p.maximized, workbenchSize{})
}

func clientPreference(width, height, dpi int, maximized bool, old workbenchSize) workbenchSize {
	if maximized && old.valid() {
		old.Maximized = true
		return old
	}
	if dpi <= 0 || width <= 0 || height <= 0 {
		return old
	}
	v := workbenchSize{Width: (width*96 + dpi/2) / dpi, Height: (height*96 + dpi/2) / dpi, Maximized: maximized}
	if !v.valid() {
		return old
	}
	return v
}

func workbenchMetrics(hwnd uintptr) workbenchScreen {
	type monitorInfo struct {
		Size          uint32
		Monitor, Work windows.Rect
		Flags         uint32
	}
	var m monitorInfo
	m.Size = uint32(unsafe.Sizeof(m))
	const nearest, primary = 2, 1
	mode := uintptr(nearest)
	if hwnd == 0 {
		mode = primary
	}
	monitor, _, _ := monitorFromWindow.Call(hwnd, mode)
	if monitor != 0 {
		getMonitorInfo.Call(monitor, uintptr(unsafe.Pointer(&m)))
	}
	area := m.Work
	if area.Right <= area.Left || area.Bottom <= area.Top {
		x, _, _ := getSystemMetrics.Call(0)
		y, _, _ := getSystemMetrics.Call(1)
		area = windows.Rect{Right: int32(x), Bottom: int32(y)}
	}
	if area.Right <= area.Left || area.Bottom <= area.Top {
		area = windows.Rect{Right: 1024, Bottom: 720}
	}
	// Use the actual HWND's effective DPI where available. In a virtualized
	// process this is 96, so applying an additional system scale would double it.
	var dpi uintptr
	if hwnd != 0 && getDpiForWindow.Find() == nil {
		dpi, _, _ = getDpiForWindow.Call(hwnd)
	}
	if dpi == 0 && getDpiForSystem.Find() == nil {
		dpi, _, _ = getDpiForSystem.Call()
	}
	if dpi < 48 || dpi > 960 {
		dpi = 96
	}
	var frame windows.Rect
	const overlappedWindow = 0x00cf0000
	var ok uintptr
	if adjustFrameDPI.Find() == nil {
		ok, _, _ = adjustFrameDPI.Call(uintptr(unsafe.Pointer(&frame)), overlappedWindow, 0, 0, dpi)
	}
	if ok == 0 {
		frame = windows.Rect{}
		adjustFrame.Call(uintptr(unsafe.Pointer(&frame)), overlappedWindow, 0, 0)
	}
	return workbenchScreen{
		left: int(area.Left), top: int(area.Top), width: int(area.Right - area.Left), height: int(area.Bottom - area.Top),
		frameWidth: int(frame.Right - frame.Left), frameHeight: int(frame.Bottom - frame.Top), dpi: int(dpi),
	}
}

func ownWorkbenchWindow(hwnd uintptr) bool {
	if hwnd == 0 {
		return false
	}
	var pid uint32
	thread, _ := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &pid)
	return thread != 0 && pid == windows.GetCurrentProcessId()
}

func windowMinimized(hwnd uintptr) bool {
	v, _, _ := isIconic.Call(hwnd)
	return v != 0
}

func restoreToMaximized(hwnd uintptr) bool {
	// WINDOWPLACEMENT uses 32-bit fields on both Win32 and Win64.
	var p struct {
		length, flags, show    uint32
		minX, minY, maxX, maxY int32
		normal                 windows.Rect
	}
	p.length = uint32(unsafe.Sizeof(p))
	ok, _, _ := getPlacement.Call(hwnd, uintptr(unsafe.Pointer(&p)))
	const restoreMaximized = 2
	return ok != 0 && p.flags&restoreMaximized != 0
}

func workbenchRestoreMode(minimized, wasMaximized bool) uintptr {
	if !minimized {
		return 0
	}
	if wasMaximized {
		return swMaximize
	}
	return swRestore
}

func (p workbenchLayout) apply(hwnd uintptr) {
	const noZOrderOrActivate = 0x0004 | 0x0010
	setWindowPos.Call(hwnd, 0, uintptr(p.x), uintptr(p.y), uintptr(p.width), uintptr(p.height), noZOrderOrActivate)
	if p.maximized {
		procShowWindow.Call(hwnd, swMaximize)
	}
}

func observeWorkbenchSize(hwnd uintptr, dpi int, old workbenchSize) workbenchSize {
	var client windows.Rect
	if ok, _, _ := getClientRect.Call(hwnd, uintptr(unsafe.Pointer(&client))); ok == 0 {
		return old
	}
	maximized, _, _ := isZoomed.Call(hwnd)
	return clientPreference(int(client.Right-client.Left), int(client.Bottom-client.Top), dpi, maximized != 0, old)
}

func loadWorkbenchSize(path string) workbenchSize {
	var saved workbenchSize
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return saved
	}
	f, err := os.Open(path)
	if err != nil {
		return saved
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &saved) != nil || !saved.valid() {
		return workbenchSize{}
	}
	return saved
}

func saveWorkbenchSize(path string, saved workbenchSize) error {
	if !saved.valid() {
		return errors.New("invalid window size")
	}
	b, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".workbench-size-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
