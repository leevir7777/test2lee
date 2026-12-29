//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Workbench colors as Win32 COLORREFs (BGR).
const (
	paper       = 0xffffff
	ink         = 0x363636
	muted       = 0x706e6c
	strong      = 0x202020
	buttonBlack = 0x242424
	line        = 0xe8e8e8
	danger      = 0x3d3dc4
	focusGray   = 0x909090
)

var (
	dialogGDI        = windows.NewLazySystemDLL("gdi32.dll")
	dialogDWM        = windows.NewLazySystemDLL("dwmapi.dll")
	drawButton       = windows.NewCallback(dialogButtonMessage)
	selectGDI        = dialogGDI.NewProc("SelectObject")
	deleteGDI        = dialogGDI.NewProc("DeleteObject")
	textColor        = dialogGDI.NewProc("SetTextColor")
	backColor        = dialogGDI.NewProc("SetBkColor")
	drawText         = user32.NewProc("DrawTextW")
	invalidate       = user32.NewProc("InvalidateRect")
	getFocus         = user32.NewProc("GetFocus")
	whiteBrush, _, _ = dialogGDI.NewProc("GetStockObject").Call(0)
	appIcon, _, _    = user32.NewProc("LoadIconW").Call(dialogModule, 101)
)

type dialogStyle struct {
	dpi                                int
	font, heading, small               uintptr
	frame, field, targets, mark, track windows.Rect
	step, statusLines                  int
	hover                              uintptr
}

func rect(x, y, w, h int) windows.Rect {
	return windows.Rect{Left: int32(x), Top: int32(y), Right: int32(x + w), Bottom: int32(y + h)}
}

func (s *dialogStyle) px(n int) int { return (s.dpi*n + 48) / 96 }

func (s *dialogStyle) releaseFonts() {
	for _, f := range []uintptr{s.font, s.heading, s.small} {
		if f != 0 {
			deleteGDI.Call(f)
		}
	}
}

func (d *nativeDialog) repaint(r windows.Rect) {
	if r.Right > r.Left && d.hwnd != 0 {
		invalidate.Call(d.hwnd, uintptr(unsafe.Pointer(&r)), 0)
	}
}

func (d *nativeDialog) styleWindow() bool {
	// DWM handles the outer corners on Windows 11. The thin outline is
	// also drawn on Windows 10 where this attribute is unavailable.
	round := uint32(2)
	dialogDWM.NewProc("DwmSetWindowAttribute").Call(d.hwnd, 33, uintptr(unsafe.Pointer(&round)), 4)
	for _, id := range []uintptr{dialogAccept, dialogCancel, dialogDismiss, closeRemember, closeExit, closeTray} {
		if child := d.child(id); child != 0 {
			if ok, _, _ := trayControls.NewProc("SetWindowSubclass").Call(child, drawButton, id, 0); ok == 0 {
				return false
			}
		}
	}
	return d.layout(workbenchMetrics(d.owner))
}

func (d *nativeDialog) layout(screen workbenchScreen) bool {
	old := d.dialogStyle
	defer old.releaseFonts()
	d.dialogStyle = dialogStyle{dpi: screen.dpi}
	px := d.px
	face := trayText(d.spec.English, "Microsoft YaHei UI", "Segoe UI")
	font := func(size, weight int) uintptr {
		f, _, _ := dialogGDI.NewProc("CreateFontW").Call(uintptr(-px(size)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 4, 0, uintptr(unsafe.Pointer(winText(face))))
		return f
	}
	d.font, d.heading, d.small = font(14, 400), font(18, 600), font(13, 400)
	if d.font == 0 || d.heading == 0 || d.small == 0 {
		return false
	}
	dc, _, _ := user32.NewProc("GetDC").Call(d.hwnd)
	defer user32.NewProc("ReleaseDC").Call(d.hwnd, dc)
	measure := func(f uintptr, s string, width int) windows.Rect {
		original, _, _ := selectGDI.Call(dc, f)
		defer selectGDI.Call(dc, original)
		r := rect(0, 0, width, 0)
		drawText.Call(dc, uintptr(unsafe.Pointer(winText(s))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0xc10) // CALCRECT | WORDBREAK | NOPREFIX
		return r
	}
	place := func(id uintptr, f uintptr, x, y, w, h int) {
		child := d.child(id)
		sendDialogMessage(child, 0x30, f, 0)
		setWindowPos.Call(child, 0, uintptr(x), uintptr(y), uintptr(w), uintptr(h), 0x14)
	}
	width := px(448)
	progress := d.spec.Kind == "progress"
	if d.spec.Kind == "close" {
		width = px(476)
	}
	if progress {
		width = px(400)
	}
	width = min(width, screen.width)
	pad := px(24)
	content := width - 2*pad
	y := px(21)
	start := pad
	if appIcon != 0 {
		d.mark = rect(pad, y, px(26), px(26))
		start += px(36)
	}
	available := width - pad - start
	if !progress {
		available -= px(32)
		place(dialogDismiss, d.font, width-px(46), px(17), px(30), px(30))
	}
	titleHeight := int(measure(d.heading, d.spec.Title, available).Bottom)
	place(dialogHeading, d.heading, start, y+max(0, (px(26)-titleHeight)/2), available, titleHeight+px(2))
	y += max(px(26), titleHeight) + px(14)
	lineHeight := int(measure(d.font, "Ag", content).Bottom)
	if progress {
		place(dialogBody, d.font, pad, y, content, 2*lineHeight)
		d.statusLines = max(2, int(sendDialogMessage(d.child(dialogBody), 0xba, 0, 0)))
		if d.statusLines > 2 {
			place(dialogBody, d.font, pad, y, content, d.statusLines*lineHeight)
		}
		y += d.statusLines*lineHeight + px(12)
		d.track = rect(pad, y, content, px(4))
		y += px(28)
	} else {
		// Ask the real multiline EDIT for its wrapped line count. Keep
		// full lines and reserve a scrollbar only when there is overflow.
		readonly := func(id uintptr, inset, limit int) int {
			h := d.child(id)
			if h == 0 {
				return 0
			}
			inner := content - 2*inset
			scroll := user32.NewProc("ShowScrollBar")
			place(id, d.font, pad+inset, y+inset, inner, lineHeight)
			scroll.Call(h, 1, 0)
			sendDialogMessage(h, 0xd3, 3, 0) // EM_SETMARGINS
			n := max(1, int(sendDialogMessage(h, 0xba, 0, 0)))
			limit = max(1, min(limit, (screen.height-y-px(150))/lineHeight))
			height := min(n, limit) * lineHeight
			style, _, _ := user32.NewProc("GetWindowLongW").Call(h, ^uintptr(15))
			style &^= 0x10000
			if n > limit {
				style |= 0x10000
			}
			user32.NewProc("SetWindowLongW").Call(h, ^uintptr(15), style)
			place(id, d.font, pad+inset, y+inset, inner, height)
			if n > limit {
				scroll.Call(h, 1, 1)
			}
			return height + 2*inset
		}
		if height := readonly(dialogBody, 0, 10); height != 0 {
			y += height + px(17)
		}
		if height := readonly(dialogTargets, px(12), 7); height != 0 {
			d.targets = rect(pad, y, content, height)
			y += height + px(18)
		}
		if d.child(dialogEdit) != 0 {
			d.field = rect(pad, y, content, px(38))
			place(dialogEdit, d.font, pad+px(11), y+(px(38)-lineHeight)/2, content-px(22), lineHeight)
			y += px(38 + 18)
		}
		if d.spec.Kind == "close" {
			place(closeRemember, d.small, pad, y, content, px(22))
			y += px(22 + 20)
		}
		x := width - pad
		for _, id := range []uintptr{closeTray, closeExit, dialogAccept, dialogCancel} {
			h := d.child(id)
			if h == 0 {
				continue
			}
			w := max(px(78), int(measure(d.small, buttonText(h), width).Right)+px(36))
			x -= w
			place(id, d.small, x, y, w, px(36))
			x -= px(9)
		}
		y += px(36 + 21)
	}
	d.frame = rect(0, 0, width, y)
	center := rect(screen.left, screen.top, screen.width, screen.height)
	if d.owner != 0 && !windowMinimized(d.owner) {
		user32.NewProc("GetWindowRect").Call(d.owner, uintptr(unsafe.Pointer(&center)))
	}
	x := max(screen.left, min(screen.left+screen.width-width, (int(center.Left+center.Right)-width)/2))
	top := max(screen.top, min(screen.top+screen.height-y, (int(center.Top+center.Bottom)-y)/2))
	ok, _, _ := setWindowPos.Call(d.hwnd, 0, uintptr(x), uintptr(top), uintptr(width), uintptr(y), 0x14)
	return ok != 0
}

func buttonText(h uintptr) string {
	var buf [128]uint16
	user32.NewProc("GetWindowTextW").Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf[:])
}

func (d *nativeDialog) styleMessage(msg, wp, lp uintptr) uintptr {
	switch msg {
	case 0x2e0: // WM_DPICHANGED
		screen := workbenchMetrics(d.hwnd)
		if screen.dpi != d.dpi && d.dpi != 0 {
			d.layout(screen)
		}
		return 1
	case 0x138, 0x133: // WM_CTLCOLORSTATIC / WM_CTLCOLOREDIT
		color := uintptr(ink)
		if lp == d.child(dialogBody) {
			color = muted
		}
		if lp == d.child(dialogHeading) {
			color = strong
		}
		textColor.Call(wp, color)
		backColor.Call(wp, paper)
		return whiteBrush
	case 0x136:
		return whiteBrush
	case 0x14:
		return 1
	case 0xf, 0x318: // WM_PAINT or WM_PRINTCLIENT
		paintControl(d.hwnd, wp, d.drawFrame)
		return 1
	}
	return 0
}

// WM_PRINTCLIENT follows the same rendering path as WM_PAINT.
func paintControl(h, dc uintptr, paint func(uintptr)) {
	var ps struct {
		dc              uintptr
		erase           int32
		bounds          windows.Rect
		restore, update int32
		reserved        [32]byte
	}
	if dc == 0 {
		dc, _, _ = user32.NewProc("BeginPaint").Call(h, uintptr(unsafe.Pointer(&ps)))
		defer user32.NewProc("EndPaint").Call(h, uintptr(unsafe.Pointer(&ps)))
	}
	if dc != 0 {
		paint(dc)
	}
}

func rounded(dc uintptr, r windows.Rect, radius int, border, fill uintptr) {
	if r.Right <= r.Left {
		return
	}
	pen, _, _ := dialogGDI.NewProc("CreatePen").Call(0, 1, border)
	brush, _, _ := dialogGDI.NewProc("CreateSolidBrush").Call(fill)
	oldPen, _, _ := selectGDI.Call(dc, pen)
	oldBrush, _, _ := selectGDI.Call(dc, brush)
	dialogGDI.NewProc("RoundRect").Call(dc, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right), uintptr(r.Bottom), uintptr(2*radius), uintptr(2*radius))
	selectGDI.Call(dc, oldPen)
	selectGDI.Call(dc, oldBrush)
	deleteGDI.Call(pen)
	deleteGDI.Call(brush)
}

func (d *nativeDialog) animate() {
	d.step = (d.step + 1) % 80
	d.repaint(d.track)
}

func (d *nativeDialog) drawFrame(dc uintptr) {
	if d.dpi == 0 {
		return
	}
	px := d.px
	rounded(dc, d.frame, 0, 0xdadada, paper)
	if appIcon != 0 {
		user32.NewProc("DrawIconEx").Call(dc, uintptr(d.mark.Left), uintptr(d.mark.Top), appIcon, uintptr(px(26)), uintptr(px(26)), 0, 0, 3)
	}
	if d.track.Right != 0 {
		// Indeterminate activity only. Never estimate a completion percentage.
		track := d.track
		rounded(dc, track, px(2), line, line)
		width := track.Right - track.Left
		track.Left += int32(min(d.step, 80-d.step)) * width * 3 / 160
		track.Right = track.Left + width/4
		rounded(dc, track, px(2), buttonBlack, buttonBlack)
	}
	rounded(dc, d.targets, px(8), line, paper)
	border := uintptr(line)
	if f, _, _ := getFocus.Call(); f != 0 && f == d.child(dialogEdit) {
		border = focusGray
	}
	rounded(dc, d.field, px(8), border, paper)
}

// Keep the standard BUTTON window procedure for UI Automation, keyboard
// defaults, click/press state and checkboxes. Replace its painting only.
func dialogButtonMessage(h, msg, wp, lp, id, ref uintptr) uintptr {
	d := currentDialog.Load()
	if d != nil && d.dpi != 0 {
		switch msg {
		case 0xf, 0x318:
			paintControl(h, wp, func(dc uintptr) { d.drawButton(h, id, dc) })
			return 0
		case 0x14:
			return 1
		case 0x200: // WM_MOUSEMOVE
			if d.hover != h {
				d.hover = h
				var track struct {
					size, flags uint32
					hwnd        uintptr
					timeout     uint32
				}
				track.size, track.flags, track.hwnd = uint32(unsafe.Sizeof(track)), 2, h
				user32.NewProc("TrackMouseEvent").Call(uintptr(unsafe.Pointer(&track)))
				invalidate.Call(h, 0, 0)
			}
		case 0x2a3:
			if d.hover == h {
				d.hover = 0
			}
			invalidate.Call(h, 0, 0)
		case 0x7, 0x8, 0xf1, 0xf3, 0xf4, 0x128:
			invalidate.Call(h, 0, 0)
		}
	}
	result, _, _ := trayControls.NewProc("DefSubclassProc").Call(h, msg, wp, lp)
	return result
}

func (d *nativeDialog) drawButton(h, id, dc uintptr) {
	var r windows.Rect
	getClientRect.Call(h, uintptr(unsafe.Pointer(&r)))
	user32.NewProc("FillRect").Call(dc, uintptr(unsafe.Pointer(&r)), whiteBrush)
	px := d.px
	focused, _, _ := getFocus.Call()
	focus := focused == h && sendDialogMessage(h, 0x129, 0, 0)&1 == 0
	hot := d.hover == h
	pressed := sendDialogMessage(h, 0xf2, 0, 0)&4 != 0
	label := buttonText(h)
	fg, bg, edge := uintptr(ink), uintptr(paper), uintptr(0xdedede)
	flags := uintptr(0x825) // center, vcenter, single, noprefix
	font := d.small
	switch id {
	case closeRemember:
		size := px(15)
		box := rect(0, (int(r.Bottom)-size)/2, size, size)
		if hot || focus {
			edge = focusGray
		}
		if sendDialogMessage(h, 0xf0, 0, 0) == 1 {
			rounded(dc, box, px(4), buttonBlack, buttonBlack)
			drawLabel(dc, d.small, box, "✓", paper, flags)
		} else {
			rounded(dc, box, px(4), edge, paper)
		}
		r.Left = int32(px(23))
		flags &^= 1
	case dialogDismiss:
		label = "×"
		font = d.heading
		fg = muted
		if hot || pressed {
			rounded(dc, r, px(7), 0xf1f1f1, 0xf1f1f1)
		}
	default:
		if id == closeTray || id == dialogAccept && d.spec.Action == "" {
			fg, bg = paper, buttonBlack
			if hot {
				bg = 0x383838
			}
			if pressed {
				bg = 0x101010
			}
			edge = bg
		} else {
			if hot {
				bg = 0xf4f4f4
			}
			if pressed {
				bg = line
			}
			if id == closeExit || id == dialogAccept {
				fg = danger
				if hot {
					bg = 0xf5f5ff
					edge = 0xc0c0ee
				}
			}
		}
		if focus {
			edge = focusGray
		}
		rounded(dc, r, px(8), edge, bg)
	}
	drawLabel(dc, font, r, label, fg, flags)
	if focus && id != dialogCancel && id != closeRemember {
		inset := int32(px(4))
		r.Left += inset
		r.Right -= inset
		r.Top += inset
		r.Bottom -= inset
		user32.NewProc("DrawFocusRect").Call(dc, uintptr(unsafe.Pointer(&r)))
	}
}

func drawLabel(dc, font uintptr, r windows.Rect, s string, color, flags uintptr) {
	old, _, _ := selectGDI.Call(dc, font)
	textColor.Call(dc, color)
	dialogGDI.NewProc("SetBkMode").Call(dc, 1)
	drawText.Call(dc, uintptr(unsafe.Pointer(winText(s))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), flags)
	selectGDI.Call(dc, old)
}
