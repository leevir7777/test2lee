//go:build windows

package main

import (
	"errors"
	"log"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Client dimensions in device-independent pixels.
const (
	windowTitle  = "Lee Sandbox"
	windowWidth  = 1440
	windowHeight = 940
	minWidth     = 820
	minHeight    = 520
)

var (
	user32            = windows.NewLazySystemDLL("user32.dll")
	procShowWindow    = user32.NewProc("ShowWindow")
	procSetForeground = user32.NewProc("SetForegroundWindow")
)

// webView2RuntimeKey is the registry key of the Evergreen WebView2 Runtime
// under Microsoft\EdgeUpdate\Clients, where the updater records it for the
// user (HKCU\Software) and for the machine (32-bit view of HKLM\Software).
const webView2RuntimeKey = `Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`

// webView2RuntimeKeys are the registry keys that hold the runtime's version,
// in the order they are read.
var webView2RuntimeKeys = []struct {
	key  registry.Key
	path string
}{
	{registry.CURRENT_USER, `Software\` + webView2RuntimeKey},
	{registry.LOCAL_MACHINE, `Software\` + webView2RuntimeKey},
	{registry.LOCAL_MACHINE, `Software\WOW6432Node\` + webView2RuntimeKey},
}

// errNoWebView2 is reported when the WebView2 Runtime the window needs is
// not installed; the message says where to get it.
var errNoWebView2 = errors.New("没有找到 Microsoft Edge WebView2 运行时，无法显示窗口。请从 https://developer.microsoft.com/microsoft-edge/webview2/ 安装 WebView2 Runtime 后重试")

// webView2Available reports whether the WebView2 Runtime is registered for
// this user or the machine.
func webView2Available() bool {
	return webView2Registered(func(root registry.Key, path string) (string, bool) {
		k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if err != nil {
			return "", false
		}
		defer k.Close()
		pv, _, err := k.GetStringValue("pv")
		return pv, err == nil
	})
}

// webView2Registered reports whether lookup finds a recorded runtime version
// in any of the keys. An absent value or the placeholder 0.0.0.0 means no
// runtime.
func webView2Registered(lookup func(root registry.Key, path string) (string, bool)) bool {
	for _, root := range webView2RuntimeKeys {
		pv, ok := lookup(root.key, root.path)
		if ok && pv != "" && pv != "0.0.0.0" {
			return true
		}
	}
	return false
}

// showWindow opens the window on url and blocks until it is closed. Every
// focus request brings it to the front.
func showWindow(url string, focus <-chan struct{}, paths sbx.Paths, svc *sbx.Service, srv *sbx.Server) error {
	if !webView2Available() {
		return errNoWebView2
	}
	log.Printf("leesandbox: opening window, WebView2 runtime present")
	statePath := filepath.Join(paths.Local, "workbench-window.json")
	saved := loadWorkbenchSize(statePath)
	plan := workbenchMetrics(0).layout(saved)
	if err := clearWebViewOverrides(); err != nil {
		return err
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:    false,
		DataPath: filepath.Join(paths.Local, "webview2"),
		WindowOptions: webview2.WindowOptions{
			IconId: 101,
			Title:  windowTitle,
			Width:  uint(plan.width),
			Height: uint(plan.height),
			Center: true,
		},
	})
	if w == nil {
		// The window runtime has written why it could not embed the browser.
		return errors.New("无法创建窗口（WebView2 未能嵌入，原因见日志）")
	}
	hwnd := w.Window()
	handle := uintptr(hwnd)
	if !ownWorkbenchWindow(handle) {
		return errors.New("无法确认工作台主窗口")
	}
	tray, err := installWorkbenchTray(hwnd, svc, srv, w.Dispatch)
	if err != nil {
		return err
	}
	defer tray.remove()
	defer bindWorkbenchDialogs(srv, handle, w.Dispatch)()
	metrics := workbenchMetrics(handle)
	plan = metrics.layout(saved)
	w.SetSize(plan.minWidth, plan.minHeight, webview2.HintMin)
	plan.apply(handle)
	last := plan.preference(metrics)
	sample := func() {
		if !ownWorkbenchWindow(handle) || windowMinimized(handle) {
			return
		}
		current := workbenchMetrics(handle)
		if current != metrics {
			metrics = current
			revised := metrics.layout(last)
			w.SetSize(revised.minWidth, revised.minHeight, webview2.HintMin)
		}
		last = observeWorkbenchSize(handle, metrics.dpi, last)
	}
	sample()
	if err := attachWorkbench(w, srv, url, filepath.Join(paths.Local, "webview2")); err != nil {
		return err
	}
	w.Navigate(url)
	log.Printf("leesandbox: window open on %s", url)
	// WebView destroys the HWND before Run returns. Remember its last
	// usable size on the UI thread and write once after a normal close.
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		pending := make(chan struct{}, 1)
		for {
			select {
			case <-done:
				return
			case _, ok := <-focus:
				if !ok {
					focus = nil
					continue
				}
				w.Dispatch(func() { bringToFront(hwnd) })
			case <-ticker.C:
				select {
				case pending <- struct{}{}:
					w.Dispatch(func() { sample(); <-pending })
				default:
				}
			}
		}
	}()
	w.Run()
	close(done)
	if last != saved {
		if err := saveWorkbenchSize(statePath, last); err != nil {
			log.Printf("leesandbox: could not save workbench size: %v", err)
		}
	}
	return nil
}

// bringToFront restores a minimized window and gives it the foreground.
func bringToFront(hwnd unsafe.Pointer) {
	handle := uintptr(hwnd)
	if !ownWorkbenchWindow(handle) {
		return
	}
	if visible, _, _ := user32.NewProc("IsWindowVisible").Call(handle); visible == 0 {
		procShowWindow.Call(handle, 5)
	}
	minimized := windowMinimized(handle)
	if mode := workbenchRestoreMode(minimized, minimized && restoreToMaximized(handle)); mode != 0 {
		procShowWindow.Call(handle, mode)
	}
	procSetForeground.Call(handle)
}

// report shows a startup failure: in a message box, as the program has no
// console to write to.
func report(err error) {
	title, _ := windows.UTF16PtrFromString(windowTitle)
	text, _ := windows.UTF16PtrFromString(err.Error())
	_, _, _ = windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), 0x10) // MB_ICONERROR
}
