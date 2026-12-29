//go:build darwin && cgo

package main

/*
#cgo darwin LDFLAGS: -framework Cocoa -framework WebKit -framework QuartzCore
#include <stdlib.h>
#include "window_darwin.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// AppKit's application loop and all native controls belong to the initial thread.
func init() { runtime.LockOSThread() }

type macDesktop struct {
	service  *sbx.Service
	server   *sbx.Server
	shutting atomic.Bool
	smoke    bool
	stopped  atomic.Bool
}

var activeMacDesktop atomic.Pointer[macDesktop]

func macBool(on bool) C.int {
	if on {
		return 1
	}
	return 0
}

func nativeText(message string, show func(*C.char)) {
	value := C.CString(strings.ToValidUTF8(message, "�"))
	defer C.free(unsafe.Pointer(value))
	show(value)
}

func showVersionNotice(s string) {
	nativeText(s, func(t *C.char) { C.leeStartupNotice(t) })
}

func report(err error) {
	if os.Getenv("LEE_SANDBOX_TEST_MAC_WINDOW") == "1" || os.Getenv("LEE_SANDBOX_TEST_HEADLESS") == "1" {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	showVersionNotice(err.Error())
}

func showWindow(url string, focus <-chan struct{}, paths sbx.Paths, svc *sbx.Service, srv *sbx.Server) error {
	options, err := newWebKitSession(url, srv.URL(), srv.Token())
	if err != nil {
		return err
	}
	d := &macDesktop{service: svc, server: srv, smoke: os.Getenv("LEE_SANDBOX_TEST_MAC_WINDOW") == "1"}
	if d.smoke && !d.emptySmokeHome() {
		return errors.New("macOS window test requires an empty, isolated temporary home")
	}
	if !activeMacDesktop.CompareAndSwap(nil, d) {
		return errLocked
	}
	defer activeMacDesktop.CompareAndSwap(d, nil)
	if err := srv.BindDarwinWebView(options.cookieName, options.cookieValue); err != nil {
		return err
	}
	srv.SetDialogHandler(macDialog)
	defer srv.SetDialogHandler(nil)
	srv.SetMountPicker(chooseMacMount)
	defer srv.SetMountPicker(nil)

	page := C.CString(url)
	script := C.CString(options.script)
	rules := C.CString(options.rules)
	name := C.CString(options.cookieName)
	secret := C.CString(options.cookieValue)
	defer C.free(unsafe.Pointer(page))
	defer C.free(unsafe.Pointer(script))
	defer C.free(unsafe.Pointer(rules))
	defer C.free(unsafe.Pointer(name))
	defer C.free(unsafe.Pointer(secret))
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case _, ok := <-focus:
				if !ok {
					return
				}
				C.leeBringForward()
			}
		}
	}()
	result := C.leeWindowRun(page, script, rules, name, secret, macBool(d.smoke), macBool(svc.Prefs().Language == "en-US"))
	if result != 0 {
		return fmt.Errorf("macOS 工作台启动或身份验证失败（%d）", result)
	}
	if d.smoke {
		if !d.stopped.Load() {
			return errors.New("macOS window test did not complete verified shutdown")
		}
		fmt.Println("Lee Sandbox WKWebView authenticated, hidden, restored, reconnected and stopped")
	}
	return nil
}

// This test drives real close preferences. Never arm it against an existing
// workspace, a redirected state DB, or paths outside the fresh test home.
func (d *macDesktop) emptySmokeHome() bool {
	if !d.smoke || d.service == nil || d.service.Store == nil || os.Getenv("LEE_SANDBOX_STATE_DB") != "" || os.Getenv("LEE_SANDBOX_DB_PATH") != "" {
		return false
	}
	p := d.service.Paths
	home := os.Getenv("HOME")
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil || !filepath.IsAbs(home) || filepath.Dir(home) != temp || !strings.HasPrefix(filepath.Base(home), "lee-wk-smoke-") ||
		p.Local != filepath.Join(home, "Local") || p.Roaming != filepath.Join(home, "Roaming") ||
		os.Getenv("LEE_SANDBOX_HOST_SSH") != filepath.Join(home, ".ssh") {
		return false
	}
	for _, dir := range []string{home, p.Local, p.Roaming, filepath.Join(home, ".ssh")} {
		info, e := os.Lstat(dir)
		if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			return false
		}
	}
	db, e := filepath.EvalSymlinks(p.StateDB())
	if e != nil || !strings.HasPrefix(db, p.Roaming+string(filepath.Separator)) {
		return false
	}
	boxes, e := d.service.Store.ListSandboxes()
	return e == nil && len(boxes) == 0
}

//export leeSmokeClosePref
func leeSmokeClosePref(mode C.int) C.int {
	d := activeMacDesktop.Load()
	if d == nil || !d.emptySmokeHome() || (mode != 1 && mode != 2) {
		return 0
	}
	p := d.service.Prefs()
	p.CloseBehavior = map[C.int]string{1: "tray", 2: "exit"}[mode]
	_, e := d.service.UpdatePrefs(p)
	return macBool(e == nil && leeWindowPrefs()&3 == mode)
}

// Invoked by the desktop handler off the AppKit thread. This is a selection
// only. The backend must still validate the root, identity and access mode.
func chooseMacMount() (string, error) {
	d := activeMacDesktop.Load()
	if d == nil || d.shutting.Load() || d.smoke {
		return "", errors.New("工作台暂时无法选择目录")
	}
	var value *C.char
	choice := C.leeChooseMount(&value)
	if value != nil {
		defer C.free(unsafe.Pointer(value))
	}
	if choice == 0 {
		return "", nil
	}
	if choice != 1 || value == nil || activeMacDesktop.Load() != d || d.shutting.Load() {
		return "", errors.New("无法打开 macOS 目录选择器")
	}
	path := C.GoString(value)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("请选择有效的本机目录")
	}
	return path, nil
}

func macDialog(ctx context.Context, d sbx.Dialog) (sbx.DialogResult, error) {
	if err := ctx.Err(); err != nil {
		return sbx.DialogResult{}, err
	}
	title := C.CString(d.Title)
	text := C.CString(d.Text)
	kind := C.CString(d.Kind)
	action := C.CString(d.Action)
	initial := C.CString(d.Initial)
	defer C.free(unsafe.Pointer(title))
	defer C.free(unsafe.Pointer(text))
	defer C.free(unsafe.Pointer(kind))
	defer C.free(unsafe.Pointer(action))
	defer C.free(unsafe.Pointer(initial))
	var value *C.char
	choice := C.leeDialog(title, text, kind, action, initial, macBool(d.English), &value)
	if value != nil {
		defer C.free(unsafe.Pointer(value))
	}
	if err := ctx.Err(); err != nil {
		return sbx.DialogResult{}, err
	}
	if choice < 0 {
		return sbx.DialogResult{}, errors.New("无法打开 macOS 对话框")
	}
	var answer sbx.DialogResult
	answer.Accepted = choice == 1
	if value != nil && answer.Accepted && (d.Kind == "input" || d.Kind == "secret") {
		answer.Value = C.GoString(value)
	}
	return answer, nil
}

// Bits 0-1 identify ask, menu bar, or exit. Bit 2 selects English.
//
//export leeWindowPrefs
func leeWindowPrefs() C.int {
	d := activeMacDesktop.Load()
	if d == nil {
		return 0
	}
	p := d.service.Prefs()
	var mode C.int
	switch p.CloseBehavior {
	case "tray":
		mode = 1
	case "exit":
		mode = 2
	}
	if p.Language == "en-US" {
		mode |= 4
	}
	return mode
}

//export leeWindowClose
func leeWindowClose(mode, remember C.int) {
	d := activeMacDesktop.Load()
	if d == nil || (mode != 1 && mode != 2) {
		return
	}
	if remember != 0 && d.service.Store != nil {
		pref := d.service.Prefs()
		pref.CloseBehavior = map[C.int]string{1: "tray", 2: "exit"}[mode]
		if _, err := d.service.UpdatePrefs(pref); err != nil {
			nativeText("未能保存关闭偏好", func(s *C.char) { C.leeStartupNotice(s) })
		}
	}
	if mode != 2 || !d.shutting.CompareAndSwap(false, true) {
		return
	}
	go d.shutdown()
}

func (d *macDesktop) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	en := d.service.Prefs().Language == "en-US"
	confirm := func(product string) func(string) bool {
		return func(name string) bool {
			q := sbx.Dialog{Kind: "confirm", Title: "确认关闭 " + product + "？", Text: name + "\n尚未保存的工作可能丢失。", Action: "继续关闭"}
			if en {
				q = sbx.Dialog{Kind: "confirm", English: true, Title: "Close " + product + "?", Text: name + "\nUnsaved work may be lost.", Action: "Close"}
			}
			r, err := macDialog(ctx, q)
			return err == nil && r.Accepted
		}
	}
	browser := "浏览器"
	if en {
		browser = "Browser"
	}
	if d.smoke && !d.emptySmokeHome() {
		nativeText("Window test isolation lost", func(v *C.char) { C.leeEndShutdown(v) })
		return
	}
	err := d.server.ExitWorkbenchWithClients(ctx, func(s string) {
		nativeText(s, func(v *C.char) { C.leeShutdownProgress(v) })
	}, confirm("Claude Desktop"), confirm(browser))
	if err != nil {
		d.shutting.Store(false)
		message := err.Error()
		if errors.Is(err, sbx.ErrWorkbenchExitCancelled) {
			message = ""
		}
		nativeText(message, func(v *C.char) { C.leeEndShutdown(v) })
		return
	}
	d.stopped.Store(true)
	C.leeEndShutdown(nil)
}
