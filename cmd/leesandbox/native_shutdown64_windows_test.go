//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
)

// The timer clicks only this test thread's owned dialog. No desktop input,
// installed instance, live profile or system-wide window search is involved.
func TestNativeShutdown64(t *testing.T) {
	if os.Getenv("LEE_QA_NATIVE_CLOSE64") != "1" {
		t.Skip("displays a disposable test owner and tray icon")
	}
	for _, mode := range []string{"choice", "remembered", "tray"} {
		t.Run(mode, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			dir := t.TempDir()
			store, err := sbx.OpenStore(filepath.Join(dir, "data.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			svc := &sbx.Service{Store: store, Paths: sbx.Paths{Local: dir, Roaming: dir}}
			srv := sbx.NewServer(svc)
			h, _, err := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(winText("STATIC"))), uintptr(unsafe.Pointer(winText("Lee Sandbox QA 64"))), 0x80c00000, 40, 40, 720, 460, 0, 0, dialogModule, 0)
			if h == 0 {
				t.Fatal(err)
			}
			defer func() {
				if ownWorkbenchWindow(h) {
					user32.NewProc("DestroyWindow").Call(h)
				}
			}()
			q := make(chan func(), 16)
			tray, err := installWorkbenchTray(*(*unsafe.Pointer)(unsafe.Pointer(&h)), svc, srv, func(f func()) { q <- f })
			if err != nil {
				t.Fatal(err)
			}
			defer tray.remove()
			procShowWindow.Call(h, 4)
			visible := func() bool { v, _, _ := user32.NewProc("IsWindowVisible").Call(h); return v != 0 }
			var choice uintptr
			cb := windows.NewCallback(func(_, _, _, _ uintptr) (result uintptr) {
				d := currentDialog.Load()
				if choice == 0 || d == nil || d.owner != h || d.hwnd == 0 {
					return
				}
				button := d.child(choice)
				if button == 0 {
					button = d.child(dialogCancel)
				}
				choice = 0
				sendDialogMessage(button, 0xf5, 0, 0) // BM_CLICK
				return 0
			})
			timer, _, _ := user32.NewProc("SetTimer").Call(0, 0, 80, cb)
			if timer == 0 {
				t.Fatal("timer unavailable")
			}
			defer user32.NewProc("KillTimer").Call(0, timer)
			switch mode {
			case "choice":
				choice = closeCancel
				sendDialogMessage(h, 0x112, 0xf060, 0) // SC_CLOSE (Alt+F4 and title-bar close)
				if choice != 0 || !visible() || tray.stopping {
					t.Fatal("cancel lost")
				}
				choice = closeExit
				sendDialogMessage(h, 0x10, 0, 0)
			case "remembered":
				if err := store.SetSetting("app_prefs", `{"close_behavior":"exit","close_choice_confirmed":true}`); err != nil {
					t.Fatal(err)
				}
				if svc.Prefs().CloseBehavior != "exit" {
					t.Fatal("preference ignored")
				}
				// Simulate unreadable task state, then recover and retry on the same window.
				if err := store.SetSetting("ai_tasks", "{"); err != nil {
					t.Fatal(err)
				}
				sendDialogMessage(h, 0x112, 0xf060, 0)
				choice = dialogAccept
				deadline := time.After(5 * time.Second)
				for tray.stopping && !tray.allowed {
					select {
					case f := <-q:
						f()
					case <-deadline:
						t.Fatal("failure handling timeout")
					}
				}
				if tray.allowed || choice != 0 || !visible() || currentDialog.Load() != nil {
					t.Fatal("failed verification closed or blocked window")
				}
				if err := store.SetSetting("ai_tasks", "[]"); err != nil {
					t.Fatal(err)
				}
				sendDialogMessage(h, 0x112, 0xf060, 0)
			case "tray":
				if !tray.added {
					t.Fatal("tray unavailable")
				}
				choice = closeTray
				sendDialogMessage(h, 0x10, 0, 0)
				if visible() || tray.stopping {
					t.Fatal("tray did not retain window")
				}
				sendDialogMessage(h, trayEvent, 1, 0x202)
				if !visible() {
					t.Fatal("restore failed")
				}
				choice = dialogAccept
				tray.close(true) // selected trayQuit
			}
			if !visible() || choice != 0 || !tray.stopping || tray.allowed || currentDialog.Load() == nil {
				t.Fatal("close bypassed verification")
			}
			sendDialogMessage(h, 0x10, 0, 0)
			if !ownWorkbenchWindow(h) || tray.allowed {
				t.Fatal("second close bypassed verification")
			}
			deadline := time.After(5 * time.Second)
			for !tray.allowed {
				select {
				case f := <-q:
					f()
				case <-deadline:
					t.Fatal("shutdown timeout")
				}
			}
			if !ownWorkbenchWindow(h) || currentDialog.Load() != nil {
				t.Fatal("owner not retained through verification")
			}
			var msg struct {
				hwnd    uintptr
				id      uint32
				wp, lp  uintptr
				when    uint32
				x, y    int32
				private uint32
			}
			ok, _, _ := user32.NewProc("PeekMessageW").Call(uintptr(unsafe.Pointer(&msg)), h, 0x10, 0x10, 1)
			if ok == 0 {
				t.Fatal("no completed close")
			}
			user32.NewProc("DispatchMessageW").Call(uintptr(unsafe.Pointer(&msg)))
			if ownWorkbenchWindow(h) || tray.added {
				t.Fatal("owner or icon remained")
			}
		})
	}
}
