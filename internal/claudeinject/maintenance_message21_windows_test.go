//go:build windows

package claudeinject

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Each child registers an isolated Win32 class. Its disabled, zero-sized
// tool window has no interactive surface, cannot take focus and is never
// shown. The program image is always the original, unmodified Go test file.
func TestMaintenance21WindowClose(t *testing.T) {
	const prefix = "LeeSandboxMaintenanceTest_"
	if len(os.Args) == 7 && os.Args[2] == "--" && os.Args[3] == "message-test" {
		name, dir, role := os.Args[4], os.Args[5], os.Args[6]
		if !strings.HasPrefix(name, prefix) || filepath.Base(dir) != "test-windows" || (role != "target" && role != "control") {
			t.Fatal("invalid window fixture")
		}
		runMaintenanceTestWindow(t, name, filepath.Join(dir, role))
		return
	}
	className := prefix + randomToken(12)
	root := filepath.Join(t.TempDir(), "test-windows")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spawn := func(role string) maintenanceTarget {
		t.Helper()
		base := filepath.Join(root, role)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		cmd := exec.CommandContext(ctx, self, "-test.run=^TestMaintenance21WindowClose$", "--", "message-test", className, root, role)
		cmd.Stderr, cmd.Stdout = os.Stderr, os.Stdout
		if err := cmd.Start(); err != nil {
			cancel()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			defer cancel()
			// The control child exits only via this file, never a window message.
			if err := os.WriteFile(base+".finish", nil, 0600); err != nil {
				t.Error(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Errorf("test window %s failed: %v", role, err)
			}
			if role == "control" {
				if _, err := os.Stat(base + ".closed"); !os.IsNotExist(err) {
					t.Error("other test window received a close request")
				}
			}
		})
		// No PROCESS_TERMINATE right is needed by this normal-exit test.
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(h) })
		entry := maintenanceTarget{h, cmd.Process.Pid}
		deadline := time.Now().Add(6 * time.Second)
		for {
			if _, err := os.Stat(base + ".ready"); err == nil {
				return entry
			}
			if exited, err := entry.wait(10 * time.Millisecond); err != nil || exited || time.Now().After(deadline) {
				t.Fatalf("test window %s failed to initialize", role)
			}
		}
	}
	target, control := spawn("target"), spawn("control")
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	if !control.matches(self, before, me.User.Sid, session) {
		t.Fatal("unexpected control image")
	}
	var report DesktopExitReport
	request := func(live []maintenanceTarget) ([]int, error) {
		return requestCloseForClass(live, className)
	}
	verified := false
	verify := func(live []maintenanceTarget) error {
		if verified || len(live) != 1 || live[0] != target || !target.matches(self, before, me.User.Sid, session) {
			return errUnverifiedProcess
		}
		verified = true
		return nil
	}
	stopped, err := closeCheckedTargets([]maintenanceTarget{target}, &report, 5*time.Second, request, verify)
	if err != nil || !slices.Equal(stopped, []int{target.pid}) || !slices.Equal(report.CloseRequestedPIDs, stopped) ||
		!slices.Equal(report.ExitedWithoutForcePIDs, stopped) || len(report.ForcedPIDs) != 0 {
		t.Fatalf("expected a normal targeted WM_CLOSE exit: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "target.closed")); err != nil || string(data) != "WM_CLOSE flushed" {
		t.Fatal("target exited without completing its file write")
	}
	if exited, err := control.wait(150 * time.Millisecond); err != nil || exited {
		t.Fatal("second process with the same window class was affected")
	}
	t.Log("Win32 PostMessageW(WM_CLOSE) delivered to one original-name test child; synced test write verified, no force, second same-class window unaffected")
}

func runMaintenanceTestWindow(t *testing.T, className, base string) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// WNDCLASSEXW and MSG as declared by WinUser.h.
	type windowClass struct {
		size, style                        uint32
		proc                               uintptr
		classExtra, windowExtra            int32
		instance, icon, cursor, background windows.Handle
		menu, name                         *uint16
		smallIcon                          windows.Handle
	}
	type message struct {
		hwnd           windows.HWND
		id             uint32
		wParam, lParam uintptr
		time           uint32
		x, y           int32
		private        uint32
	}
	const (
		wmClose            = 0x0010
		wsDisabledPopup    = 0x08000000 | 0x80000000
		wsExNoActivateTool = 0x08000000 | 0x00000080
		pmRemove           = 1
	)
	ui := windows.NewLazySystemDLL("user32.dll")
	defaultProc := ui.NewProc("DefWindowProcW")
	peek := ui.NewProc("PeekMessageW")
	dispatch := ui.NewProc("DispatchMessageW")
	closed := false
	var wc windowClass
	wc.size = uint32(unsafe.Sizeof(wc))
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &wc.instance); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(className)
	if err != nil {
		t.Fatal(err)
	}
	wc.name = name
	wc.proc = windows.NewCallback(func(h uintptr, id uint32, wp, lp uintptr) uintptr {
		if id == wmClose {
			closed = true
			return 0
		}
		out, _, _ := defaultProc.Call(h, uintptr(id), wp, lp)
		return out
	})
	if atom, _, e := ui.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		t.Fatalf("create test class: %v", e)
	}
	defer ui.NewProc("UnregisterClassW").Call(uintptr(unsafe.Pointer(name)), uintptr(wc.instance))
	window, _, e := ui.NewProc("CreateWindowExW").Call(wsExNoActivateTool, uintptr(unsafe.Pointer(name)), 0,
		wsDisabledPopup, 0, 0, 0, 0, 0, 0, uintptr(wc.instance), 0)
	if window == 0 {
		t.Fatalf("create test window: %v", e)
	}
	defer ui.NewProc("DestroyWindow").Call(window)
	if err := os.WriteFile(base+".ready", nil, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for !closed {
		if time.Now().After(deadline) {
			t.Fatal("test window timeout")
		}
		var msg message
		if ok, _, _ := peek.Call(uintptr(unsafe.Pointer(&msg)), window, 0, 0, pmRemove); ok != 0 {
			dispatch.Call(uintptr(unsafe.Pointer(&msg)))
			continue
		}
		if _, err := os.Stat(base + ".finish"); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	f, err := os.OpenFile(base+".closed", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteString("WM_CLOSE flushed"); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}
