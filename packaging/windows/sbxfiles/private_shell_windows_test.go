package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Only an offline hive created in a fresh test directory is allowed. No
// predefined registry handles are overridden, and no key is mounted in HKCU
// or HKLM. A failure must never fall back to the normal installer shell.
func privateShell46(t *testing.T) (string, windowsShell) {
	t.Helper()
	if os.Getenv("LEE_TEST46_PRIVATE_SHELL") != "1" {
		t.Skip("opt in with LEE_TEST46_PRIVATE_SHELL=1 for private Windows integration tests")
	}
	dir := t.TempDir()
	if checkDir(dir) != nil {
		t.Fatal("redirected temporary directory")
	}
	for _, drive := range []string{"C:\\", dir} {
		var free uint64
		if err := windows.GetDiskFreeSpaceEx(wide46(t, drive), &free, nil, nil); err != nil || free < (4<<30)+(750<<20) {
			t.Fatalf("insufficient temporary space (%d MiB): %v", free>>20, err)
		}
	}
	// Let Windows create a new empty application hive for the calling
	// process. Do not import an existing hive or copy a user's registry.
	path := filepath.Join(dir, "private.dat")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("application hive must be new")
	}
	filename := wide46(t, path)
	const regProcessAppKey = 1
	var private registry.Key
	load := windows.NewLazySystemDLL("advapi32.dll").NewProc("RegLoadAppKeyW")
	rc, _, _ := load.Call(uintptr(unsafe.Pointer(filename)), uintptr(unsafe.Pointer(&private)),
		registry.READ|registry.WRITE, regProcessAppKey, 0)
	if rc != 0 || private == 0 || private == registry.CURRENT_USER || private == registry.LOCAL_MACHINE {
		t.Fatalf("opening a process-private hive: %d", rc)
	}
	t.Cleanup(func() {
		if err := private.Close(); err != nil {
			t.Error(err)
		}
	})
	state, err := newShell("test-private46", dir)
	if err != nil {
		t.Fatal(err)
	}
	state.root = private
	for _, link := range state.links {
		rel, err := filepath.Rel(dir, link)
		if err != nil || !filepath.IsLocal(rel) || checkDir(filepath.Dir(link)) != nil {
			t.Fatal("shortcut outside private test tree")
		}
	}
	return dir, state
}

func wide46(t *testing.T, s string) *uint16 {
	t.Helper()
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// IShellLinkW, IShellLinkDataList and IPersistFile, matching the interfaces
// used by ShellTemplate in Sbx.nsi. Only save/load local files. Never call
// Resolve, ShellExecute, the installer, the uninstaller or a shortcut target.
type shellLink46 struct{ vtable *[21]uintptr }

//go:uintptrescapes
func (p *shellLink46) call(t *testing.T, slot int, args ...uintptr) {
	t.Helper()
	hr, _, _ := syscall.SyscallN(p.vtable[slot], append([]uintptr{uintptr(unsafe.Pointer(p))}, args...)...)
	if int32(hr) < 0 {
		t.Fatalf("Shell Link method %d: HRESULT %#x", slot, uint32(hr))
	}
}

func guid46(t *testing.T, id string) *windows.GUID {
	t.Helper()
	g, err := windows.GUIDFromString(id)
	if err != nil {
		t.Fatal(err)
	}
	return &g
}

func (p *shellLink46) query(t *testing.T, id string) *shellLink46 {
	t.Helper()
	var result *shellLink46
	p.call(t, 0, uintptr(unsafe.Pointer(guid46(t, id))), uintptr(unsafe.Pointer(&result)))
	if result == nil {
		t.Fatal("Shell Link interface unavailable")
	}
	return result
}

// When the file exists at SetPath time, Shell Link may expand a short
// component of the test TEMP path. Accept only the system long spelling
// of the expected local target, verified against both open file handles.
func sameLinkTarget46(actual, expected string) bool {
	if strings.EqualFold(actual, expected) {
		return true
	}
	name, err := windows.UTF16PtrFromString(expected)
	if err != nil || !filepath.IsAbs(expected) {
		return false
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetLongPathName(name, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || n >= uint32(len(buf)) || !strings.EqualFold(actual, windows.UTF16ToString(buf[:n])) {
		return false
	}
	want, err := os.Open(expected)
	if err != nil {
		return false
	}
	defer want.Close()
	got, err := os.Open(actual)
	if err != nil {
		return false
	}
	defer got.Close()
	a, errA := want.Stat()
	b, errB := got.Stat()
	return errA == nil && errB == nil && a.Mode().IsRegular() && os.SameFile(a, b)
}

func nativeLink46(t *testing.T, file, target string, save bool) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && !errors.Is(err, syscall.Errno(1)) {
		t.Fatal(err)
	}
	defer windows.CoUninitialize()
	var link *shellLink46
	clsid := guid46(t, "{00021401-0000-0000-C000-000000000046}")
	iid := guid46(t, "{000214F9-0000-0000-C000-000000000046}")
	create := windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
	hr, _, _ := create.Call(uintptr(unsafe.Pointer(clsid)), 0, 1, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&link)))
	if int32(hr) < 0 || link == nil {
		t.Fatalf("create in-process Shell Link: HRESULT %#x", uint32(hr))
	}
	defer link.call(t, 2)
	flags := link.query(t, "{45E2B4AE-B1C3-11D0-B92F-00A0C90312E1}")
	defer flags.call(t, 2)
	disk := link.query(t, "{0000010B-0000-0000-C000-000000000046}")
	defer disk.call(t, 2)
	const noTracking = 0x00040000 | 0x00100000
	var bits uint32
	if save {
		link.call(t, 20, uintptr(unsafe.Pointer(wide46(t, target))))
		link.call(t, 9, uintptr(unsafe.Pointer(wide46(t, filepath.Dir(target)))))
		flags.call(t, 6, uintptr(unsafe.Pointer(&bits)))
		flags.call(t, 7, uintptr(bits|noTracking))
		disk.call(t, 6, uintptr(unsafe.Pointer(wide46(t, file))), 1)
		return
	}
	disk.call(t, 5, uintptr(unsafe.Pointer(wide46(t, file))), 0)
	flags.call(t, 6, uintptr(unsafe.Pointer(&bits)))
	var path, cwd, args [1024]uint16
	link.call(t, 3, uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)), 0, 4) // SLGP_RAWPATH
	link.call(t, 8, uintptr(unsafe.Pointer(&cwd[0])), uintptr(len(cwd)))
	link.call(t, 10, uintptr(unsafe.Pointer(&args[0])), uintptr(len(args)))
	if !sameLinkTarget46(windows.UTF16ToString(path[:]), target) ||
		!strings.EqualFold(windows.UTF16ToString(cwd[:]), filepath.Dir(target)) ||
		args[0] != 0 || bits&noTracking != noTracking {
		t.Fatalf("unexpected %s target, working directory, arguments or flags (%#x)", filepath.Base(file), bits)
	}
}
