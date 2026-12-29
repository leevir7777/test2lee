//go:build windows

package claudeinject

import (
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The WindowsApps root normally denies directory listing to a standard
// user. Ask Windows for the registered package names and actual install
// volumes instead. No shell, elevation or registry writes are involved.
func registeredDesktopPackages(programFiles string) ([]desktopPackage, bool, error) {
	standard, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DONT_VERIFY)
	if err != nil || !strings.EqualFold(filepath.Clean(programFiles), filepath.Clean(standard)) {
		// Never mix an explicitly redirected inventory with this user's
		// live package registrations.
		return nil, false, nil
	}
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	names := kernel.NewProc("GetPackagesByPackageFamily")
	path := kernel.NewProc("GetPackagePathByFullName")
	if names.Find() != nil || path.Find() != nil {
		return nil, false, nil
	}
	family, err := windows.UTF16PtrFromString("Claude_pzs8sxrjxfjjc")
	if err != nil {
		return nil, true, err
	}
	entries, err := queryDesktopPackages(func(count *uint32, pointers **uint16, size *uint32, data *uint16) windows.Errno {
		rc, _, _ := names.Call(uintptr(unsafe.Pointer(family)), uintptr(unsafe.Pointer(count)), uintptr(unsafe.Pointer(pointers)), uintptr(unsafe.Pointer(size)), uintptr(unsafe.Pointer(data)))
		return windows.Errno(rc)
	}, func(name *uint16, size *uint32, data *uint16) windows.Errno {
		rc, _, _ := path.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(size)), uintptr(unsafe.Pointer(data)))
		return windows.Errno(rc)
	})
	return entries, true, err
}

type packageFamilyLookup func(*uint32, **uint16, *uint32, *uint16) windows.Errno
type packagePathLookup func(*uint16, *uint32, *uint16) windows.Errno

func queryDesktopPackages(names packageFamilyLookup, path packagePathLookup) ([]desktopPackage, error) {
	var n, size uint32
	rc := names(&n, nil, &size, nil)
	if rc == windows.APPMODEL_ERROR_NO_PACKAGE || rc == windows.ERROR_NOT_FOUND || rc == 0 && n == 0 {
		return nil, nil
	}
	// The package set may grow between the size query and the read.
	for retry := 0; retry < 2 && rc == windows.ERROR_INSUFFICIENT_BUFFER; retry++ {
		if n == 0 || n > 256 || size == 0 || size > 65536 {
			return nil, ErrDesktopInventory
		}
		ptrs := make([]*uint16, n)
		buf := make([]uint16, size)
		rc = names(&n, &ptrs[0], &size, &buf[0])
		if rc != 0 {
			continue
		}
		if int(n) > len(ptrs) || int(size) > len(buf) {
			return nil, ErrDesktopInventory
		}
		var found []desktopPackage
		for _, ptr := range ptrs[:n] {
			// Each returned pointer must identify a terminated name within
			// the supplied buffer. Never read beyond the returned length.
			offset := uintptr(unsafe.Pointer(ptr)) - uintptr(unsafe.Pointer(&buf[0]))
			if offset%2 != 0 || offset/2 >= uintptr(size) {
				return nil, ErrDesktopInventory
			}
			start := offset / 2
			end := start
			for end < uintptr(size) && buf[end] != 0 {
				end++
			}
			if end == uintptr(size) {
				return nil, ErrDesktopInventory
			}
			name := windows.UTF16ToString(buf[start:end])
			if msixVersion(name) == "" {
				continue
			}
			entry := desktopPackage{name: name}
			root := make([]uint16, 32768)
			length := uint32(len(root))
			if path(ptr, &length, &root[0]) == 0 && length > 1 && length <= uint32(len(root)) && root[length-1] == 0 {
				entry.root = windows.UTF16ToString(root[:length])
			}
			// Keep an inaccessible package in the comparison. A newer
			// broken registration must not promote a stale signed EXE.
			found = append(found, entry)
		}
		return found, nil
	}
	return nil, ErrDesktopInventory
}
