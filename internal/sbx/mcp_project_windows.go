package sbx

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func mcpRootVolume(base string) bool {
	if len(filepath.VolumeName(base)) != 2 || len(base) < 4 || strings.Contains(base[2:], ":") {
		return false
	}
	vol, e := windows.UTF16PtrFromString(base[:3])
	return e == nil && windows.GetDriveType(vol) == windows.DRIVE_FIXED
}
func mcpPlainEntry(info os.FileInfo) bool {
	raw, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && raw.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}
func mcpProjectHandle(f *os.File, expected string, dir bool) bool {
	h := windows.Handle(f.Fd())
	var stat windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &stat) != nil || stat.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (!dir && stat.NumberOfLinks != 1) {
		return false
	}
	buf := make([]uint16, 32768)
	n, e := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if e != nil || n == 0 || int(n) >= len(buf) {
		return false
	}
	actual := windows.UTF16ToString(buf[:n])
	p, e := windows.UTF16PtrFromString(expected)
	if e != nil {
		return false
	}
	n, e = windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
	return e == nil && n > 0 && int(n) < len(buf) && strings.EqualFold(actual, `\\?\`+windows.UTF16ToString(buf[:n]))
}
