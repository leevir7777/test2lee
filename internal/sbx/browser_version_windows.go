//go:build windows

package sbx

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Inspect the native image before launch, without running it with --version.
// This is a version check, not an Authenticode trust assertion.
func nativeBrowserVersion(exe string) string {
	var handle windows.Handle
	size, err := windows.GetFileVersionInfoSize(exe, &handle)
	if err != nil || size == 0 || size > 4<<20 {
		return ""
	}
	data := make([]byte, size)
	block := unsafe.Pointer(&data[0])
	if windows.GetFileVersionInfo(exe, 0, size, block) != nil {
		return ""
	}
	var info *windows.VS_FIXEDFILEINFO
	var length uint32
	if windows.VerQueryValue(block, `\`, unsafe.Pointer(&info), &length) != nil || info == nil ||
		uintptr(length) < unsafe.Sizeof(*info) || info.Signature != 0xFEEF04BD {
		return ""
	}
	ms, ls := info.ProductVersionMS, info.ProductVersionLS
	return fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&65535, ls>>16, ls&65535)
}
