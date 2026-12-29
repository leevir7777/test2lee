//go:build darwin && cgo

package sbx

/*
#cgo darwin LDFLAGS: -framework AppKit
int leeBrowserHidden(int pid, int restore);
*/
import "C"

func macBrowserHidden(pid int, restore bool) bool {
	if pid <= 1 {
		return false
	}
	var show C.int
	if restore {
		show = 1
	}
	return C.leeBrowserHidden(C.int(pid), show) == 1
}
