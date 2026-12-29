//go:build darwin && cgo

package sbx

/*
#cgo darwin LDFLAGS: -framework AppKit -framework CoreGraphics
int leeBrowserHidden(int pid, int restore);
int leeBrowserScreens(int pid);
*/
import "C"

func macBrowserScreens(pid int) int {
	if pid < 2 {
		return -1
	}
	return int(C.leeBrowserScreens(C.int(pid)))
}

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
