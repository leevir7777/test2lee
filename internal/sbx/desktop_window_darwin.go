//go:build darwin && cgo

package sbx

/*
#cgo darwin LDFLAGS: -framework AppKit -framework CoreGraphics
int leeDesktopWindow(int pid, int action);
*/
import "C"

func macDesktopWindow(pid, action int) int {
	if pid <= 1 {
		return 0
	}
	return int(C.leeDesktopWindow(C.int(pid), C.int(action)))
}
