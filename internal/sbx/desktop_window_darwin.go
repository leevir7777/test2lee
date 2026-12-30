//go:build darwin && cgo

package sbx

/*
#cgo darwin LDFLAGS: -framework AppKit -framework CoreGraphics
#cgo darwin,arm64 LDFLAGS: -framework ApplicationServices
int leeDesktopWindow(int pid, int action);
int leeAuthorizationVisible(void);
*/
import "C"

import (
	"runtime"
	"time"
)

func macDesktopAuthorization() int { return int(C.leeAuthorizationVisible()) }

func macDesktopWindow(pid, action int) int {
	if pid <= 1 {
		return 0
	}
	request := func(a int) int { return int(C.leeDesktopWindow(C.int(pid), C.int(a))) }
	if runtime.GOARCH == "arm64" && action == 1 {
		return confirmMacDesktopRestore(func() int64 { return macStart(pid) }, func(a int) int {
			if a == 0 {
				return request(4) // on screen and frontmost for this PID
			}
			return request(a)
		}, time.Sleep)
	}
	return request(action)
}
