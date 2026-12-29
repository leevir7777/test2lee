//go:build darwin && cgo

package sbx

/*
#cgo darwin LDFLAGS: -framework AppKit -framework CoreGraphics
int leeDesktopWindow(int pid, int action);
*/
import "C"

import (
	"runtime"
	"time"
)

func macDesktopWindow(pid, action int) int {
	if pid <= 1 {
		return 0
	}
	request := func(a int) int { return int(C.leeDesktopWindow(C.int(pid), C.int(a))) }
	if runtime.GOARCH == "arm64" && action == 1 {
		return confirmMacDesktopRestore(func() int64 { return macStart(pid) }, request, time.Sleep)
	}
	return request(action)
}

// AppKit activation is asynchronous. A successful request alone does not
// mean that this particular instance has a window after closing its last one.
func confirmMacDesktopRestore(birth func() int64, request func(int) int, sleep func(time.Duration)) int {
	started := birth()
	if started <= 0 || request(1) != 1 {
		return 0
	}
	for attempt := 0; attempt <= 10; attempt++ {
		if attempt > 0 {
			sleep(50 * time.Millisecond)
		}
		if birth() != started {
			return 0
		}
		if request(0) == 1 && birth() == started {
			return 1
		}
	}
	return 0
}
