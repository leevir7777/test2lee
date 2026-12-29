//go:build windows

package sbx

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Only the calling process owns this unnamed handle. Windows terminates the
// check on abrupt desktop/CLI exit as well as on an orderly cancellation.
func bindProbeLifetime(child *os.Process) (func(), error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	release := func() { _ = windows.CloseHandle(job) }
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		release()
		return nil, err
	}
	var assignErr error
	if err = child.WithHandle(func(h uintptr) {
		assignErr = windows.AssignProcessToJobObject(job, windows.Handle(h))
	}); err != nil || assignErr != nil {
		release()
		if err != nil {
			return nil, err
		}
		return nil, assignErr
	}
	return release, nil
}
