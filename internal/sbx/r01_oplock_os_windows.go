//go:build windows

package sbx

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

var errOpGuardBusy = errors.New("operation lock guard is held by another process")

func tryLockOpGuard(f *os.File) error {
	if f == nil {
		return errors.New("操作锁 guard 文件为空")
	}
	var overlapped windows.Overlapped
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		&overlapped,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return errOpGuardBusy
		}
		return err
	}
	return nil
}

func unlockOpGuard(f *os.File) error {
	if f == nil {
		return nil
	}
	var overlapped windows.Overlapped
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &overlapped)
}
