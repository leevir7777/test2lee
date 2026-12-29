//go:build !windows

package sbx

import (
	"errors"
	"os"
	"syscall"
)

var errOpGuardBusy = errors.New("operation lock guard is held by another process")

func tryLockOpGuard(f *os.File) error {
	if f == nil {
		return errors.New("操作锁 guard 文件为空")
	}
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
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
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
