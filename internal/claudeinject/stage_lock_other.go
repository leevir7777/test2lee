//go:build !windows

package claudeinject

import (
	"os"
	"syscall"
)

func tryInstallFileLock(f *os.File, exclusive bool) error {
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	err := syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
	if err == syscall.EWOULDBLOCK {
		return ErrInstallBusy
	}
	return err
}

func lockStageFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}

func unlockStageFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
