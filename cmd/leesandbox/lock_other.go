//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// instanceLock is the held lock of the running instance.
type instanceLock struct {
	file *os.File
}

// acquireLock takes the single-instance lock under the Roaming root with an
// exclusive flock, which the operating system drops when the process ends.
func acquireLock(paths sbx.Paths) (*instanceLock, error) {
	if err := os.MkdirAll(paths.Roaming, 0o700); err != nil {
		return nil, err
	}
	f, err := openPrivateRecord(lockPath(paths), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errLocked
		}
		return nil, err
	}
	return &instanceLock{file: f}, nil
}

// Only ordinary, singly linked files owned by this user may hold native
// focus records or encrypted startup events. Do not follow a symlink or
// block on an unexpected FIFO while the app is being opened from Finder.
func openPrivateRecord(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) == os.Geteuid() && st.Nlink == 1 {
			if info.Mode().Perm() == 0o600 || f.Chmod(0o600) == nil {
				return f, nil
			}
		}
	}
	_ = f.Close()
	return nil, os.ErrPermission
}

// writeURL records the workbench address after the locked byte.
func (l *instanceLock) writeURL(url string) {
	if l == nil {
		return
	}
	if l != nil {
		writeLockRecord(l.file, url)
	}
}

// release clears the record and drops the lock.
func (l *instanceLock) release() {
	if l == nil {
		return
	}
	_, _ = l.file.WriteAt(make([]byte, lockRecordSize), 0)
	l.file.Close()
}
