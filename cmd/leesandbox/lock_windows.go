//go:build windows

package main

import (
	"errors"
	"os"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
)

// instanceLock is the held lock of the running instance.
type instanceLock struct {
	file *os.File
}

// acquireLock takes the single-instance lock under the Roaming root. The
// operating system holds it with the process: a crash releases it, so a stale
// file never blocks the next launch.
func acquireLock(paths sbx.Paths) (*instanceLock, error) {
	if err := os.MkdirAll(paths.Roaming, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath(paths), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	ol := new(windows.Overlapped)
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
	if err != nil {
		f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errLocked
		}
		return nil, err
	}
	return &instanceLock{file: f}, nil
}

// writeURL records the workbench address after the locked byte.
func (l *instanceLock) writeURL(url string) {
	if l != nil {
		writeLockRecord(l.file, url)
	}
}

// release clears the record and drops the lock. The file stays: removing it
// would let a launch that already opened it lock an unnamed file.
func (l *instanceLock) release() {
	if l == nil {
		return
	}
	_, _ = l.file.WriteAt(make([]byte, lockRecordSize), 0)
	l.file.Close()
}
