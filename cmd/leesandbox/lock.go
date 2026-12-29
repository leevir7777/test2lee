package main

import (
	"os"
	"runtime"
	"strings"
)

// The lock file keeps one instance: its first bytes are locked by the running
// program for as long as it lives, and the workbench address is recorded
// after them so a second launch knows where to ask for attention.
const (
	lockRecordOffset = 16
	lockRecordSize   = 512
)

// trimLockRecord is the address stored in a lock file's record. The unused
// part of the record reads as NUL bytes.
func trimLockRecord(data []byte) string {
	return strings.TrimSpace(strings.Trim(string(data), "\x00"))
}

// writeLockRecord stores url in the record of the lock file f, which must be
// the handle holding the lock: the record starts with the locked byte.
func writeLockRecord(f *os.File, url string) {
	record := make([]byte, lockRecordSize)
	copy(record[lockRecordOffset:], url)
	_, _ = f.WriteAt(record, 0)
	runtime.KeepAlive(f)
}
