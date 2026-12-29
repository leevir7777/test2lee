//go:build !windows

package sbx

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// osMutexHandle is a best-effort flock fallback for non-Windows development
// hosts. Production target is Windows; this keeps the package testable on
// Linux/macOS.
type osMutexHandle struct {
	f        *os.File
	acquired bool
}

func createNamedMutex(name string) (*osMutexHandle, error) {
	sum := sha256.Sum256([]byte(name))
	path := filepath.Join(os.TempDir(), "lee-sandbox-update-"+hex.EncodeToString(sum[:])[:16]+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return &osMutexHandle{f: f}, nil
}

func (m *osMutexHandle) acquire(timeoutMS uint32) bool {
	flag := syscall.LOCK_EX | syscall.LOCK_NB
	if timeoutMS > 0 {
		// Non-blocking try-lock is sufficient for the serialized switch.
		flag = syscall.LOCK_EX | syscall.LOCK_NB
	}
	if err := syscall.Flock(int(m.f.Fd()), flag); err != nil {
		return false
	}
	m.acquired = true
	return true
}

func (m *osMutexHandle) release() error {
	if m == nil || !m.acquired {
		return nil
	}
	if err := syscall.Flock(int(m.f.Fd()), syscall.LOCK_UN); err != nil {
		m.acquired = false
		return err
	}
	m.acquired = false
	return nil
}

func (m *osMutexHandle) close() error {
	if m == nil || m.f == nil {
		return nil
	}
	return m.f.Close()
}

// acquireUpdateOSMutex is the non-Windows flock fallback used by tests and
// development hosts. Release errors are returned (A04).
func acquireUpdateOSMutex(roaming string) (func() error, error) {
	name := updateOSMutexName(roaming)
	h, err := createNamedMutex(name)
	if err != nil {
		return nil, fmt.Errorf("创建更新系统锁失败: %w", err)
	}
	if !h.acquire(0) {
		_ = h.close()
		return nil, fmt.Errorf("%w: 另一个进程正在执行更新切换（%s）", ErrUpdateAlreadyRunning, name)
	}
	release := func() error {
		relErr := h.release()
		closeErr := h.close()
		updateOSMutexReleases.Delete(roaming)
		if relErr == nil {
			return closeErr
		}
		return errors.Join(relErr, closeErr)
	}
	updateOSMutexReleases.Store(roaming, release)
	return release, nil
}
