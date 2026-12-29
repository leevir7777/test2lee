//go:build windows

package sbx

import (
	"errors"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// osMutexHandle wraps a Windows named mutex. A Windows mutex is owned by the
// OS thread that called WaitForSingleObject; ReleaseMutex must be called on
// that same thread or it fails with ERROR_NOT_OWNER. The historical
// implementation acquired on the Apply goroutine and released from a defer
// that could run on another goroutine after a Go scheduler move, so the
// release error was silently ignored and the cross-process fence could leak.
//
// A dedicated manager goroutine is locked to one OS thread (LockOSThread) and
// performs every acquire/release for a given named mutex, so ownership and
// release always share the thread. The PowerShell updater acquires the same
// named mutex after the old process exits and holds it through the swap.
type osMutexHandle struct {
	h        syscall.Handle
	acquired bool
}

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW        = kernel32.NewProc("CreateMutexW")
	procWaitForSingleObject = kernel32.NewProc("WaitForSingleObject")
	procReleaseMutex        = kernel32.NewProc("ReleaseMutex")
)

const (
	waitObject0   = 0x00000000
	waitAbandoned = 0x00000080
	waitTimeout   = 0x00000102
)

func createNamedMutex(name string) (*osMutexHandle, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(p)))
	if h == 0 {
		return nil, callErr
	}
	return &osMutexHandle{h: syscall.Handle(h)}, nil
}

// acquire waits up to timeoutMS. A timeout returns false; an abandoned mutex
// (previous owner died) is treated as acquired because the OS has released it.
func (m *osMutexHandle) acquire(timeoutMS uint32) bool {
	r, _, _ := procWaitForSingleObject.Call(uintptr(m.h), uintptr(timeoutMS))
	if r == waitObject0 || r == waitAbandoned {
		m.acquired = true
		return true
	}
	return false
}

// release releases on the owning OS thread and returns the Win32 error when
// ReleaseMutex fails (e.g. called from a different thread / not owned).
func (m *osMutexHandle) release() error {
	if m == nil || !m.acquired {
		return nil
	}
	r1, _, callErr := procReleaseMutex.Call(uintptr(m.h))
	m.acquired = false
	if r1 == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return errors.New("ReleaseMutex failed")
	}
	return nil
}

func (m *osMutexHandle) close() error {
	if m == nil || m.h == 0 {
		return nil
	}
	err := syscall.CloseHandle(m.h)
	m.h = 0
	return err
}

// winMutexOp is a serialized acquire/release request executed on the locked
// manager thread.
type winMutexOp struct {
	acquire bool
	timeout uint32
	result  chan error
}

type winMutexManager struct {
	name    string
	ch      chan winMutexOp
	initErr error
	handle  *osMutexHandle
}

var winMutexManagers sync.Map // mutex name -> *winMutexManager

func newWinMutexManager(name string) *winMutexManager {
	m := &winMutexManager{name: name, ch: make(chan winMutexOp, 16)}
	go m.loop()
	return m
}

func (m *winMutexManager) loop() {
	// LockOSThread pins this goroutine to a single OS thread for its whole
	// lifetime so WaitForSingleObject and ReleaseMutex share ownership.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	h, err := createNamedMutex(m.name)
	m.handle = h
	m.initErr = err

	for op := range m.ch {
		if m.initErr != nil {
			op.result <- m.initErr
			continue
		}
		if op.acquire {
			if h.acquire(op.timeout) {
				op.result <- nil
			} else {
				op.result <- ErrUpdateAlreadyRunning
			}
			continue
		}
		// Release. A release for a mutex this thread does not own must surface
		// as an error rather than being swallowed.
		op.result <- h.release()
	}
}

// acquireUpdateOSMutex acquires the cross-process install mutex. It is
// non-blocking: a live owner returns ErrUpdateAlreadyRunning. The returned
// release closure must be called from any goroutine; the actual Win32 release
// runs on the dedicated locked manager thread, and the release error is
// returned (A04).
func acquireUpdateOSMutex(roaming string) (func() error, error) {
	name := updateOSMutexName(roaming)
	v, _ := winMutexManagers.LoadOrStore(name, newWinMutexManager(name))
	mgr := v.(*winMutexManager)

	acq := make(chan error, 1)
	mgr.ch <- winMutexOp{acquire: true, timeout: 0, result: acq}
	if err := <-acq; err != nil {
		return nil, err
	}

	var once sync.Once
	release := func() error {
		var relErr error
		once.Do(func() {
			res := make(chan error, 1)
			mgr.ch <- winMutexOp{acquire: false, result: res}
			relErr = <-res
		})
		updateOSMutexReleases.Delete(roaming)
		return relErr
	}
	updateOSMutexReleases.Store(roaming, release)
	return release, nil
}
