package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrSandboxOpBusy means another process/operation holds the per-sandbox
// delete/uninstall lock. The caller must not proceed with destructive steps.
var ErrSandboxOpBusy = errors.New("沙箱正在被另一个进程或任务操作，请稍后重试")

// ErrSandboxOpLockCorrupt means a lock file exists but cannot be validated.
// It must not be quarantined as a stale lock: a half-written lock may belong
// to a live process, and deleting it could allow concurrent destruction.
var ErrSandboxOpLockCorrupt = errors.New("沙箱操作锁内容损坏，已拒绝自动抢占，请人工核对后处理")

// opLockOwner is the cross-process lock payload. PID liveness is best-effort:
// a dead owner's valid lock is quarantined, while a live owner blocks
// acquisition. Process creation time prevents PID reuse from being treated as
// the same owner.
type opLockOwner struct {
	Op          string `json:"op"`
	OperationID string `json:"operation_id"`
	PID         int    `json:"pid"`
	CreatedAtMS int64  `json:"created_at_ms,omitempty"`
	Instance    string `json:"instance,omitempty"`
	AcquiredAt  string `json:"acquired_at"`
}

// opLockProcessAlive and opLockProcessCreation are test seams around the
// platform process identity probes.
var (
	opLockProcessAlive    = processAlive
	opLockProcessCreation = processCreationMS
)

// acquireFileLock takes a cross-process OS guard and then validates/writes the
// JSON owner file. The guard is a stable byte-range lock: when a holder dies,
// the OS releases it automatically, so a recycler can distinguish a dead owner
// from a live process without renaming a lock based only on a stale read.
//
// The JSON owner file is still used for diagnostics, PID reuse checks, and CAS
// release. A malformed/partial file fails closed and is never auto-quarantined.
func acquireFileLock(lockPath, op, operationID, instance string) (func() error, error) {
	if operationID == "" {
		operationID = randomHex(12)
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	guardPath := lockPath + ".guard"
	guard, err := os.OpenFile(guardPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	guardLocked := false
	releaseGuard := func() {
		if guardLocked {
			_ = unlockOpGuard(guard)
		}
		_ = guard.Close()
	}
	if err := tryLockOpGuard(guard); err != nil {
		releaseGuard()
		if errors.Is(err, errOpGuardBusy) {
			return nil, fmt.Errorf("%w: %s 被其他进程持有", ErrSandboxOpBusy, filepath.Base(lockPath))
		}
		return nil, err
	}
	guardLocked = true

	owner := opLockOwner{
		Op:          op,
		OperationID: operationID,
		PID:         os.Getpid(),
		CreatedAtMS: opLockProcessCreation(os.Getpid()),
		Instance:    instance,
		AcquiredAt:  time.Now().UTC().Format(time.RFC3339Nano),
	}
	data, err := json.MarshalIndent(owner, "", "  ")
	if err != nil {
		releaseGuard()
		return nil, err
	}

	for attempt := 0; attempt < 20; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			writeErr := error(nil)
			if _, werr := f.Write(data); werr != nil {
				writeErr = werr
			} else if serr := f.Sync(); serr != nil {
				writeErr = serr
			}
			closeErr := f.Close()
			if writeErr == nil {
				writeErr = closeErr
			}
			if writeErr != nil {
				_ = os.Remove(lockPath)
				releaseGuard()
				return nil, fmt.Errorf("写入操作锁失败（已清理不完整锁）: %w", writeErr)
			}
			got, rerr := os.ReadFile(lockPath)
			if rerr != nil {
				_ = os.Remove(lockPath)
				releaseGuard()
				return nil, fmt.Errorf("校验操作锁内容失败: %w", rerr)
			}
			var verified opLockOwner
			if err := json.Unmarshal(got, &verified); err != nil || !validOpLockOwner(&verified) || string(got) != string(data) {
				_ = os.Remove(lockPath)
				releaseGuard()
				return nil, fmt.Errorf("%w: %s 写入后校验失败", ErrSandboxOpLockCorrupt, filepath.Base(lockPath))
			}
			released := false
			return func() error {
				if released {
					return nil
				}
				released = true
				var removeErr error
				cur, rerr := os.ReadFile(lockPath)
				if rerr == nil {
					var existing opLockOwner
					if err := json.Unmarshal(cur, &existing); err != nil {
						// Do not remove a lock that may have been replaced by another
						// owner after this holder's release was delayed.
						removeErr = fmt.Errorf("当前操作锁已损坏，拒绝自动删除: %w", err)
					} else if existing.OperationID == operationID && existing.Op == op {
						if rerr := os.Remove(lockPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
							removeErr = rerr
						}
					}
				} else if !errors.Is(rerr, os.ErrNotExist) {
					removeErr = rerr
				}
				releaseGuard()
				return removeErr
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			releaseGuard()
			return nil, err
		}

		cur, rerr := os.ReadFile(lockPath)
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			releaseGuard()
			return nil, rerr
		}
		var existing opLockOwner
		if err := json.Unmarshal(cur, &existing); err != nil || !validOpLockOwner(&existing) {
			// Fail closed. A partial write, truncated JSON, missing PID/operation
			// identity, or an unknown payload cannot be proven stale. The OS
			// guard is still released by this caller.
			releaseGuard()
			return nil, fmt.Errorf("%w: %s", ErrSandboxOpLockCorrupt, filepath.Base(lockPath))
		}
		if existing.PID > 0 && opLockProcessAlive(existing.PID) && !pidReused(existing) {
			releaseGuard()
			return nil, fmt.Errorf("%w: %s 被 pid=%d 的 %s 操作占用", ErrSandboxOpBusy, filepath.Base(lockPath), existing.PID, existing.Op)
		}

		// The guard is held by this recycler. Rename is atomic and the PID/creation
		// check was performed under the same OS lock; a concurrent live owner
		// cannot be hidden by an old JSON read.
		stale := fmt.Sprintf("%s.stale-%s", lockPath, randomHex(6))
		if rerr := os.Rename(lockPath, stale); rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		_ = os.Remove(stale)
	}
	releaseGuard()
	return nil, fmt.Errorf("获取操作锁超时：%s", lockPath)
}

func validOpLockOwner(l *opLockOwner) bool {
	return l != nil && l.PID > 0 && l.OperationID != "" && l.Op != ""
}

// pidReused reports whether a live PID belongs to a different process
// generation. When creation-time evidence is unavailable (old lock or
// unsupported platform), callers conservatively treat the PID as live.
func pidReused(l opLockOwner) bool {
	if l.CreatedAtMS <= 0 {
		return false
	}
	actual := opLockProcessCreation(l.PID)
	if actual <= 0 {
		return false
	}
	return actual != l.CreatedAtMS
}

// acquireSandboxOpLock serializes destructive lifecycle operations for one
// sandbox across CLI/GUI/worker processes. The lock lives in the shared Ports
// directory so it is not removed with the guest browser/runtime dirs.
func (s *Service) acquireSandboxOpLock(id, op, operationID string) (func() error, error) {
	lockPath := filepath.Join(s.Paths.PortsDir(), id+".op.lock")
	return acquireFileLock(lockPath, op, operationID, s.instanceID)
}

// acquireBrowserProfileLock serializes all mutations of one browser profile
// (open/close/clear/reset/import) across independent service processes.
func acquireBrowserProfileLock(workDir, op, operationID string) (func() error, error) {
	return acquireFileLock(filepath.Join(workDir, "browser-profile.lock"), op, operationID, "")
}
