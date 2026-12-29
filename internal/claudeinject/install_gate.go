package claudeinject

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var ErrInstallBusy = errors.New("Claude Desktop 正在启动或维护中，未执行此操作，请稍后重试")

// AcquireLaunchLock spans the last validation of this install through process
// startup. Independent profiles can start concurrently. Only a maintenance
// transaction needs exclusive access. The kernel releases locks on a crash.
func (i *DesktopInstall) AcquireLaunchLock() (func(), error) {
	return i.lockInstall(false)
}

func (i *DesktopInstall) lockInstall(maintenance bool) (func(), error) {
	if i == nil || !filepath.IsAbs(i.Exe) || i.Staged {
		return nil, errors.New("expected an original Desktop installation")
	}
	// Reuse the previous repair lock path so older Lee repair commands also
	// conflict. Never put the guard in the caller-selected backup directory.
	key := strings.ToLower(canonicalPathForBoundary(filepath.Dir(i.Exe)))
	path := filepath.Join(repairLockRoot(), ".locks", "repair-"+shortHash(sha256Bytes([]byte(key)))+".lock")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = tryInstallFileLock(f, maintenance); err != nil {
		_ = f.Close()
		return nil, err
	}
	return sync.OnceFunc(func() {
		_ = unlockStageFile(f)
		_ = f.Close()
	}), nil
}
