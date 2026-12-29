package sbx

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var errExtensionChanged = errors.New("浏览器扩展文件在安装期间已变更，请关闭相关程序后重试")

// Keep the handle's identity, not only a pathname. Both a replaced file and
// an in-place edit invalidate the installation or rollback decision.
type extensionFileState struct {
	info os.FileInfo
	hash [sha256.Size]byte
}

func readExtensionFile(path string) (extensionFileState, []byte, error) {
	var empty extensionFileState
	if linked, err := isReparsePoint(path); err != nil || linked {
		return empty, nil, errExtensionChanged
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return empty, nil, nil
	}
	if err != nil {
		return empty, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	const limit = 4 << 20
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return empty, nil, errExtensionChanged
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return empty, nil, err
	}
	if int64(len(data)) != fi.Size() {
		return empty, nil, errExtensionChanged
	}
	return extensionFileState{fi, sha256.Sum256(data)}, data, nil
}

func (state extensionFileState) matches(path string) bool {
	if linked, err := isReparsePoint(filepath.Dir(path)); err != nil || linked {
		return false
	}
	now, _, err := readExtensionFile(path)
	if err != nil {
		return false
	}
	if state.info == nil || now.info == nil {
		return state.info == now.info
	}
	return os.SameFile(state.info, now.info) && state.hash == now.hash
}

type extensionChange struct {
	src, dst, backup string
	before, after    extensionFileState
}

func (c extensionChange) rollback() error {
	if !c.after.matches(c.dst) {
		return errExtensionChanged
	}
	if c.before.info == nil {
		return os.Remove(c.dst)
	}
	return os.Rename(c.backup, c.dst)
}

// Generate all files off-profile on the same volume. Only the named assets
// are published: neither site storage, mutable extension data, nor older
// versioned workers are moved or enumerated in the active directories.
func installBrowserExtensions(dir string, cfg *guardRuntimeConfig) error {
	if dir == "" {
		return errors.New("缺少浏览器扩展目录")
	}
	const login = "claude-session-login-extension"
	const guard = "fingerprint-guard-extension"
	for _, d := range []string{dir, filepath.Join(dir, guard), filepath.Join(dir, login)} {
		if linked, err := isReparsePoint(d); err != nil || linked {
			return errExtensionChanged
		}
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
	}
	lockPath := filepath.Join(dir, ".lee-extensions.lock")
	if linked, err := isReparsePoint(lockPath); err != nil || linked {
		return errExtensionChanged
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := tryLockOpGuard(lock); err != nil {
		return fmt.Errorf("无法独占浏览器扩展安装目录：%w", err)
	}
	defer unlockOpGuard(lock)

	stage, err := os.MkdirTemp(dir, ".lee-extension-install-")
	if err != nil {
		return err
	}
	retain := false
	defer func() {
		if !retain {
			_ = os.RemoveAll(stage)
		}
	}()
	sum, err := processBrowserExtensions(stage)
	if err != nil {
		return err
	}
	if cfg != nil {
		if err := writeGuardRuntimeConfig(guardExtensionDir(stage), *cfg); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(stage, extensionStampFile), []byte(sum+"\n"), 0644); err != nil {
		return err
	}

	var names, manifests []string
	for _, root := range []string{guard, login} {
		files, err := os.ReadDir(filepath.Join(stage, root))
		if err != nil {
			return err
		}
		for _, f := range files {
			if !f.Type().IsRegular() {
				return errExtensionChanged
			}
			rel := filepath.Join(root, f.Name())
			if f.Name() == "manifest.json" {
				manifests = append(manifests, rel)
			} else {
				names = append(names, rel)
			}
		}
	}
	// Put the entry points last. A cold start always checks all generated
	// files, even after an abrupt interruption that left an older stamp.
	names = append(names, manifests...)
	names = append(names, extensionStampFile)

	var changes []extensionChange
	for _, rel := range names {
		c := extensionChange{src: filepath.Join(stage, rel), dst: filepath.Join(dir, rel)}
		var data []byte
		c.before, data, err = readExtensionFile(c.dst)
		if err != nil {
			return err
		}
		if cfg == nil && rel == filepath.Join(guard, "fingerprint-runtime.js") && c.before.info != nil {
			continue // A generic refresh must not overwrite this sandbox's runtime.
		}
		c.after, _, err = readExtensionFile(c.src)
		if err != nil {
			return err
		}
		if c.after.info == nil {
			return errExtensionChanged
		}
		if c.before.info != nil {
			if c.before.hash == c.after.hash {
				continue
			}
			c.backup = filepath.Join(stage, fmt.Sprintf("previous-%02d", len(changes)))
			if err := os.WriteFile(c.backup, data, c.before.info.Mode().Perm()); err != nil {
				return err
			}
		}
		changes = append(changes, c)
	}

	for i, c := range changes {
		if !c.before.matches(c.dst) || !c.after.matches(c.src) {
			err = errExtensionChanged
		} else {
			err = os.Rename(c.src, c.dst)
		}
		if err == nil {
			continue
		}
		for j := i - 1; j >= 0; j-- {
			if undo := changes[j].rollback(); undo != nil {
				retain = true
				err = errors.Join(err, fmt.Errorf("扩展回退未完成，已保留备份：%w", undo))
			}
		}
		return err
	}
	return nil
}
