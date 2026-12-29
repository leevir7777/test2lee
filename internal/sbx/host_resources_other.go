//go:build !windows

package sbx

import (
	"context"
	"errors"
	"fmt"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func backgroundWorkerAttributes() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

func freeSpaceBytes(dir string) (uint64, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return 0, err
	}
	return availableVolumeBytes(dir)
}
func availableVolumeBytes(dir string) (uint64, error) {
	var v unix.Statfs_t
	if err := unix.Statfs(dir, &v); err != nil {
		return 0, err
	}
	return uint64(v.Bavail) * uint64(v.Bsize), nil
}

func localWSLPath(input string, driveChoice bool) (string, error) {
	if input == "" || !filepath.IsAbs(input) || strings.ContainsAny(input, "\x00\r\n") || filepath.Clean(input) != input || input == "/" {
		return "", errors.New("请选择本地绝对目录")
	}
	return input, nil
}
func wslFixedVolumes() []string { return nil }
func inspectWSLDirectory(path string) (string, error) {
	clean, err := localWSLPath(path, false)
	if err != nil {
		return "", err
	}
	cur := "/"
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		next := filepath.Join(cur, part)
		info, err := os.Lstat(next)
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("目录不能包含文件或符号链接")
		}
		cur = next
	}
	return cur, nil
}
func wslDirIdentity(path string) (string, error) {
	cur, err := inspectWSLDirectory(path)
	if err != nil || path != cur {
		return "", errors.New("目录不存在或无法验证")
	}
	info, err := os.Lstat(cur)
	if err != nil {
		return "", err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return "", errors.New("无法读取目录身份")
	}
	return fmt.Sprintf("%x:%x", st.Dev, st.Ino), nil
}
func probeWSLRoot(path string) (uint64, error) {
	cur, err := inspectWSLDirectory(path)
	if err != nil {
		return 0, err
	}
	if err := unix.Access(cur, unix.W_OK|unix.X_OK); err != nil {
		return 0, err
	}
	return availableVolumeBytes(cur)
}
func resourceHostDiskAt(sb *Sandbox, p wslPlacement) (string, *int64) {
	if p.Root == "" || sb == nil {
		return "", nil
	}
	dir, err := inspectWSLDirectory(p.Root)
	if err != nil {
		return "", nil
	}
	space, err := availableVolumeBytes(dir)
	if err != nil {
		return "", nil
	}
	mb := int64(space >> 20)
	return dir, &mb
}
func (r *Runtime) resourceHostDisk(sb *Sandbox) (string, *int64) {
	if r == nil {
		return "", nil
	}
	if usesLima {
		home, _ := wsl2.LimaHome()
		return resourceHostDiskAt(sb, wslPlacement{Root: home})
	}
	return resourceHostDiskAt(sb, wslPlacement{Root: r.Paths.RuntimesDir()})
}

// Windows installers and destructive WSL recovery are never invoked for a Lima VM.
var errWindowsOnly = errors.New("此操作仅在 Windows 上可用")

func isElevated() bool                         { return os.Geteuid() == 0 }
func machineKeyExists(string) bool             { return false }
func systemWindowsPowerShell() (string, error) { return "", errWindowsOnly }
func startWSLInstaller() (int, error)          { return -1, errWindowsOnly }

type rebuildWSLImage struct {
	path string
	file *os.File
}

func (*rebuildWSLImage) verifyPath(context.Context) error { return errWindowsOnly }
func (*Runtime) prepareRebuildWSLImage(context.Context, *Sandbox, func(string)) (*rebuildWSLImage, error) {
	return nil, errWindowsOnly
}
func (*Runtime) rebuildWSLReady(context.Context, *Sandbox, bool, *rebuildWSLImage) error {
	return errWindowsOnly
}
