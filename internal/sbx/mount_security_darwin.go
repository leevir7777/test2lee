package sbx

import (
	"fmt"
	"os"
	"syscall"
)

func mountDirectoryID(path string) (string, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok {
		return "", os.ErrPermission
	}
	return fmt.Sprintf("darwin:%d:%d:%d:%d", st.Dev, st.Ino, st.Birthtimespec.Sec, st.Birthtimespec.Nsec), nil
}
func isReparsePoint(path string) (bool, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return false, e
	}
	return info.Mode()&os.ModeSymlink != 0, nil
}
