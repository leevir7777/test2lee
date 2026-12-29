//go:build !windows

package sbx

import (
	"os"
	"syscall"
)

func mcpRootVolume(string) bool { return true }
func mcpPlainEntry(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode()&os.ModeSymlink == 0 && (info.IsDir() || stat.Nlink == 1)
}
func mcpProjectHandle(f *os.File, expected string, dir bool) bool {
	info, e := f.Stat()
	actual, err := os.Lstat(expected)
	return e == nil && err == nil && os.SameFile(info, actual) && mcpPlainEntry(info)
}
