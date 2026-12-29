//go:build !windows

package sbx

import "syscall"

func gracefulDesktopTree(pid int) error {
	// SIGTERM gives Electron a chance to flush state.
	return syscall.Kill(pid, syscall.SIGTERM)
}

func forceKillDesktopTree(pid int) error {
	return killPID(pid)
}
