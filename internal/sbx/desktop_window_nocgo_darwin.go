//go:build darwin && !cgo

package sbx

func macDesktopWindow(pid, action int) int { return 0 }

func macDesktopAuthorization() int { return -1 }
