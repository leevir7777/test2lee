//go:build darwin && !cgo

package sbx

func macBrowserHidden(pid int, restore bool) bool { return false }
