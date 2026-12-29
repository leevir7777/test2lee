//go:build darwin && !cgo

package sbx

func macBrowserHidden(pid int, restore bool) bool { return false }
func macBrowserScreens(pid int) int               { return -1 }
