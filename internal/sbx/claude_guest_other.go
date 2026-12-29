//go:build !windows

package sbx

func claudeGuestListener(string, int, trafficInstance) bool { return false }
