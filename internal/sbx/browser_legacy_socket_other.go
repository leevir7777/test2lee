//go:build !windows

package sbx

func legacyBrowserConnection(owner browserLocaleOwner) bool { return false }
