//go:build !windows && !darwin

package sbx

func nativeBrowserVersion(string) string { return "" }
