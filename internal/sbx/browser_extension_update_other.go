//go:build !windows

package sbx

import "context"

func browserUpdateWindows(browserLocaleRequest) ([]browserUpdateWindow, error) {
	return nil, errUpdateWindowsChanged
}
func requestBrowserUpdateExit(context.Context, browserLocaleRequest, []browserUpdateWindow) error {
	return errUpdateWindowsChanged
}
