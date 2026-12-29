//go:build !windows

package sbx

import "context"

func shutdownBrowserTree(ctx context.Context, sb *Sandbox, workDir, profile string, pid int, created int64, confirm func(string) bool) error {
	return gracefulDesktopTree(pid)
}
func browserJobBusy(string) (bool, error) { return false, nil }
func closeOrphanBrowser(context.Context, *Sandbox, string, string, func(string) bool) error {
	return nil
}
