//go:build !windows

package sbx

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

func shutdownBrowserTree(ctx context.Context, sb *Sandbox, workDir, profile string, pid int, created int64, confirm func(string) bool) error {
	if !usesLima {
		return gracefulDesktopTree(pid)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A PID alone is not permission to quit a browser. Bind the operation
	// to the private pipe and original launch, even if the network has died.
	raw, _ := browserControls.Load(pid)
	c, _ := raw.(*browserControl)
	if c == nil || created <= 0 || c.req.PID != pid || c.req.Created/1000 != created ||
		!sameBrowserProfilePath(filepath.Dir(c.req.Want.ProfileDir), workDir) ||
		!sameBrowserProfilePath(c.req.Want.ProfileDir, profile) || c.req.control() != c || c.req.verify() != nil {
		return errors.New("无法核实浏览器的私有连接，请在对应浏览器中完全退出后重试")
	}
	// Browser.close may end the pipe before the reply. Only process exit,
	// not the command result, allows the caller to clear its durable record.
	_, _ = c.session.request("", "Browser.close", nil)
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for processAlive(pid) {
		if started := processCreationMS(pid); started > 0 && started != c.req.Created {
			return errClientWindowChanged
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("浏览器仍在运行，请保存工作并在对应窗口确认退出后重试")
		case <-tick.C:
		}
	}
	return nil
}
func browserJobBusy(string) (bool, error) { return false, nil }
func closeOrphanBrowser(context.Context, *Sandbox, string, string, func(string) bool) error {
	return nil
}
