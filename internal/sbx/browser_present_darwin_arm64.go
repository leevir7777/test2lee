package sbx

import (
	"context"
	"errors"
	"time"
)

var errBrowserPresentation = errors.New("未确认浏览器窗口已显示，已保留会话。请在「窗口与会话」中唤醒浏览器")

func confirmArmBrowserWindow(ctx context.Context, c *browserControl) error {
	if c == nil || !c.ready.Load() || c.req.control() != c || c.req.verify() != nil {
		return errBrowserShowIdentity
	}
	return waitArmPresentation(ctx, 8*time.Second, func() (bool, error) {
		if !c.ready.Load() || c.req.control() != c {
			return false, errBrowserShowChanged
		}
		if macBrowserScreens(c.req.PID, 0) < 1 || macBrowserHidden(c.req.PID, false) {
			return false, nil
		}
		if c.req.control() != c || c.req.verify() != nil {
			return false, errBrowserShowIdentity
		}
		return true, nil
	})
}

func waitArmPresentation(ctx context.Context, timeout time.Duration, visible func() (bool, error)) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok, err := visible(); err != nil {
			return err
		} else if ok {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errBrowserPresentation
		case <-tick.C:
		}
	}
}
