//go:build !windows

package sbx

import (
	"context"
	"errors"
)

func (s *Service) checkDesktopHostFolders() error { return nil }

func liveDesktopStartMS(pid int) int64 { return processCreationMS(pid) }

func (s *Service) verifyDesktopRestartTarget(ctx context.Context, sb *Sandbox, exe string, pid int, started int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("Claude Desktop restart is only supported on Windows")
}

func (s *Service) stopConfirmedDesktop(ctx context.Context, sb *Sandbox, exe string, pid int, started int64, log func(string)) error {
	return s.verifyDesktopRestartTarget(ctx, sb, exe, pid, started)
}
