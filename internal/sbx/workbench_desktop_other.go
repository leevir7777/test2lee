//go:build !windows && !darwin

package sbx

import "context"

func (s *Service) desktopForExit(ctx context.Context, box *Sandbox) (*workbenchDesktop, error) {
	return nil, ctx.Err()
}

func (s *Service) stopDesktopForExit(ctx context.Context, box *Sandbox, target *workbenchDesktop, progress workbenchExitProgress) error {
	return ctx.Err()
}
