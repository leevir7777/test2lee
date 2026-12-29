//go:build !windows && !darwin

package sbx

import (
	"context"
	"time"
)

func (s *Service) watchDesktopRoute(_ context.Context, sb *Sandbox, _ string, _ time.Duration) desktopRouteEvidence {
	return s.observeDesktopRoute(sb)
}

func ownsDesktopProcess(pid int, started int64, profile, exe string) bool {
	return processMatchesProfileAt(pid, profile, started)
}
func (s *Service) observeDesktopRoute(sb *Sandbox) desktopRouteEvidence {
	return desktopRouteEvidence{}
}

func (s *Service) restoreDesktopWindow(sb *Sandbox, ev desktopRouteEvidence) bool { return false }

func desktopWindowState(pid int, started int64) string { return "unknown" }
