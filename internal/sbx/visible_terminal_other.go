//go:build !windows

package sbx

import (
	"context"
	"errors"
)

// The non-Windows branch in launchTerminal selects a desktop terminal.
func launchVisibleTerminal(Paths, string, string, string, string, []string) error {
	return errors.ErrUnsupported
}

func RunTerminalSession(ticket string) error { return runLimaTerminalSession(ticket) }
func windowsTerminalPath() string            { return "" }
func openTerminalStore() error               { return errors.ErrUnsupported }

func (s *Service) closeSandboxTerminals(ctx context.Context, id string) error {
	return s.stopLimaTerminals(ctx, id, true)
}
func (s *Service) verifySandboxTerminalsClosed(ctx context.Context, id string) error {
	return s.stopLimaTerminals(ctx, id, false)
}
