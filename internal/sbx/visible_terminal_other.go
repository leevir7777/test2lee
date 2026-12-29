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

func RunTerminalSession(string) error { return errors.ErrUnsupported }
func windowsTerminalPath() string     { return "" }
func openTerminalStore() error        { return errors.ErrUnsupported }

func (*Service) closeSandboxTerminals(context.Context, string) error        { return nil }
func (*Service) verifySandboxTerminalsClosed(context.Context, string) error { return nil }
