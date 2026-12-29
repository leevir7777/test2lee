//go:build !darwin

package sbx

import (
	"context"
	"errors"
)

func macDesktopStatus(context.Context, string) DesktopStatus { return DesktopStatus{} }
func macDesktopIsolationAvailable() bool                     { return true }
func (*Server) installMacDesktop(context.Context, string, func(string)) (map[string]any, error) {
	return nil, errors.ErrUnsupported
}
func (*Service) openMacDesktop(context.Context, *Sandbox, func(string)) (func() error, error) {
	return nil, errors.ErrUnsupported
}
func (*Service) closeMacDesktop(context.Context, string, *workbenchDesktop, workbenchExitProgress) error {
	return errors.ErrUnsupported
}
