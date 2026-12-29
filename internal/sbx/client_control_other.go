//go:build !windows && !darwin

package sbx

import (
	"context"
	"errors"
)

func (*Service) collectWindows(context.Context, *Sandbox) ([]clientWindow, error) {
	return []clientWindow{}, nil
}
func (*Service) controlWindow(context.Context, clientWindowID, bool, func(string)) error {
	return errors.ErrUnsupported
}
