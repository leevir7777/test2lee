//go:build !darwin

package sbx

import "errors"

func runLimaTerminalSession(string) error { return errors.ErrUnsupported }
func (*Service) openLimaTerminal(*Sandbox, string, []string, []string) error {
	return errors.ErrUnsupported
}
