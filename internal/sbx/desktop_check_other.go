//go:build !windows

package sbx

import (
	"errors"
	"os"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

func desktopTrust(exe string) error {
	if exe == "" {
		return errors.New("Claude Desktop executable path is empty")
	}
	if _, err := os.Stat(exe); err != nil {
		return err
	}
	return claudeinject.VerifyExeSignature(exe)
}
