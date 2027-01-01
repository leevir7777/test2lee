//go:build !windows && !darwin

package claudeinject

import (
	"errors"
	"fmt"
	"os"
)

// inspectExeSignature is a read-only no-op on non-Windows development hosts.
// The shipped desktop integration target is Windows; macOS signature checks
// can be added here without changing launch semantics.
func InspectExeSignature(exe string) ExeSignatureInfo {
	if _, err := os.Stat(exe); err != nil {
		return ExeSignatureInfo{Status: "Missing", Error: err.Error()}
	}
	return ExeSignatureInfo{Valid: true, Status: "Skipped"}
}

var exeSignatureInspector = InspectExeSignature

func VerifyExeSignature(exe string) error {
	info := exeSignatureInspector(exe)
	if info.Valid {
		return nil
	}
	if info.Error != "" {
		return errors.New(info.Error)
	}
	return errors.New("invalid executable signature")
}

func VerifyOriginal(install *DesktopInstall) error {
	if install == nil || install.Exe == "" {
		return errOriginalMissing
	}
	if _, err := os.Stat(install.Exe); err != nil {
		return err
	}
	info := exeSignatureInspector(install.Exe)
	if info.Valid {
		return nil
	}
	return fmt.Errorf("原始可执行文件签名无效：%s", info.Status)
}

var errOriginalMissing = errorString("Claude Desktop installation is not located")

type errorString string

func (e errorString) Error() string { return string(e) }
