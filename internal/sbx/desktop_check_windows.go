//go:build windows

package sbx

import (
	"errors"
	"fmt"
	"os"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

// desktopTrust is retained as the sbx launch-admission wrapper. The actual
// WinVerifyTrust implementation lives in claudeinject so status, audit,
// staging, and launch cannot diverge.
func desktopTrust(exe string) error {
	if exe == "" {
		return errors.New("Claude Desktop executable path is empty")
	}
	if _, err := os.Stat(exe); err != nil {
		return fmt.Errorf("Claude Desktop executable is missing: %w", err)
	}
	info := claudeinject.InspectExeSignature(exe)
	if info.Valid {
		return nil
	}
	if info.HashMismatch {
		return errors.New("Claude Desktop 签名摘要不匹配（HashMismatch）。请从官方渠道修复客户端，或在手动确认备份后运行 `claude-desktop --repair-legacy`。沙箱内的 Claude Code CLI 可单独使用。")
	}
	return fmt.Errorf("Windows 未能验证 Claude Desktop 的签名，暂不启动：%s（%s）", info.Error, info.Status)
}
