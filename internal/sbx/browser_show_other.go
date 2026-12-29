//go:build !windows && !darwin

package sbx

import (
	"context"
	"errors"
)

func activateBrowserWindow(context.Context, browserLocaleRequest, []browserUpdateWindow, *clientWindowID) error {
	return errors.New("当前系统不支持显示已有浏览器窗口")
}
