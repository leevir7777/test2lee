//go:build !windows && !darwin

package main

import (
	"io"
	"os"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func openStartupLog(path string) (*os.File, io.Writer, error) {
	if st, err := os.Stat(path); err == nil && st.Size() > logMaxSize {
		_ = os.Truncate(path, 0)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	return f, f, err
}

func showStartupLog() error             { return os.ErrInvalid }
func startupLogHint(p sbx.Paths) string { return "详情见日志：" + logPath(p) }
