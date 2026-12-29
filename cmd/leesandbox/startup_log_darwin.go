package main

import (
	"io"
	"os"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func openStartupLog(path string) (*os.File, io.Writer, error) {
	c, err := sbx.MacStartupCipher(true)
	if err != nil {
		return nil, io.Discard, nil
	}
	f, err := openPrivateRecord(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err == nil && st.Size() > logMaxSize {
		err = f.Truncate(0)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, appleEvents{c, f}, nil
}

func startupLogHint(sbx.Paths) string {
	return "可用 LeeSandbox --show-startup-log 查看本机可用的启动摘要。"
}

func showStartupLog() error {
	paths, err := sbx.DefaultPaths()
	if err != nil {
		return err
	}
	c, err := sbx.MacStartupCipher(false)
	if err != nil {
		return err
	}
	f, err := openPrivateRecord(logPath(paths), os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	text, err := applePreview(c, f)
	if err != nil {
		return err
	}
	showVersionNotice(text)
	return nil
}
