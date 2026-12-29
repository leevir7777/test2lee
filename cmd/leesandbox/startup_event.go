package main

import (
	"strings"
	"time"
)

// The native preview intentionally does not display arbitrary error
// strings, paths, URLs or ports, even after successful decryption.
func startupEvent(line string) string {
	const layout = "2006/01/02 15:04:05"
	if len(line) <= len(layout) {
		return ""
	}
	stamp, err := time.Parse(layout, line[:len(layout)])
	if err != nil {
		return ""
	}
	message := strings.TrimSpace(line[len(layout):])
	for _, event := range []struct{ prefix, label string }{
		{"leesandbox: starting", "启动工作台"},
		{"leesandbox: workbench on ", "本地服务就绪"},
		{"leesandbox: opening window", "正在打开窗口"},
		{"leesandbox: window open on ", "窗口已打开"},
		{"leesandbox: window closed (<nil>)", "窗口已关闭"},
		{"leesandbox: window closed", "窗口异常关闭"},
		{"leesandbox: headless integration test", "启动自检"},
		{"leesandbox: headless shutdown verified", "退出自检通过"},
		{"leesandbox: headless shutdown blocked", "退出自检失败"},
		{"leesandbox: legacy update candidate auto-committed", "更新已生效"},
		{"leesandbox: legacy update candidate auto-commit failed", "更新未生效"},
		{"write update ready file failed", "无法写入更新状态"},
		{"prepare update exit snapshot failed", "无法保存更新快照"},
		{"leesandbox: could not save workbench size", "无法保存窗口大小"},
		{"leesandbox: ", "工作台报告异常"},
	} {
		if strings.HasPrefix(message, event.prefix) {
			return stamp.Format("01-02 15:04:05") + "   " + event.label
		}
	}
	return ""
}
