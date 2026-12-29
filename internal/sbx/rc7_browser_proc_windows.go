//go:build windows

package sbx

import "strings"

// rc7ProcessCommandLine 读取指定 PID 的完整命令行（CIM Win32_Process）。
// 仅用于复用前的参数校验；读不到（权限/进程退出）时返回空串，由调用方按
// “无法确认”处理，绝不猜测或终止未知进程。
func rc7ProcessCommandLine(pid int) string {
	line, _, err := probeProxyCommandLine(pid)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(line)
}
