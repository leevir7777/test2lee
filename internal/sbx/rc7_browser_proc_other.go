//go:build !windows && !darwin

package sbx

import (
	"fmt"
	"os"
	"strings"
)

// rc7ProcessCommandLine 的非 Windows 实现：读取 /proc/<pid>/cmdline，
// 参数以 NUL 分隔，替换为空格后返回。
func rc7ProcessCommandLine(pid int) string {
	if pid <= 0 {
		return ""
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
}
