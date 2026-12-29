//go:build !windows

package main

import "errors"

func updatePowerShellProfile(string, string, bool) (bool, error) {
	return false, errors.New("PowerShell 配置安装仅支持 Windows，其他系统可使用 completion powershell 打印脚本")
}
