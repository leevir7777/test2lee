//go:build !windows

package sbx

import (
	"errors"
	"os/exec"
	"time"
)

func (s *Service) waitUpdateHandoff(_ *exec.Cmd, _ *UpdateOperation, _ time.Duration) (bool, error) {
	return false, errors.New("当前平台不支持自动启动更新脚本")
}
