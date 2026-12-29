//go:build windows

package sbx

import (
	"errors"
	"fmt"
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
)

// Before the desktop exits the updater can only claim waiting_exit.
// Monitor the handle returned by Start, never a potentially reused PID.
// Only a confirmed exit allows the caller to release its launch claim.
func (s *Service) waitUpdateHandoff(cmd *exec.Cmd, op *UpdateOperation, limit time.Duration) (exited bool, err error) {
	if cmd == nil || cmd.Process == nil {
		return false, errors.New("无法核实更新脚本的进程状态，请保持应用打开，暂勿重复启动")
	}
	// The visible system shell uses no Go-backed streams or CommandContext.
	// Wait reaps a finished child. A live updater must outlast this process,
	// so release our handle instead of leaving a goroutine blocked in Wait.
	defer func() {
		if !exited {
			_ = cmd.Process.Release()
		}
	}()
	end := time.Now().Add(limit)
	seen := false
	for {
		delay := min(50*time.Millisecond, max(0, time.Until(end)))
		var status uint32
		var waitErr error
		handleErr := cmd.Process.WithHandle(func(h uintptr) {
			status, waitErr = windows.WaitForSingleObject(windows.Handle(h), uint32(delay.Milliseconds()))
		})
		if handleErr != nil || waitErr != nil {
			return false, errors.New("无法核实更新脚本的进程状态，请保持应用打开，暂勿重复启动")
		}
		switch status {
		case windows.WAIT_OBJECT_0:
			_ = cmd.Wait()
			if cmd.ProcessState == nil {
				return false, errors.New("无法读取更新脚本退出状态，请保持应用打开并核实任务")
			}
			return true, fmt.Errorf("更新脚本在交接完成前退出（退出码 %d），请保持应用打开并检查更新日志", cmd.ProcessState.ExitCode())
		case uint32(windows.WAIT_TIMEOUT):
		default:
			return false, errors.New("更新脚本状态未知，请保持应用打开，暂勿重复启动")
		}
		if !time.Now().Before(end) {
			return false, errors.New("等待更新脚本接管超时，请保持应用打开，任务锁已保留，暂勿重复启动")
		}
		current, readErr := s.loadUpdateOp(op.ID)
		// The script replaces the journal atomically. A transient read error
		// cannot prove either failure or a successful handoff.
		valid := readErr == nil && matchingUpdateLaunch(op, current) &&
			current.Phase == "waiting_exit" && current.Revision == op.Revision+1
		if seen && valid {
			return false, nil
		}
		seen = valid
	}
}
