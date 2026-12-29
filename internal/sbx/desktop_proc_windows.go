//go:build windows

package sbx

import (
	"context"
	"os/exec"
	"strconv"
	"time"
)

// gracefulDesktopTree asks the recorded Electron process to close. Taskkill
// without /F sends WM_CLOSE to the process's windows. Failure is expected for
// headless/console processes and is ignored because the caller falls back to
// forceful tree recycling.
func gracefulDesktopTree(pid int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "taskkill", "/PID", strconv.Itoa(pid))
	cmd.SysProcAttr = hideWindow()
	return cmd.Run()
}

func forceKillDesktopTree(pid int) error {
	return killPID(pid)
}
