//go:build !windows

package claudeinject

import "time"

func stopInstalledProcesses(string, []RunningClaudeProcess, time.Time, *DesktopExitReport) ([]int, error) {
	return nil, ErrClaudeDesktopRunning
}
