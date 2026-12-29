//go:build !windows && !darwin

package sbx

import (
	"encoding/json"
	"errors"
	"os/exec"
	"strconv"
	"syscall"
)

// processSessionID is the non-Windows counterpart: there are no Windows
// sessions to tell apart.
func processSessionID(pid int) (uint32, bool) { return 0, false }

// debugPortOwnerPID is the non-Windows counterpart: there is no Windows
// session split to fix, so no port-owner lookup is needed.
func debugPortOwnerPID(port int) int { return 0 }

// hideWindow is the non-Windows counterpart: there is no console window to
// hide on these systems.
func hideWindow() *syscall.SysProcAttr {
	return nil
}

// jsonUnmarshal decodes JSON, ignoring malformed input: columns that were
// never written decode to their zero value.
func jsonUnmarshal(text string, v any) {
	json.Unmarshal([]byte(text), v)
}

// processAlive reports whether the recorded core process is still running.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// killPID ends a process the program recorded the id of.
func killPID(pid int) error {
	return exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
}

// processMatchesProfile is only a safety check on Windows; other platforms
// fall back to the recorded pid.
func processMatchesProfile(pid int, profileDir string) bool { return pid > 0 }

func processProfileState(pid int, profileDir string) int {
	if pid > 0 {
		return 1
	}
	return 0
}

// processExecutablePath is unavailable on non-Windows platforms.
func processExecutablePath(pid int) string { return "" }

// processCreationUnix is unavailable on non-Windows platforms.
func processCreationUnix(pid int) int64 { return 0 }

// processProfileStateAt is the non-Windows counterpart.
func processProfileStateAt(pid int, profileDir string, created int64) int {
	return processProfileState(pid, profileDir)
}

// processMatchesProfileAt is the non-Windows counterpart.
func processMatchesProfileAt(pid int, profileDir string, created int64) bool {
	return pid > 0
}

// processCreationMS is unavailable on non-Windows platforms.
func processCreationMS(pid int) int64 { return 0 }

// probeProxyProcess is the conservative non-Windows fallback: kill(pid,0)
// distinguishes ESRCH (exited) from EPERM (exists but unqueryable -> Unknown).
// Exe/creation/command-line fields stay unsupported, so the classifier only
// applies the existence check there. The product ships for Windows.
func probeProxyProcess(pid int) proxyProcessProbe {
	if pid <= 0 {
		return proxyProcessProbe{Exists: false}
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return proxyProcessProbe{Exists: true, Alive: true}
	}
	if errors.Is(err, syscall.ESRCH) {
		return proxyProcessProbe{Exists: false}
	}
	return proxyProcessProbe{Exists: true, OpenErr: err}
}

// probeProxyCommandLine is unsupported on non-Windows platforms.
func probeProxyCommandLine(pid int) (string, bool, error) {
	return "", false, nil
}
