//go:build windows

package claudeinject

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

type maintenanceTarget struct {
	h   windows.Handle
	pid int
}

var errUnverifiedProcess = fmt.Errorf("%w: cannot confirm exact install, process age or ownership", ErrClaudeDesktopRunning)

// Keep the checked handles open for the whole operation. A PID lookup after
// identity validation could target a different process if the PID is reused.
func stopInstalledProcesses(exe string, ps []RunningClaudeProcess, before time.Time, report *DesktopExitReport) ([]int, error) {
	if report == nil || before.IsZero() || !filepath.IsAbs(exe) || !strings.EqualFold(filepath.Base(exe), "claude.exe") {
		return nil, errUnverifiedProcess
	}
	seen := make(map[int]bool, len(ps))
	for _, p := range ps {
		if p.PID <= 0 || uint64(p.PID) > math.MaxUint32 || p.PID == os.Getpid() || seen[p.PID] ||
			!strings.EqualFold(filepath.Clean(p.Path), filepath.Clean(exe)) || !strings.EqualFold(p.Name, "claude.exe") {
			return nil, errUnverifiedProcess
		}
		seen[p.PID] = true
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	var session uint32
	if err = windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		return nil, err
	}
	var targets []maintenanceTarget
	defer func() {
		for _, entry := range targets {
			windows.CloseHandle(entry.h)
		}
	}()
	for _, p := range ps {
		h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(p.PID))
		if e != nil {
			return nil, errUnverifiedProcess
		}
		entry := maintenanceTarget{h, p.PID}
		targets = append(targets, entry)
		if !entry.matches(exe, before, me.User.Sid, session) {
			return nil, errUnverifiedProcess
		}
	}
	verify := func(live []maintenanceTarget) error {
		// A new or restarted process is outside this maintenance operation.
		// Refuse the whole escalation before touching any remaining handle.
		rows, err := checkClaudeProcessesRunning(filepath.Dir(exe))
		if err != nil && !errors.Is(err, ErrClaudeDesktopRunning) {
			return err
		}
		ids := make(map[int]bool, len(rows))
		for _, p := range rows {
			if !seen[p.PID] || ids[p.PID] || !strings.EqualFold(filepath.Clean(p.Path), filepath.Clean(exe)) {
				return errUnverifiedProcess
			}
			ids[p.PID] = true
		}
		for _, p := range live {
			if exited, e := p.wait(0); e != nil || (!exited && (!ids[p.pid] || !p.matches(exe, before, me.User.Sid, session))) {
				return errUnverifiedProcess
			}
		}
		return nil
	}
	return closeCheckedTargets(targets, report, 8*time.Second, requestDesktopClose, verify)
}

func (entry maintenanceTarget) matches(exe string, before time.Time, owner *windows.SID, session uint32) bool {
	if pid, err := windows.GetProcessId(entry.h); err != nil || int(pid) != entry.pid {
		return false
	}
	var c, x, k, u windows.Filetime
	if before.IsZero() || windows.GetProcessTimes(entry.h, &c, &x, &k, &u) != nil || c.Nanoseconds() > before.UnixNano() {
		return false
	}
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(entry.h, 0, &buf[0], &size) != nil || !strings.EqualFold(filepath.Clean(windows.UTF16ToString(buf[:size])), filepath.Clean(exe)) {
		return false
	}
	var token windows.Token
	if windows.OpenProcessToken(entry.h, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	var sid uint32
	return err == nil && owner != nil && owner.Equals(user.User.Sid) &&
		windows.ProcessIdToSessionId(uint32(entry.pid), &sid) == nil && sid == session
}

func (entry maintenanceTarget) wait(timeout time.Duration) (bool, error) {
	// Round up sub-millisecond waits. A single deadline covers all Electron
	// child processes, so the total grace period cannot grow with PID count.
	deadline := time.Now().Add(timeout)
	for {
		ms := uint32((max(timeout, 0) + time.Millisecond - 1) / time.Millisecond)
		state, err := windows.WaitForSingleObject(entry.h, ms)
		if err != nil || (state != windows.WAIT_OBJECT_0 && state != uint32(windows.WAIT_TIMEOUT)) {
			return false, errUnverifiedProcess
		}
		if state == windows.WAIT_OBJECT_0 {
			return true, nil
		}
		timeout = time.Until(deadline)
		if timeout <= 0 {
			return false, nil
		}
	}
}

// Called exclusively by explicit --force-stop, after the complete set of
// handles passed validation. The signed application has no trusted hook for
// inspecting unsaved work. Give it a chance to flush and observe real exit.
func closeCheckedTargets(targets []maintenanceTarget, report *DesktopExitReport, grace time.Duration,
	request func([]maintenanceTarget) ([]int, error), verify func([]maintenanceTarget) error) ([]int, error) {
	var live []maintenanceTarget
	for _, entry := range targets {
		exited, err := entry.wait(0)
		if err != nil {
			return nil, err
		}
		if !exited {
			live = append(live, entry)
		}
	}
	if len(live) == 0 {
		return nil, nil
	}
	if err := verify(live); err != nil {
		return nil, err
	}
	requested, err := request(live)
	report.CloseRequestedPIDs = requested
	if err != nil {
		return nil, err
	}
	var stopped []int
	recordExit := func(pid int) {
		stopped = append(stopped, pid)
		report.ExitedWithoutForcePIDs = append(report.ExitedWithoutForcePIDs, pid)
	}
	deadline := time.Now().Add(grace)
	var remaining []maintenanceTarget
	for _, entry := range live {
		exited, err := entry.wait(time.Until(deadline))
		if err != nil {
			return stopped, err
		}
		if exited {
			recordExit(entry.pid)
		} else {
			remaining = append(remaining, entry)
		}
	}
	if len(remaining) == 0 {
		return stopped, nil
	}
	if err := verify(remaining); err != nil {
		return stopped, err
	}
	deadline = time.Now().Add(4 * time.Second)
	for _, entry := range remaining {
		if exited, err := entry.wait(0); err != nil {
			return stopped, err
		} else if exited {
			recordExit(entry.pid)
			continue
		}
		if time.Until(deadline) <= 0 {
			return stopped, fmt.Errorf("%w: termination deadline exceeded", ErrClaudeDesktopRunning)
		}
		if err := windows.TerminateProcess(entry.h, 1); err != nil {
			// Another normal exit may have won the race with escalation.
			if exited, e := entry.wait(0); e == nil && exited {
				recordExit(entry.pid)
				continue
			}
			return stopped, err
		}
		if exited, err := entry.wait(time.Until(deadline)); err != nil || !exited {
			return stopped, fmt.Errorf("%w: cannot confirm termination", ErrClaudeDesktopRunning)
		}
		stopped = append(stopped, entry.pid)
		report.ForcedPIDs = append(report.ForcedPIDs, entry.pid)
	}
	return stopped, nil
}
