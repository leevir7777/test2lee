//go:build windows

package sbx

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

// Registration lives exactly as long as the worker, independently of the
// desktop process. No tickets, console text or SSH arguments go to disk.
func terminalScope(p Paths, id string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(filepath.Clean(p.Local)+"\x00"+filepath.Clean(p.Roaming)+"\x00"+id))))
}

func terminalEvent(scope string, pid int) *uint16 {
	return windows.StringToUTF16Ptr(fmt.Sprintf("Local\\Lee.Terminal.%d.%s", pid, scope))
}

type terminalRegistration struct{ marker, stop windows.Handle }

func registerTerminal(scope string) (terminalRegistration, error) {
	var r terminalRegistration
	if !validTerminalTicket(scope) {
		return r, ErrInvalid
	}
	var err error
	r.marker, err = windows.CreateEvent(nil, 1, 0, terminalEvent("registered", os.Getpid()))
	if err == nil {
		r.stop, err = windows.CreateEvent(nil, 1, 0, terminalEvent(scope, os.Getpid()))
	}
	if err != nil {
		r.close()
	}
	return r, err
}

func (r terminalRegistration) close() {
	if r.stop != 0 {
		windows.CloseHandle(r.stop)
	}
	if r.marker != 0 {
		windows.CloseHandle(r.marker)
	}
}

// WT's graceful close policy retains tabs on nonzero exit. Only translate
// an expected disconnect after the actual client has exited. No console
// input, CTRL_C_EVENT or window messages are sent to a shared host.
func (r terminalRegistration) result(err error) error {
	var status *exec.ExitError
	if errors.As(err, &status) {
		if state, e := windows.WaitForSingleObject(r.stop, 0); e == nil && state == windows.WAIT_OBJECT_0 {
			return nil
		}
	}
	return err
}

type terminalPID struct {
	pid  int
	born int64
}
type terminalGroup map[terminalPID]bool

var pendingTerminalGroups sync.Map // scope -> terminalGroup, serialized by sandbox op lock

func terminalSnapshot() (map[int]windows.ProcessEntry32, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	rows := make(map[int]windows.ProcessEntry32)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	for err = windows.Process32First(h, &p); err == nil; err = windows.Process32Next(h, &p) {
		rows[int(p.ProcessID)] = p
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return rows, nil
}

func legacyTerminalArgs(paths Paths, id, exe string, args []string) bool {
	sb := &Sandbox{ID: id}
	switch strings.ToLower(filepath.Base(exe)) {
	case "wsl.exe":
		if len(args) < 11 || !slices.Equal(args[:5], []string{"-d", sb.DistroName(), "-u", WorkspaceUser, "--cd"}) || args[6] != "--exec" || args[7] != "/usr/bin/env" {
			return false
		}
		if len(args) == 15 {
			return strings.HasPrefix(args[8], "LANG=") && strings.HasPrefix(args[9], "LC_ALL=") && strings.HasPrefix(args[10], "LANGUAGE=") && strings.HasPrefix(args[11], "TZ=") && slices.Equal(args[12:14], []string{"/bin/bash", "-lc"}) && managedClaudeCommand(args[14])
		}
		return (len(args) == 11 || len(args) == 12 && args[9] == "LEE_PROXY_UNVERIFIED=1") && (args[8] == "LEE_LOCAL_TERMINAL=1" || args[8] == "LEE_LOCAL_TERMINAL=classic") && slices.Contains([]string{"/bin/bash", "/usr/bin/bash", "/bin/zsh", "/usr/bin/zsh"}, args[len(args)-2]) && args[len(args)-1] == "-il"
	case "ssh.exe":
		opts := terminalAuthArgs(SSHAccessConfig{Config: filepath.Join(paths.SSHAccessDir(), id, "config")})
		return len(args) == len(opts)+3 && slices.Equal(args[:len(opts)], opts) && args[len(opts)] == "-tt" && loginIdentifier.MatchString(args[len(opts)+1]) && args[len(opts)+2] == "exec \"$SHELL\" -il"
	}
	return false
}

// Only inspect clients directly parented by an installed ticket worker.
// A manually run ssh -F or wsl -d, even for this distribution, is external.
func legacyTerminal(ctx context.Context, paths Paths, id string, pid int, children []int) (bool, error) {
	if len(children) == 0 {
		return false, nil
	}
	self, err := os.Executable()
	if err != nil {
		return false, err
	}
	if !strings.EqualFold(processExecutablePath(pid), filepath.Join(filepath.Dir(self), "sandbox.exe")) {
		return false, nil
	}
	row, err := winprocess.ByPID(ctx, pid)
	if err != nil {
		return false, err
	}
	argv := splitWindowsCommandLine(row.CommandLine)
	if len(argv) != 3 || argv[1] != "__lee-terminal" || !validTerminalTicket(argv[2]) {
		return false, nil
	}
	for _, child := range children {
		path := processExecutablePath(child)
		expected, e := visibleTerminalTool(filepath.Base(path))
		if e != nil || !strings.EqualFold(path, expected) {
			continue
		}
		r, e := winprocess.ByPID(ctx, child)
		if e != nil {
			if processCreationMS(child) == 0 {
				continue
			}
			return false, e
		}
		a := splitWindowsCommandLine(r.CommandLine)
		if len(a) > 0 && strings.EqualFold(r.ExecutablePath, expected) && legacyTerminalArgs(paths, id, path, a[1:]) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) closeSandboxTerminals(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	scope := terminalScope(s.Paths, id)
	rows, err := terminalSnapshot()
	if err != nil {
		return fmt.Errorf("无法检查终端会话：%w", err)
	}
	group := terminalGroup{}
	if prior, ok := pendingTerminalGroups.Load(scope); ok {
		for p := range prior.(terminalGroup) {
			group[p] = true
		}
	}
	defer func() {
		if len(group) > 0 {
			pendingTerminalGroups.Store(scope, group)
		}
	}()
	for pid, p := range rows {
		if !strings.EqualFold(windows.UTF16ToString(p.ExeFile[:]), "sandbox.exe") {
			continue
		}
		born := processCreationMS(pid)
		if born == 0 {
			continue
		}
		var children []int
		for child, c := range rows {
			if int(c.ParentProcessID) == pid && slices.Contains([]string{"wsl.exe", "ssh.exe"}, strings.ToLower(windows.UTF16ToString(c.ExeFile[:]))) {
				children = append(children, child)
			}
		}
		event, e := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, terminalEvent(scope, pid))
		if e == nil {
			e = windows.SetEvent(event)
			windows.CloseHandle(event)
			if e != nil {
				return fmt.Errorf("无法通知终端关闭：%w", e)
			}
		} else {
			if !errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
				return e
			}
			if marker, e := windows.OpenEvent(windows.SYNCHRONIZE, false, terminalEvent("registered", pid)); e == nil {
				windows.CloseHandle(marker)
				continue
			}
			match, e := legacyTerminal(ctx, s.Paths, id, pid, children)
			if processCreationMS(pid) != born {
				continue
			}
			if e != nil {
				return fmt.Errorf("无法核实旧版终端：%w", e)
			}
			if !match {
				continue
			}
		}
		group[terminalPID{pid, born}] = true
		for _, child := range children {
			if t := processCreationMS(child); t >= born {
				group[terminalPID{child, t}] = true
			}
		}
		// Classic hosts are /c or -Command wrappers. WindowsTerminal.exe may
		// contain unrelated tabs and is never included in the wait.
		parent := int(p.ParentProcessID)
		if host, ok := rows[parent]; ok && slices.Contains([]string{"cmd.exe", "powershell.exe"}, strings.ToLower(windows.UTF16ToString(host.ExeFile[:]))) {
			if t := processCreationMS(parent); t > 0 && t <= born {
				group[terminalPID{parent, t}] = true
			}
		}
	}
	return nil
}

func (s *Service) verifySandboxTerminalsClosed(ctx context.Context, id string) error {
	scope := terminalScope(s.Paths, id)
	v, ok := pendingTerminalGroups.Load(scope)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	// A dead guest normally closes its own clients. If an SSH transport
	// remains stuck, disconnect just the registered clients in this scope.
	grace := time.Now().Add(time.Second)
	for {
		alive := false
		for p := range v.(terminalGroup) {
			if !p.exited() {
				alive = true
				if time.Now().After(grace) {
					if h, e := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, terminalEvent("disconnect."+scope, p.pid)); e == nil {
						if liveDesktopStartMS(p.pid) == p.born {
							_ = windows.SetEvent(h)
						}
						windows.CloseHandle(h)
					}
				}
			}
		}
		if !alive {
			pendingTerminalGroups.Delete(scope)
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("终端会话尚未确认退出，请关闭对应的 Lee 终端后重试：%w", ctx.Err())
		case <-time.After(80 * time.Millisecond):
		}
	}
}

// An exited process can keep its creation timestamp until the last handle
// closes. Wait on the kernel object and treat access failures as unknown.
func (p terminalPID) exited() bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(p.pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer windows.CloseHandle(h)
	if state, e := windows.WaitForSingleObject(h, 0); e == nil && state == windows.WAIT_OBJECT_0 {
		return true
	}
	var birth, exit, kernel, user windows.Filetime
	return windows.GetProcessTimes(h, &birth, &exit, &kernel, &user) == nil && birth.Nanoseconds()/int64(time.Millisecond) != p.born
}
