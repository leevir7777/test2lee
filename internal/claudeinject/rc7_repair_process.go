package claudeinject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
)

// R7-P2-02: --repair-legacy must refuse while a Claude Desktop/helper process
// still holds the original install's files. The host enumerator is an
// injectable variable so tests never touch the real process table.

// ErrClaudeDesktopRunning is returned (and recorded in the repair receipt)
// when a matching process is alive. The stable code claude_desktop_running is
// part of the error text so the CLI/UI can surface a localized message.
var ErrClaudeDesktopRunning = errors.New("claude_desktop_running: Claude Desktop or its helper process is still running")

// RunningClaudeProcess is one enumerated process. Path is the executable's
// image path; it may be empty when the platform cannot provide it.
type RunningClaudeProcess struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path"`
}

// listRunningClaudeProcessesFn is the production process enumerator. Tests
// replace it with a deterministic fake.
var listRunningClaudeProcessesFn = defaultListRunningClaudeProcesses

func defaultListRunningClaudeProcesses(_ string) ([]RunningClaudeProcess, error) {
	images, err := winprocess.ClaudeImages(context.Background())
	if err != nil {
		return nil, fmt.Errorf("enumerate claude processes: %w", err)
	}
	procs := make([]RunningClaudeProcess, 0, len(images))
	for _, image := range images {
		procs = append(procs, RunningClaudeProcess{PID: int(image.ProcessId), Name: image.Name, Path: image.ExecutablePath})
	}
	return procs, nil
}

// parseClaudeProcessJSON accepts either a single CIM object or an array.
// It maps both the aliased wire shape (pid/name/path) and raw Win32_Process
// properties (ProcessId/Name/ExecutablePath): the production enumerator used
// to project raw properties while the struct tags are lowercase, which made
// the real precheck silently see an empty list. Tests cover both shapes.
func parseClaudeProcessJSON(data []byte) []RunningClaudeProcess {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	type wire struct {
		PID            int    `json:"pid"`
		ProcessID      int    `json:"ProcessId"`
		Name           string `json:"name"`
		ProcessName    string `json:"Name"`
		Path           string `json:"path"`
		ExecutablePath string `json:"ExecutablePath"`
	}
	convert := func(w wire) RunningClaudeProcess {
		p := RunningClaudeProcess{PID: w.PID, Name: w.Name, Path: w.Path}
		if p.PID == 0 {
			p.PID = w.ProcessID
		}
		if p.Name == "" {
			p.Name = w.ProcessName
		}
		if p.Path == "" {
			p.Path = w.ExecutablePath
		}
		return p
	}
	var many []wire
	if err := json.Unmarshal(data, &many); err == nil {
		out := make([]RunningClaudeProcess, 0, len(many))
		for _, w := range many {
			p := convert(w)
			if p.Name != "" || p.Path != "" || p.PID != 0 {
				out = append(out, p)
			}
		}
		return out
	}
	var one wire
	if err := json.Unmarshal(data, &one); err == nil {
		p := convert(one)
		if p.Name != "" || p.Path != "" || p.PID != 0 {
			return []RunningClaudeProcess{p}
		}
	}
	return nil
}

// isClaudeImage reports whether the image base name is a Claude Desktop
// executable or Electron helper (claude.exe, "claude helper.exe", ...).
func isClaudeImage(name string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(name)))
	return strings.HasPrefix(base, "claude") && strings.HasSuffix(base, ".exe")
}

// normalizeInstallPath canonicalizes a Windows path for case-insensitive
// prefix comparison.
func normalizeInstallPath(p string) string {
	p = filepath.Clean(strings.TrimSpace(p))
	return strings.ToLower(p)
}

// rc7PathWithin reports whether target is root or a descendant of root. It is
// case-insensitive so Windows install paths differing only in drive letter
// case still match. (stage.go's pathWithin is lexical/case-sensitive and is
// reused for staging traversal, not process scoping.)
func rc7PathWithin(target, root string) bool {
	if root == "" {
		return false
	}
	if target == root {
		return true
	}
	sep := string(filepath.Separator)
	return strings.HasPrefix(target, strings.TrimSuffix(root, sep)+sep)
}

// matchClaudeProcessesForInstall returns the Claude images whose executable
// path lives under the repair target's install directory. Processes from
// another install (for example a staged sandbox copy) are excluded.
func matchClaudeProcessesForInstall(procs []RunningClaudeProcess, installDir string) []RunningClaudeProcess {
	root := normalizeInstallPath(installDir)
	var matched []RunningClaudeProcess
	for _, p := range procs {
		if p.Path == "" || !isClaudeImage(p.Name) {
			continue
		}
		if rc7PathWithin(normalizeInstallPath(p.Path), root) {
			matched = append(matched, p)
		}
	}
	return matched
}

// checkClaudeProcessesRunning enumerates and scopes running processes. It
// returns a typed error wrapping ErrClaudeDesktopRunning with the PIDs.
func checkClaudeProcessesRunning(installDir string) ([]RunningClaudeProcess, error) {
	all, err := listRunningClaudeProcessesFn(installDir)
	if err != nil {
		// Enumeration failure must not silently allow a locked-file repair:
		// fail closed with the enumeration error.
		return nil, fmt.Errorf("claude_desktop_running: cannot verify running processes: %w", err)
	}
	for _, p := range all {
		if isClaudeImage(p.Name) && (p.PID <= 0 || !filepath.IsAbs(p.Path) || !strings.EqualFold(p.Name, filepath.Base(p.Path))) {
			return nil, errors.New("claude_desktop_running: cannot confirm process identity")
		}
	}
	running := matchClaudeProcessesForInstall(all, installDir)
	if len(running) == 0 {
		return nil, nil
	}
	pids := make([]string, 0, len(running))
	for _, p := range running {
		pids = append(pids, fmt.Sprintf("%d(%s)", p.PID, p.Name))
	}
	return running, fmt.Errorf("%w: %s", ErrClaudeDesktopRunning, strings.Join(pids, ", "))
}
