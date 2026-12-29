package sbx

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

// Legacy launches had no job. A historical parent number cannot establish
// ownership or rule out past reuse. Require the exact managed profile on
// each helper, in addition to a complete receipt, a currently absent root,
// a direct parent link, a later birth time and the verified signed image.
func legacyDesktopArgs(line, profile, exe string) bool {
	args, e := windows.DecomposeCommandLine(line)
	if e != nil || len(args) < 3 || !strings.EqualFold(args[0], exe) {
		return false
	}
	dirs, types := 0, 0
	for _, arg := range args[1:] {
		key, _, _ := strings.Cut(strings.ToLower(arg), "=")
		switch key {
		case "--user-data-dir", "-user-data-dir", "/user-data-dir":
			if !strings.EqualFold(arg, "--user-data-dir="+profile) {
				return false
			}
			dirs++
		case "--type", "-type", "/type":
			switch arg {
			case "--type=renderer", "--type=gpu-process", "--type=utility", "--type=crashpad-handler", "--type=crashpad":
				types++
			default:
				return false
			}
		}
	}
	return dirs == 1 && types == 1
}

type legacyDesktopScan func(context.Context, string) ([]winprocess.Command, error)

func (s *Service) pinLegacyDesktop(ctx context.Context, box *Sandbox, target *workbenchDesktop, scan legacyDesktopScan) (clientTree, error) {
	rec, e := s.desktopRestartRecord(box.ID)
	if e != nil || rec != target.rec || liveDesktopStartMS(rec.PID) != 0 || !desktopProfileSafe(s.Paths, box.ID) {
		return nil, errDesktopMainChanged
	}
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(box.ID)), "user-data")
	st, e := os.Lstat(profile)
	if e != nil || !st.IsDir() {
		return nil, errDesktopMainChanged
	}
	rows, e := scan(ctx, profile)
	if e != nil {
		return nil, errDesktopMainChanged
	}
	parents, e := terminalSnapshot()
	if e != nil {
		return nil, errDesktopMainChanged
	}
	var tree clientTree
	fail := func() (clientTree, error) { tree.close(); return nil, errDesktopMainChanged }
	seen := map[int]bool{}
	for _, row := range rows {
		if !desktopDeleteProfileMatch(row.CommandLine, profile) {
			continue
		}
		pid := int(row.ProcessId)
		if seen[pid] || !strings.EqualFold(row.ExecutablePath, target.exe) || !legacyDesktopArgs(row.CommandLine, profile, target.exe) || int(parents[pid].ParentProcessID) != rec.PID {
			return fail()
		}
		seen[pid] = true
		h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, row.ProcessId)
		if e != nil {
			return fail()
		}
		child := restartMain{h: h, pid: pid, started: liveDesktopStartMS(pid), profile: profile, exe: target.exe}
		tree = append(tree, child)
		if child.started <= rec.CreatedMS || !child.matchesHandle() {
			return fail()
		}
		current, e := winprocess.ByPID(ctx, pid)
		if e != nil || current.CommandLine != row.CommandLine || !strings.EqualFold(current.ExecutablePath, target.exe) || !child.matchesHandle() {
			return fail()
		}
	}
	// Repeat the parent snapshot after pinning to reject a recycled helper.
	parents, e = terminalSnapshot()
	if e != nil || ctx.Err() != nil || liveDesktopStartMS(rec.PID) != 0 {
		return fail()
	}
	for _, child := range tree {
		if int(parents[child.pid].ParentProcessID) != rec.PID || !child.matchesHandle() {
			return fail()
		}
	}
	return tree, nil
}

func (s *Service) closeLegacyDesktop(ctx context.Context, box *Sandbox, target *workbenchDesktop, p workbenchExitProgress, scan legacyDesktopScan) error {
	failure := s.desktopExitFailure(box, "旧辅助进程身份已变化，请检查后重试。", "legacy helper identity changed. Check the client and retry.")
	tree, e := s.pinLegacyDesktop(ctx, box, target, scan)
	if e != nil {
		return failure
	}
	defer tree.close()
	if len(tree) == 0 {
		return ctx.Err()
	}
	if p.confirmForce == nil {
		return s.desktopExitFailure(box, "仍有旧辅助进程，请在工作台确认关闭。", "still has legacy helpers. Confirm shutdown in the workbench.")
	}
	if !p.confirmForce(target.label) {
		return ErrWorkbenchExitCancelled
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	checked, e := s.pinLegacyDesktop(ctx, box, target, scan)
	if e != nil {
		return failure
	}
	defer checked.close()
	// The confirmation covers only the original live kernel objects.
	for _, now := range checked {
		found := false
		for _, orig := range tree {
			if orig.pid == now.pid && orig.started == now.started && orig.matchesHandle() {
				found = true
				break
			}
		}
		if !found {
			return failure
		}
	}
	for _, orig := range tree {
		if state, e := windows.WaitForSingleObject(orig.h, 0); e == nil && state == windows.WAIT_OBJECT_0 {
			continue
		}
		found := false
		for _, now := range checked {
			if now.pid == orig.pid {
				found = true
				break
			}
		}
		if !found || !orig.matchesHandle() {
			return failure
		}
	}
	for _, orig := range tree {
		if state, e := windows.WaitForSingleObject(orig.h, 0); e == nil && state == windows.WAIT_OBJECT_0 {
			continue
		}
		if err := orig.terminatePinned(ctx); err != nil {
			return failure
		}
	}
	return waitDesktopProfileIdle(ctx, tree[0].profile, scan)
}
