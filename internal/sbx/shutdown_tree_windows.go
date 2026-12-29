package sbx

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

// Keep handles until the entire shutdown decision is complete, including
// for older installations started before the job was introduced. Parent PID
// is only an index. Every link has to be live, same image, same owner,
// same session and no older than its verified parent.
type clientTree []restartMain

func (tree clientTree) close() {
	for _, child := range tree {
		windows.CloseHandle(child.h)
	}
}

func pinClientTree(ctx context.Context, main restartMain) (clientTree, error) {
	rows, err := terminalSnapshot()
	if err != nil {
		return nil, err
	}
	if !main.matchesHandle() {
		return nil, errDesktopMainChanged
	}
	var tree clientTree
	parents := []restartMain{main}
	for len(parents) > 0 {
		parent := parents[0]
		parents = parents[1:]
		for pid, row := range rows {
			if int(row.ParentProcessID) != parent.pid || !strings.EqualFold(windows.UTF16ToString(row.ExeFile[:]), filepath.Base(main.exe)) {
				continue
			}
			delete(rows, pid)
			if ctx.Err() != nil {
				tree.close()
				return nil, ctx.Err()
			}
			start := liveDesktopStartMS(pid)
			if start == 0 {
				continue
			}
			if start < parent.started {
				if start < 0 {
					tree.close()
					return nil, errDesktopStillBusy
				}
				continue
			}
			h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(pid))
			if e != nil {
				if liveDesktopStartMS(pid) == 0 {
					continue
				}
				tree.close()
				return nil, errDesktopStillBusy
			}
			child := restartMain{h: h, pid: pid, started: start, exe: main.exe, profile: main.profile}
			if !child.matchesHandle() || !parent.matchesHandle() {
				windows.CloseHandle(h)
				if liveDesktopStartMS(pid) == 0 {
					continue
				}
				tree.close()
				return nil, errDesktopStillBusy
			}
			tree = append(tree, child)
			parents = append(parents, child)
		}
	}
	return tree, nil
}

func (tree clientTree) alive() bool {
	for _, child := range tree {
		if state, err := windows.WaitForSingleObject(child.h, 0); err != nil || state != windows.WAIT_OBJECT_0 {
			return true
		}
	}
	return false
}

// A second client or a foreign profile is never an authorized helper.
func (child restartMain) helperMatches(ctx context.Context) bool {
	row, err := winprocess.ByPID(ctx, child.pid)
	if err != nil || !strings.EqualFold(row.ExecutablePath, child.exe) || !child.matchesHandle() {
		return false
	}
	args := splitWindowsCommandLine(row.CommandLine)
	if len(args) < 2 || !strings.EqualFold(args[0], child.exe) {
		return false
	}
	flags := browserFlagValues(args)
	if path, ok := flags["user-data-dir"]; ok && !sameBrowserProfilePath(path, child.profile) {
		return false
	}
	switch flags["type"] {
	case "renderer", "gpu-process", "utility", "crashpad-handler", "crashpad":
		return true
	}
	return false
}

func (tree clientTree) drain(ctx context.Context, confirmed bool) error {
	deadline := time.Now().Add(1500 * time.Millisecond)
	for tree.alive() && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(75 * time.Millisecond):
		}
	}
	if !tree.alive() {
		return ctx.Err()
	}
	if !confirmed {
		return errDesktopStillBusy
	}
	for i := len(tree) - 1; i >= 0; i-- {
		child := tree[i]
		if !child.helperMatches(ctx) {
			if state, err := windows.WaitForSingleObject(child.h, 0); err == nil && state == windows.WAIT_OBJECT_0 {
				continue
			}
			return errors.New("无法核对辅助进程身份，请完全关闭客户端后重试")
		}
		if err := child.terminatePinned(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}
