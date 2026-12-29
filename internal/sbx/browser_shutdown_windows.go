//go:build windows

package sbx

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

// Keep the original handle across the prompt. A debugger-port match alone
// never authorizes termination, nor does a helper with the same profile.
func browserShutdownMatch(ctx context.Context, main restartMain) bool {
	row, err := winprocess.ByPID(ctx, main.pid)
	if err != nil || !strings.EqualFold(row.ExecutablePath, main.exe) || !main.matchesHandle() {
		return false
	}
	args := splitWindowsCommandLine(row.CommandLine)
	if len(args) < 2 || !strings.EqualFold(args[0], main.exe) {
		return false
	}
	dirs := 0
	for _, arg := range args {
		key, _, _ := strings.Cut(strings.ToLower(arg), "=")
		switch key {
		case "--type":
			return false
		case "--user-data-dir":
			dirs++
		}
	}
	if dirs != 1 || !commandLineMatchesProfile(row.CommandLine, main.profile) {
		return false
	}
	workDir := filepath.Dir(main.profile)
	ids, err := clientJobMembers(workDir)
	if err != nil {
		return false
	}
	if len(ids) > 0 {
		return slices.Contains(ids, main.pid)
	}
	// Pre-job launchers supplied the fingerprint-specific launch flags.
	flags := browserFlagValues(args)
	return managedBrowserFlags(flags, workDir, browserExtensionsExpected(workDir)) && strings.HasPrefix(flags["proxy-server"], "socks5://127.0.0.1:")
}

func requestBrowserWindows(ctx context.Context, main restartMain) error {
	class := windows.StringToUTF16Ptr("Chrome_WidgetWin_1")
	defer runtime.KeepAlive(class)
	var last uintptr
	var views []browserUpdateWindow
	for n := 0; n < 4096; n++ {
		h, _, _ := desktopFind.Call(0, last, uintptr(unsafe.Pointer(class)), 0)
		if h == 0 {
			for _, v := range views {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if w, ok := browserUpdateWindowFor(main.pid, v.Handle); ok && w == v && main.matchesHandle() {
					browserPostClose.Call(v.Handle, 0x0010, 0, 0)
				}
			}
			return nil
		}
		if h == last {
			break
		}
		last = h
		if v, ok := browserUpdateWindowFor(main.pid, h); ok {
			views = append(views, v)
		}
	}
	return errors.New("浏览器窗口已变化，请重试")
}

func shutdownBrowserTree(ctx context.Context, sb *Sandbox, workDir, profile string, pid int, created int64, confirm func(string) bool) error {
	changed := errors.New("无法核对浏览器进程归属，请手动关闭对应浏览器后重试")
	h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(pid))
	if e != nil {
		if liveDesktopStartMS(pid) == 0 {
			return waitClientJob(ctx, workDir)
		}
		return changed
	}
	defer windows.CloseHandle(h)
	main := restartMain{pid: pid, h: h, started: liveDesktopStartMS(pid), profile: profile, exe: processExecutablePath(pid)}
	if !isBrowserExecutable(main.exe) || main.started <= 0 || created <= 0 || main.started/1000 != created || !browserShutdownMatch(ctx, main) {
		return changed
	}
	watchClientJob(workDir, pid, main.started)
	tree, err := pinClientTree(ctx, main)
	if err != nil {
		return changed
	}
	defer tree.close()
	if err := requestBrowserWindows(ctx, main); err != nil {
		return err
	}
	exited, err := main.wait(ctx, 3*time.Second)
	if err != nil {
		return err
	}
	if exited {
		err = tree.drain(ctx, false)
		if err == nil {
			return waitClientJob(ctx, workDir)
		}
		if !errors.Is(err, errDesktopStillBusy) {
			return err
		}
	}
	if confirm == nil {
		return errors.New("浏览器或辅助进程仍在运行，请保存工作并关闭浏览器后重试")
	}
	recordOK := func() bool { p, born := browserRecord(workDir); return p == pid && born == created }
	if !recordOK() || (!exited && !browserShutdownMatch(ctx, main)) {
		return changed
	}
	if !confirm(exitDisplayName(sb)) {
		return ErrWorkbenchExitCancelled
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !recordOK() {
		return changed
	}
	if !exited {
		if state, e := windows.WaitForSingleObject(h, 0); e != nil || state != windows.WAIT_OBJECT_0 {
			if !browserShutdownMatch(ctx, main) {
				return changed
			}
			if err := main.terminatePinned(ctx); err != nil {
				return err
			}
		}
	}
	if err := tree.drain(ctx, true); err != nil {
		return err
	}
	return waitClientJob(ctx, workDir)
}

var browserObservedImages sync.Map // clientRoot -> executable, tied to continuous job observation

func browserJobBusy(dir string) (bool, error) {
	ids, e := clientJobMembers(dir)
	return len(ids) > 0, e
}

// A process bearing a helper switch is insufficient evidence. The original
// root must have been observed in this very job before it disappeared.
func closeOrphanBrowser(ctx context.Context, sb *Sandbox, dir, profile string, confirm func(string) bool) error {
	busy, err := browserJobBusy(dir)
	if err != nil || !busy {
		return err
	}
	if err = waitClientJob(ctx, dir); err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if confirm == nil {
		return err
	}
	unsafeOwner := errors.New("无法核对浏览器辅助进程归属，请完全关闭浏览器后重试")
	v, ok := monitoredClients.Load(dir)
	if !ok {
		return unsafeOwner
	}
	root := v.(clientRoot)
	image, ok := browserObservedImages.Load(root)
	if !ok || !isBrowserExecutable(image.(string)) {
		return unsafeOwner
	}
	matches := func() bool {
		pid, born := browserRecord(dir)
		live, ok := monitoredClients.Load(dir)
		return pid == root.pid && born == root.born/1000 && ok && live == root && liveDesktopStartMS(pid) == 0
	}
	if !matches() {
		return unsafeOwner
	}
	ids, err := clientJobMembers(dir)
	if err != nil {
		return err
	}
	var tree clientTree
	defer func() { tree.close() }()
	for _, pid := range ids {
		born := liveDesktopStartMS(pid)
		if born == 0 {
			continue
		}
		if born < root.born {
			return unsafeOwner
		}
		h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(pid))
		if e != nil {
			return unsafeOwner
		}
		child := restartMain{h: h, pid: pid, started: born, exe: image.(string), profile: profile}
		tree = append(tree, child)
		if !child.helperMatches(ctx) {
			return unsafeOwner
		}
	}
	if !tree.alive() {
		return waitClientJob(ctx, dir)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !confirm(exitDisplayName(sb)) {
		return ErrWorkbenchExitCancelled
	}
	if !matches() {
		return unsafeOwner
	}
	ids, err = clientJobMembers(dir)
	if err != nil {
		return err
	}
	for _, p := range tree {
		if !slices.Contains(ids, p.pid) && p.matchesHandle() {
			return unsafeOwner
		}
	}
	if err = tree.drain(ctx, true); err != nil {
		return err
	}
	return waitClientJob(ctx, dir)
}
