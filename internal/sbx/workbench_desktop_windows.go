//go:build windows

package sbx

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

// Exit is different from deletion: a verified live client is a shutdown
// target. A launch receipt, an executable name or a proxy port alone is not.
func (s *Service) desktopForExit(ctx context.Context, box *Sandbox) (*workbenchDesktop, error) {
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(box.ID)), "user-data")
	// Natural main exit can leave helpers without any profile argument.
	// Only consider a job continuously held since its recorded root was live.
	if root, ok := monitoredClients.Load(profile); ok {
		rec, e := s.desktopRestartRecord(box.ID)
		if e == nil && root == (clientRoot{rec.PID, rec.CreatedMS}) && liveDesktopStartMS(rec.PID) != rec.CreatedMS {
			ids, e := clientJobMembers(profile)
			if e != nil {
				return nil, e
			}
			if len(ids) > 0 {
				if err := waitClientJob(ctx, profile); err != nil {
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					inst, e := claudeinject.Locate()
					if e != nil || !inst.SignedOnly() || claudeinject.VerifyOriginal(inst) != nil || !desktopProfileSafe(s.Paths, box.ID) {
						return nil, errDesktopInventoryChanged
					}
					return &workbenchDesktop{rec: rec, exe: inst.Exe, helpersOnly: true}, nil
				}
			}
		}
	}
	target, err := s.inspectExitDesktop(ctx, box, liveDesktopStartMS, winprocess.ManagedDesktopCommands, func(rec desktopStartRecord) (string, error) {
		inst, err := claudeinject.Locate()
		if err != nil || !inst.SignedOnly() || claudeinject.VerifyOriginal(inst) != nil {
			return "", errDesktopInventoryChanged
		}
		err = s.verifyDesktopRestartTarget(ctx, box, inst.Exe, rec.PID, rec.CreatedMS)
		return inst.Exe, err
	})
	if err != nil {
		return nil, err
	}
	if target == nil {
		if err := waitClientJob(ctx, profile); err != nil {
			return nil, s.desktopExitFailure(box, "辅助进程仍在运行或无法核对，请完全退出后重试。", "helpers are still running or unverifiable. Quit this client and retry.")
		}
	}
	return target, ctx.Err()
}

func (s *Service) inspectExitDesktop(ctx context.Context, box *Sandbox, started func(int) int64,
	scan func(context.Context, string) ([]winprocess.Command, error), verify func(desktopStartRecord) (string, error)) (*workbenchDesktop, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := box.ID
	unknown := func(zh, en string) (*workbenchDesktop, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, s.desktopExitFailure(box, zh, en)
	}
	if !desktopProfileSafe(s.Paths, id) {
		return unknown("资料目录无法安全核对。", "has an unverifiable profile directory.")
	}
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(id)), "user-data")
	_, statErr := os.Lstat(profile)
	raw, err := s.Store.Setting(desktopStartKey(id))
	if err != nil || statErr != nil && !os.IsNotExist(statErr) {
		return unknown("资料或启动记录无法读取。", "has an unreadable profile or launch record.")
	}
	s.desktopMu.Lock()
	session := s.desktops[id]
	busy := session != nil && desktopStateActive(session.State)
	s.desktopMu.Unlock()
	if !busy && os.IsNotExist(statErr) && raw == "" {
		return nil, nil
	}
	var rec desktopStartRecord
	if raw != "" {
		rec, err = s.desktopRestartRecord(id)
		if err != nil || uint64(rec.PID) > math.MaxUint32 {
			return unknown("启动记录不完整，无法核对进程。", "has an incomplete launch record. If open, quit it from the system tray.")
		}
	}
	if busy {
		s.desktopMu.Lock()
		matches := s.desktops[id] == session && session.State == DesktopStateRunning && session.SandboxID == id &&
			session.PID == rec.PID && rec.PID > 0 && session.StartedMS == rec.CreatedMS &&
			sameBrowserProfilePath(session.Profile, profile)
		s.desktopMu.Unlock()
		if !matches {
			return unknown("会话与启动记录不一致。请稍后重试或从系统托盘退出客户端。", "session and launch record differ. Retry or quit it from the system tray.")
		}
	}
	if rec.PID > 0 {
		live := started(rec.PID)
		if live < 0 {
			return unknown("进程状态无法读取，请检查 Windows 权限。", "process status is unavailable. Check Windows permissions.")
		}
		if live == rec.CreatedMS {
			exe, check := verify(rec)
			if check == nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return &workbenchDesktop{rec: rec, exe: exe}, nil
			}
			if next := started(rec.PID); next < 0 || next == rec.CreatedMS {
				return unknown("进程归属或安装签名无法核对，已保留客户端。", "ownership or installation signature could not be verified. The client was left running.")
			}
		}
	}
	// A signaled process can retain its original creation timestamp. A
	// recycled PID is equally unrelated. Verify profile users in either case.
	rows, err := scan(ctx, profile)
	if err != nil {
		return unknown("进程列表无法读取，请检查 Windows 进程查询权限。", "process list is unavailable. Check Windows process query permissions.")
	}
	helpers := false
	for _, row := range rows {
		if !desktopDeleteProfileMatch(row.CommandLine, profile) {
			continue
		}
		if browserFlagValues(splitWindowsCommandLine(row.CommandLine))["type"] == "" {
			return unknown("仍有未匹配的主进程，请从系统托盘退出该客户端。", "has an unmatched main process. Quit it from the system tray.")
		}
		helpers = true
	}
	if helpers {
		// Give a normal Chromium shutdown time to drain before considering
		// a legacy orphan. A timeout is never evidence of ownership.
		grace, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		if waitDesktopProfileIdle(grace, profile, scan) == nil {
			return nil, ctx.Err()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if rec.PID > 0 && started(rec.PID) == 0 && statErr == nil {
			inst, e := claudeinject.Locate()
			if e == nil && inst.SignedOnly() && claudeinject.VerifyOriginal(inst) == nil {
				target := &workbenchDesktop{rec: rec, exe: inst.Exe, legacyHelpers: true}
				tree, e := s.pinLegacyDesktop(ctx, box, target, scan)
				tree.close()
				if e == nil {
					if len(tree) == 0 {
						return nil, ctx.Err()
					}
					return target, ctx.Err()
				}
			}
		}
		return unknown("仍有无法安全核对的旧辅助进程，请手动完全退出该客户端。", "has unverified legacy helpers. Quit this client manually.")
	}
	return nil, ctx.Err()
}

func (s *Service) stopDesktopForExit(ctx context.Context, box *Sandbox, target *workbenchDesktop, progress workbenchExitProgress) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r := target.rec
	changed := func(zh, en string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if live := liveDesktopStartMS(r.PID); live >= 0 && live != r.CreatedMS {
			return s.requireDesktopIdle(ctx, box)
		}
		return s.desktopExitFailure(box, zh+"，未强制结束。", en+". No forced stop was attempted.")
	}
	if current, err := s.desktopRestartRecord(box.ID); err != nil || current != r {
		return changed("启动记录已变化", "launch record changed")
	}
	if target.legacyHelpers {
		inst, e := claudeinject.Locate()
		if e != nil || !inst.SignedOnly() || inst.Exe != target.exe {
			return errDesktopInventoryChanged
		}
		release, e := inst.HoldOfficialFiles()
		if e != nil {
			return errDesktopInventoryChanged
		}
		defer release()
		if claudeinject.VerifyOriginal(inst) != nil {
			return errDesktopInventoryChanged
		}
		return s.closeLegacyDesktop(ctx, box, target, progress, winprocess.ManagedDesktopCommands)
	}
	if target.helpersOnly {
		return s.closeOrphanDesktop(ctx, box, target, progress)
	}
	main, err := s.checkedRestartMain(ctx, box, target.exe, r.PID, r.CreatedMS, windows.PROCESS_TERMINATE)
	if err != nil {
		return changed("主进程归属或关闭权限无法核对", "process identity or permissions could not be verified")
	}
	defer windows.CloseHandle(main.h)
	watchClientJob(main.profile, main.pid, main.started)
	tree, err := pinClientTree(ctx, main)
	if err != nil {
		return changed("无法核对辅助进程", "helpers could not be verified")
	}
	defer tree.close()
	confirmed := false
	// Keep the same kernel objects through WM_CLOSE and any native decision.
	if err := main.requestClose(ctx); err != nil {
		return changed("无法安全关闭窗口，请从系统托盘退出客户端", "window could not be closed safely. Quit the client from the tray")
	}
	exited, err := main.wait(ctx, 3*time.Second)
	if err != nil {
		return changed("无法读取退出状态", "exit state is unavailable")
	}
	if !exited {
		if err := main.recheck(ctx, s, box); err != nil {
			return changed("关闭窗口后无法核对后台进程", "background process could not be verified after closing the window")
		}
		name := target.label
		if progress.confirmForce == nil {
			return s.desktopExitFailure(box, "仍在后台，请从系统托盘退出。", "is still running. Quit it from the system tray.")
		}
		confirmed = progress.confirmForce(name)
		if err := ctx.Err(); err != nil {
			return err
		}
		if !confirmed {
			return ErrWorkbenchExitCancelled
		}
		if current, err := s.desktopRestartRecord(box.ID); err != nil || current != r {
			return changed("确认期间启动记录已变化", "launch record changed during confirmation")
		}
		if err := main.recheck(ctx, s, box); err != nil {
			return changed("确认后无法核对后台进程", "background process could not be verified after confirmation")
		}
		progress.send("正在结束「"+name+"」的 Claude Desktop…", "Stopping Claude Desktop for “"+name+"”…")
		if err := main.terminatePinned(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return s.desktopExitFailure(box, "未能结束，请从系统托盘退出。", "could not be stopped. Quit it from the system tray.")
		}
	}
	if err := tree.drain(ctx, confirmed); err != nil {
		if !confirmed && errors.Is(err, errDesktopStillBusy) && progress.confirmForce != nil {
			if !progress.confirmForce(target.label) {
				return ErrWorkbenchExitCancelled
			}
			if current, e := s.desktopRestartRecord(box.ID); e != nil || current != r {
				return errDesktopMainChanged
			}
			err = tree.drain(ctx, true)
		}
		if err != nil {
			return s.desktopExitFailure(box, "辅助进程尚未退出，请重试。", "helpers are still running. Retry.")
		}
	}
	if err := waitClientJob(ctx, main.profile); err != nil {
		return err
	}
	if err := waitDesktopProfileIdle(ctx, main.profile, winprocess.ManagedDesktopCommands); err != nil {
		if !errors.Is(err, errDesktopStillBusy) {
			return err
		}
		return s.desktopExitFailure(box, "资料仍在使用，已保留网络连接。", "profile is still in use. The network was preserved.")
	}
	return nil
}

func (s *Service) closeOrphanDesktop(ctx context.Context, box *Sandbox, target *workbenchDesktop, progress workbenchExitProgress) error {
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(box.ID)), "user-data")
	r := target.rec
	matches := func() bool {
		root, ok := monitoredClients.Load(profile)
		rec, e := s.desktopRestartRecord(box.ID)
		return ok && root == (clientRoot{r.PID, r.CreatedMS}) && e == nil && rec == r && desktopProfileSafe(s.Paths, box.ID)
	}
	failure := s.desktopExitFailure(box, "辅助进程归属无法确认，请完全关闭后重试。", "helpers could not be verified. Quit the client and retry.")
	ids, err := clientJobMembers(profile)
	if err != nil {
		return failure
	}
	if len(ids) == 0 {
		return ctx.Err()
	}
	if !matches() {
		return failure
	}
	var tree clientTree
	defer func() { tree.close() }()
	for _, pid := range ids {
		start := liveDesktopStartMS(pid)
		if start == 0 {
			continue
		}
		if start < r.CreatedMS {
			return failure
		}
		h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(pid))
		if e != nil {
			return failure
		}
		child := restartMain{h: h, pid: pid, started: start, exe: target.exe, profile: profile}
		tree = append(tree, child)
		if !child.helperMatches(ctx) {
			return failure
		}
	}
	if !tree.alive() {
		return ctx.Err()
	}
	if progress.confirmForce == nil {
		return s.desktopExitFailure(box, "辅助进程仍在运行，请完全关闭后重试。", "helpers are still running. Quit the client and retry.")
	}
	if !progress.confirmForce(target.label) {
		return ErrWorkbenchExitCancelled
	}
	if !matches() {
		return failure
	}
	if err = tree.drain(ctx, true); err != nil {
		return failure
	}
	return waitClientJob(ctx, profile)
}
