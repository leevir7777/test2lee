package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Only the native window uses this path. An updater handover and a system
// shutdown do not constitute a user request to stop sandbox workloads.
func (s *Service) WorkbenchUpdatePending() bool {
	if s == nil || s.Store == nil {
		return false
	}
	info := s.LoadUpdateInfo()
	id := firstNonEmpty(info.ApplyOpID, info.RollbackOpID, info.OperationID)
	if id == "" {
		return false
	}
	op, err := s.loadUpdateOp(id)
	return err == nil && op != nil && op.Phase == "waiting_exit"
}

func (s *Server) ExitWorkbench(ctx context.Context) error {
	return s.ExitWorkbenchWithProgress(ctx, nil)
}

type workbenchExitProgress struct {
	english        bool
	report         func(string)
	confirmForce   func(string) bool
	confirmBrowser func(string) bool
	deferred       map[string]string // full exit only: locally stopped ID -> creation stamp
}

var (
	ErrWorkbenchExitCancelled     = errors.New("workbench exit cancelled")
	ErrWorkbenchDesktopUnverified = errors.New("cannot verify desktop shutdown")
)

type desktopExitFailure struct{ detail string }

func (e desktopExitFailure) Error() string { return e.detail }
func (e desktopExitFailure) Unwrap() error { return ErrWorkbenchDesktopUnverified }

func (s *Service) desktopExitFailure(box *Sandbox, zh, en string) error {
	name := exitDisplayName(box)
	return desktopExitFailure{s.restartMessage("「"+name+"」的 Claude Desktop "+zh, "Claude Desktop for “"+name+"” "+en)}
}

func (p workbenchExitProgress) send(zh, en string) {
	if p.report == nil {
		return
	}
	if p.english {
		p.report(en)
	} else {
		p.report(zh)
	}
}

func exitDisplayName(box *Sandbox) string {
	name := strings.Join(strings.FieldsFunc(box.Name, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.IsSpace(r)
	}), " ")
	if name == "" {
		return box.ID
	}
	if runes := []rune(name); len(runes) > 48 {
		return string(runes[:47]) + "…"
	}
	return name
}

// ExitWorkbenchWithProgress reports the current operation synchronously
// on the caller's goroutine. The callback should post to the UI and return.
func (s *Server) ExitWorkbenchWithProgress(ctx context.Context, progress func(string)) error {
	return s.ExitWorkbenchWithDesktop(ctx, progress, nil)
}

// ExitWorkbenchWithDesktop is for the native tray only. A decision covers
// one verified client and its already pinned, verified helpers. No blanket grant
// is retained, even if the user previously chose to remember "Exit".
func (s *Server) ExitWorkbenchWithDesktop(ctx context.Context, progress func(string), confirmForce func(string) bool) error {
	return s.ExitWorkbenchWithClients(ctx, progress, confirmForce, nil)
}

func (s *Server) ExitWorkbenchWithClients(ctx context.Context, progress func(string), confirmForce, confirmBrowser func(string) bool) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.workbenchExiting.CompareAndSwap(false, true) {
		return errors.New("工作台正在退出")
	}
	defer func() {
		if err != nil {
			s.workbenchExiting.Store(false)
		}
	}()
	svc, ok := s.backend.(*Service)
	p := workbenchExitProgress{report: progress, confirmForce: confirmForce, confirmBrowser: confirmBrowser}
	if progress != nil && ok && svc != nil && svc.Store != nil {
		p.english = NormalizeLang(svc.Prefs().Language) == "en-US"
	}
	// New UI mutations are rejected immediately. Give current requests a
	// bounded opportunity to finish, never interrupting an installation.
	waiting := false
	for !s.workbenchWrites.TryLock() {
		if !waiting {
			p.send("正在等待当前操作完成…", "Waiting for current operations to finish…")
			waiting = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	s.workbenchWrites.Unlock()
	p.send("正在检查运行中的任务和沙箱…", "Checking active tasks and sandboxes…")
	if !ok || svc == nil || svc.Store == nil {
		return ErrStateDBRecoveryRequired
	}
	if err = svc.requireIdleTasks(""); err != nil {
		return err
	}
	for _, op := range svc.Operations() {
		if op.Status == "running" && op.OwnerInstance == svc.instanceID {
			return fmt.Errorf("请等待操作结束后再退出：%s", op.Title)
		}
	}
	return svc.stopWorkbenchSessionsWithProgress(ctx, p)
}

var exitSandboxID = regexp.MustCompile("^[a-zA-Z0-9_-]+$")

type workbenchSession struct {
	box            *Sandbox
	browser, guest bool
	desktop        *workbenchDesktop
}

type workbenchDesktop struct {
	rec           desktopStartRecord
	exe           string
	label         string
	helpersOnly   bool
	legacyHelpers bool
}

// Derive targets from Lee's database only. Verify every open profile and WSL
// registration before stopping anything, including formerly unbound installs.
func (s *Service) workbenchSessions(ctx context.Context) ([]workbenchSession, error) {
	boxes, err := s.Store.ListSandboxes()
	if err != nil {
		return nil, err
	}
	return s.inspectWorkbench(ctx, boxes)
}

func (s *Service) inspectWorkbench(ctx context.Context, boxes []*Sandbox) ([]workbenchSession, error) {
	if len(boxes) == 0 {
		return nil, ctx.Err()
	}
	if s.runtime == nil {
		return nil, errors.New("无法确认运行环境")
	}
	// A never-provisioned browser profile can shut down without Lima
	// installed. Retained VMs still participate in ownership checks.
	var regs []wsl2.Distro
	var err error
	skipGuest := make(map[string]bool)
	for _, box := range boxes {
		if box.webOnly() {
			fresh, err := s.webOnlyUnprovisioned(box)
			if err != nil {
				return nil, err
			}
			if fresh {
				skipGuest[box.ID] = true
			}
		}
	}
	if len(skipGuest) != len(boxes) {
		regs, err = s.runtime.registrations()
	}
	// Windows creates the per-user Lxss key on first registration. Only
	// its absence is benign, never a permissions or enumeration failure.
	if errors.Is(err, os.ErrNotExist) && len(regs) == 0 {
		err = nil
	}
	if err != nil {
		if usesLima && s.runtime.limaService != nil {
			return nil, fmt.Errorf("无法核实虚拟机清单：%w", err)
		}
		return nil, fmt.Errorf("无法读取 WSL 注册信息：%w", err)
	}
	running := s.runtime.runningSnapshotContext(ctx)
	var sessions []workbenchSession
	for _, box := range boxes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !exitSandboxID.MatchString(box.ID) {
			return nil, errors.New("无法确认沙箱标识")
		}
		name := exitDisplayName(box)
		desktop, err := s.desktopForExit(ctx, box)
		if err != nil {
			return nil, err
		}
		st, err := s.browserSnapshot(box.ID, false)
		if err != nil {
			return nil, err
		}
		if st.Unknown {
			return nil, fmt.Errorf("无法确认 %s 的浏览器状态，请先关闭其浏览器", name)
		}
		_, registered, err := wslRegistrationFor(regs, box)
		if err != nil {
			return nil, err
		}
		up := false
		// A live hold or an observed running guest without a verifiable
		// registration must block exit before we touch even its proxy.
		observe := registered
		if !registered && !skipGuest[box.ID] {
			held, err := s.runtime.inspectHoldSession(box)
			if err != nil {
				return nil, err
			}
			if held {
				if usesLima && s.runtime.limaService != nil {
					return nil, fmt.Errorf("%s 的虚拟机仍在运行，但无法确认登记信息", name)
				}
				return nil, fmt.Errorf("%s 的 WSL 保活进程仍在运行，但无法确认注册信息", name)
			}
			if box.webOnly() {
				return nil, fmt.Errorf("%s 的原虚拟机登记信息无法核实", name)
			}
			observe = box.Status == StatusRunning || box.Status == StatusCreating || box.Status == StatusUnknown
		}
		if observe {
			up, err = running(box.DistroName())
			if err != nil {
				return nil, err
			}
			if up {
				if !registered {
					if usesLima && s.runtime.limaService != nil {
						return nil, fmt.Errorf("%s 的虚拟机仍在运行，但无法确认登记信息", name)
					}
					return nil, fmt.Errorf("%s 的 WSL 正在运行，但无法确认注册信息", name)
				}
				if _, err = s.runtime.registeredPlacement(box); err != nil {
					return nil, fmt.Errorf("%s：%w", name, err)
				}
			}
		}
		sessions = append(sessions, workbenchSession{box: box, browser: st.Open || st.Pending || st.Closing || s.browserCloseMark(box.ID) != nil, guest: up, desktop: desktop})
	}
	return sessions, nil
}

func (s *Service) stopWorkbenchSessions(ctx context.Context) error {
	return s.stopWorkbenchSessionsWithProgress(ctx, workbenchExitProgress{})
}

func (s *Service) stopWorkbenchSessionsWithProgress(ctx context.Context, p workbenchExitProgress) error {
	// Prevent another instance from launching a client during a confirmation
	// or between the last profile check and stopping its network.
	boxes, err := s.Store.ListSandboxes()
	if err != nil {
		return err
	}
	for _, box := range boxes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !exitSandboxID.MatchString(box.ID) {
			return errors.New("无法确认沙箱标识")
		}
		unlock, e := s.acquireSandboxOpLock(box.ID, "workbench-exit", "")
		if e != nil {
			return e
		}
		defer unlock()
		current, e := s.Store.GetSandbox(box.ID)
		if e != nil {
			return e
		}
		if current.CreatedAt != box.CreatedAt {
			return errors.New("沙箱已变化，请重试")
		}
		*box = *current
	}
	p.deferred = make(map[string]string)
	if err = s.shutdownSessions(ctx, boxes, p, nil); err != nil {
		return err
	}
	p.send("正在确认关闭结果…", "Verifying that all sessions have stopped…")
	remaining, err := s.workbenchSessions(ctx)
	if err != nil {
		return err
	}
	if len(remaining) != len(boxes) {
		return errors.New("沙箱已变化，请重试")
	}
	return s.confirmSessionsStopped(ctx, remaining, p.deferred)
}

func (s *Service) shutdownSessions(ctx context.Context, boxes []*Sandbox, p workbenchExitProgress, log func(string)) error {
	sessions, err := s.inspectWorkbench(ctx, boxes)
	if err != nil {
		return err
	}
	labels := make(map[string]int)
	for _, session := range sessions {
		if session.desktop != nil {
			labels[exitDisplayName(session.box)]++
		}
	}
	for _, session := range sessions {
		if session.desktop == nil {
			continue
		}
		name := exitDisplayName(session.box)
		if labels[name] > 1 {
			name += " (" + session.box.ID + ")"
		}
		session.desktop.label = name
		p.send("正在关闭「"+name+"」的 Claude Desktop…", "Closing Claude Desktop for “"+name+"”…")
		if err := s.stopDesktopForExit(ctx, session.box, session.desktop, p); err != nil {
			return err
		}
	}
	for _, session := range sessions {
		if err := ctx.Err(); err != nil {
			return err
		}
		if session.browser {
			name := exitDisplayName(session.box)
			p.send("正在关闭「"+name+"」的浏览器…", "Closing the browser for “"+name+"”…")
			if err := s.requestBrowserShutdown(ctx, session.box.ID, p.confirmBrowser); err != nil {
				return fmt.Errorf("%s：%w", name, err)
			}
		}
	}
	for _, session := range sessions {
		if err := ctx.Err(); err != nil {
			return err
		}
		box := session.box
		name := exitDisplayName(box)
		if err := s.requireDesktopIdle(ctx, box); err != nil {
			return err
		}
		if err := s.requireBrowserIdle(ctx, box); err != nil {
			return err
		}
		latest, e := s.Store.GetSandbox(box.ID)
		if e != nil {
			return e
		}
		if latest.CreatedAt != box.CreatedAt {
			return errors.New("沙箱已变化，请重试")
		}
		if session.guest {
			p.send("正在关闭终端并停止沙箱「"+name+"」…", "Closing terminals and stopping sandbox “"+name+"”…")
		} else {
			p.send("正在清理「"+name+"」的网络连接…", "Cleaning up network connections for “"+name+"”…")
		}
		if err = s.closeSandboxTerminals(ctx, box.ID); err != nil {
			return err
		}
		pending, e := s.Store.Setting(pendingDepartureKey(box.ID))
		if e != nil {
			return e
		}
		if session.guest || pending != "" || latest.webOnly() {
			err = s.stopRuntimeLocked(ctx, latest, log, session.guest)
		} else {
			if err = s.verifySandboxTerminalsClosed(ctx, box.ID); err == nil {
				err = s.stopSandboxNetwork(box.ID)
			}
		}
		if err != nil {
			if _, late := err.(*deferredGuestDeparture); !late || p.deferred == nil {
				return fmt.Errorf("%s：%w", name, err)
			}
			p.deferred[box.ID] = box.CreatedAt
		}
		*box = *latest
	}
	return ctx.Err()
}

func (s *Service) requireBrowserIdle(ctx context.Context, box *Sandbox) error {
	if err := waitClientJob(ctx, s.Paths.BrowserDir(box.ID)); err != nil {
		return err
	}
	st, err := s.browserProcessSnapshot(box.ID)
	if err != nil {
		return err
	}
	if !st.Closed || st.Pending || st.Unknown || st.Open || st.Closing {
		return fmt.Errorf("%s 的浏览器仍未确认退出，请关闭后重试", exitDisplayName(box))
	}
	return ctx.Err()
}

func (s *Service) confirmSessionsStopped(ctx context.Context, remaining []workbenchSession, deferred map[string]string) error {
	clear := make(map[string]string)
	for _, session := range remaining {
		if session.desktop != nil {
			return s.desktopExitFailure(session.box, "已重新启动，请检查后再试。", "restarted. Check the client and retry.")
		}
		if err := s.verifySandboxTerminalsClosed(ctx, session.box.ID); err != nil {
			return err
		}
		if err := waitClientJob(ctx, s.Paths.BrowserDir(session.box.ID)); err != nil {
			return err
		}
		pending, e := s.Store.Setting(pendingDepartureKey(session.box.ID))
		if e != nil {
			return e
		}
		s.forwardMu.Lock()
		active := len(s.forwards[session.box.ID])+len(s.drainingForwards[session.box.ID]) > 0
		s.forwardMu.Unlock()
		if created, ok := deferred[session.box.ID]; ok {
			if created != session.box.CreatedAt || session.box.Status != StatusStopped || pending != "pending" {
				return errors.New("沙箱或待同步记录已变化，请重试")
			}
			clear[pendingDepartureKey(session.box.ID)] = ""
		} else if pending != "" {
			return errors.New("仍有沙箱网络待同步，请重试")
		}
		if active || session.browser || session.guest {
			return fmt.Errorf("%s 仍在运行，请检查后重试", exitDisplayName(session.box))
		}
	}
	if len(clear) != len(deferred) {
		return errors.New("沙箱已变化，请重试")
	}
	if len(clear) == 0 {
		return ctx.Err()
	}
	// No guest configuration may be changed during this final check. The
	// last member leaving needs no publication, just as in syncGuestMembers.
	release, err := s.lockGuestMembership(ctx)
	if err != nil {
		return err
	}
	defer release()
	peers, err := s.guestPeers(ctx, "")
	if errors.Is(err, errExternalGuest) {
		return errors.New(s.restartMessage(
			fmt.Sprintf("本工作区的 %d 个沙箱已停止，等待共享网络规则同步。仍有未登记的运行中 Lee WSL，请检查其他工作区后重试退出。", len(remaining)),
			fmt.Sprintf("All sandboxes in this workspace have stopped (%d). Shared network rules are pending verification. Check the running Lee WSL instances in other workspaces, then retry exit.", len(remaining))))
	}
	if err != nil {
		return err
	}
	if len(peers) != 0 {
		return errGuestMembershipChanged
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return s.Store.SetSettingsAtomic(clear)
}

func (s *Service) requireDesktopIdle(ctx context.Context, box *Sandbox) error {
	desktop, err := s.desktopForExit(ctx, box)
	if err != nil {
		return err
	}
	if desktop != nil {
		return s.desktopExitFailure(box, "仍在使用网络，已保留连接。", "is still using its network. The connection has been preserved.")
	}
	return ctx.Err()
}
