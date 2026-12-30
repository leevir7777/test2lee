package sbx

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

func desktopWindowState(pid int, started int64) string {
	if !processAlive(pid) || started > 0 && processCreationMS(pid) != started {
		return "exited"
	}
	if started <= 0 {
		return "unknown"
	}
	switch macDesktopWindow(pid, 0) {
	case 1:
		return "visible"
	case 2:
		return "hidden"
	default:
		return "unknown"
	}
}

func (s *Service) restoreDesktopWindow(sb *Sandbox, ev desktopRouteEvidence) bool {
	if !ev.Running || ev.MainPID <= 0 || ev.MainStarted <= 0 || desktopLaunchCheck(ev, sb) != nil {
		return false
	}
	if limaARMGuest {
		return s.restoreArmSession(sb.ID, ev, func(sess *DesktopSession) bool {
			return s.macSessionOwnerLocked(sb.ID, sess)
		}, func(pid int) bool {
			return processCreationMS(pid) == ev.MainStarted && macDesktopWindow(pid, 1) == 1
		})
	}
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	sess := s.desktops[sb.ID]
	if sess == nil || sess.State != DesktopStateRunning || sess.PID != ev.MainPID || sess.StartedMS != ev.MainStarted ||
		sess.relay == nil || sess.relay.ctx.Err() != nil || !s.desktopProcessOwnsLocked(sess) {
		return false
	}
	return macDesktopWindow(sess.PID, 1) == 1
}

// A cancelled relay still belongs to its original session until exit.
// Require the precise endpoint on ARM even while closing a disconnected app.
func (s *Service) macSessionOwnerLocked(id string, sess *DesktopSession) bool {
	if !limaARMGuest {
		return s.desktopProcessOwnsLocked(sess)
	}
	return sess != nil && sess.SandboxID == id && sess.cmd != nil && sess.cmd.Process != nil &&
		sess.cmd.Process.Pid == sess.PID && processAlive(sess.PID) && sess.relay != nil && sess.relay.listener != nil &&
		ownsMacDesktopRelay(sess.PID, sess.StartedMS, sess.Profile, sess.image, sess.relay.endpoint())
}

func (s *Service) collectWindows(ctx context.Context, sb *Sandbox) ([]clientWindow, error) {
	rows := s.macBrowserWindows(ctx, sb)
	rows = append(rows, s.limaTerminalWindows(sb)...)
	target, e := s.desktopForExit(ctx, sb)
	if e != nil {
		return rows, e
	}
	if target != nil {
		r := target.rec
		rows = append(rows, clientWindow{id: clientWindowID{box: sb.ID, created: sb.CreatedAt, kind: "desktop", pid: r.PID, born: r.CreatedMS}, State: desktopWindowState(r.PID, r.CreatedMS)})
	}
	return rows, nil
}

func (s *Service) controlWindow(ctx context.Context, id clientWindowID, closing bool, log func(string)) error {
	if id.kind == "browser" {
		return s.controlMacBrowserWindow(ctx, id, closing)
	}
	if id.kind == "terminal" {
		return s.controlLimaTerminal(ctx, id, closing)
	}
	if id.kind != "desktop" {
		return errClientWindowChanged
	}
	unlock, e := s.acquireSandboxOpLock(id.box, "client-window", "")
	if e != nil {
		return e
	}
	defer unlock()
	sb, e := s.Store.GetSandbox(id.box)
	if e != nil || sb == nil || sb.ID != id.box || sb.CreatedAt != id.created || id.born <= 0 || processCreationMS(id.pid) != id.born {
		return errClientWindowChanged
	}
	target, e := s.desktopForExit(ctx, sb)
	if e != nil {
		return e
	}
	if target == nil || target.rec.PID != id.pid || target.rec.CreatedMS != id.born {
		return errClientWindowChanged
	}
	if !closing {
		officialProxy, err := s.macLaunchUsesOfficialProxy(sb)
		if err != nil {
			return err
		}
		if limaARMGuest && !s.macDesktopSessionMatches(sb.ID, s.activeDesktop(sb.ID), officialProxy) {
			return errClientWindowChanged
		}
		ev := s.watchDesktopRoute(ctx, sb, "", 0)
		if e = desktopLaunchCheck(ev, sb); e != nil {
			return e
		}
		if ev.MainPID != id.pid || ev.MainStarted != id.born || !s.restoreDesktopWindow(sb, ev) {
			return errClientWindowChanged
		}
		return nil
	}
	confirm, _ := ctx.Value(stopConfirmationKey{}).(func(string) bool)
	return s.stopDesktopForExit(ctx, sb, target, workbenchExitProgress{confirmForce: confirm, report: log, english: s.Prefs().Language == "en-US"})
}

func (s *Service) desktopForExit(ctx context.Context, sb *Sandbox) (*workbenchDesktop, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if s.Store == nil || sb == nil {
		return nil, ErrWorkbenchDesktopUnverified
	}
	s.desktopMu.Lock()
	sess := s.desktops[sb.ID]
	if sess != nil && desktopStateActive(sess.State) {
		defer s.desktopMu.Unlock()
		if sess.relay == nil || !s.macSessionOwnerLocked(sb.ID, sess) {
			return nil, ErrWorkbenchDesktopUnverified
		}
		r := desktopStartRecord{Sandbox: sb.ID, PID: sess.PID, CreatedMS: sess.StartedMS}
		return &workbenchDesktop{rec: r, exe: sess.processImage(), label: exitDisplayName(sb)}, nil
	}
	s.desktopMu.Unlock()
	// A prior workbench may have crashed. A record alone can veto access
	// but must never grant permission to kill or adopt a process.
	raw, e := s.Store.Setting(desktopStartKey(sb.ID))
	if e != nil {
		return nil, ErrWorkbenchDesktopUnverified
	}
	if raw != "" {
		r, e := s.desktopRestartRecord(sb.ID)
		if e != nil {
			return nil, ErrWorkbenchDesktopUnverified
		}
		if processAlive(r.PID) {
			epoch := processCreationMS(r.PID)
			if epoch == 0 || epoch == r.CreatedMS {
				return nil, s.desktopRouteError(errDesktopOwnerActive)
			}
		}
	}
	return nil, nil
}

func (s *Service) guardDesktopDelete(ctx context.Context, id string) error {
	if !desktopProfileSafe(s.Paths, id) {
		return errDesktopProfile
	}
	box, e := s.Store.GetSandbox(id)
	if e != nil {
		return e
	}
	return s.requireDesktopIdle(ctx, box)
}

func (s *Service) stopDesktopForExit(ctx context.Context, sb *Sandbox, target *workbenchDesktop, p workbenchExitProgress) error {
	if target == nil {
		return ctx.Err()
	}
	if target.rec.Sandbox != sb.ID {
		return ErrWorkbenchDesktopUnverified
	}
	return s.closeMacDesktop(ctx, sb.ID, target, p)
}

func (s *Service) closeMacDesktop(ctx context.Context, id string, target *workbenchDesktop, p workbenchExitProgress) (result error) {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.desktopMu.Lock()
	sess := s.desktops[id]
	if sess == nil || !desktopStateActive(sess.State) {
		s.desktopMu.Unlock()
		return nil
	}
	if !s.macSessionOwnerLocked(id, sess) || sess.relay == nil || target != nil &&
		(target.rec.Sandbox != id || target.rec.PID != sess.PID || target.rec.CreatedMS != sess.StartedMS || target.exe != sess.image) {
		s.desktopMu.Unlock()
		return ErrWorkbenchDesktopUnverified
	}
	var operation *armDesktopClose
	if limaARMGuest {
		var first bool
		operation, first = beginArmDesktopClose(sess)
		if !first {
			s.desktopMu.Unlock()
			return operation.wait(ctx)
		}
	}
	previous := sess.State
	sess.State = DesktopStateStopping
	proc, done, pid := sess.cmd.Process, sess.done, sess.PID
	s.desktopMu.Unlock()
	defer func() {
		s.desktopMu.Lock()
		if operation != nil {
			operation.finish(sess, previous, result)
		} else if s.desktops[id] == sess && sess.State == DesktopStateStopping {
			sess.State = DesktopStateRunning
		}
		s.desktopMu.Unlock()
	}()
	p.send("正在关闭 Claude Desktop…", "Closing Claude Desktop…")
	if macDesktopWindow(pid, 2) != 1 {
		// Signal only the process we started, never the bundle or a name.
		_ = proc.Signal(syscall.SIGTERM)
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(7 * time.Second):
	}
	if p.confirmForce == nil {
		return ErrWorkbenchDesktopUnverified
	}
	if !p.confirmForce(s.restartMessage("此沙箱的 Claude Desktop 仍在运行。强制退出可能丢失未保存的工作，是否继续？", "Claude Desktop is still running in this sandbox. Force quit and risk losing unsaved work?")) {
		return ErrWorkbenchExitCancelled
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.desktopMu.Lock()
	own := s.desktops[id] == sess && sess.State == DesktopStateStopping && s.macSessionOwnerLocked(id, sess)
	s.desktopMu.Unlock()
	if !own {
		select {
		case <-done:
			return nil
		default:
			return ErrWorkbenchDesktopUnverified
		}
	}
	if e := proc.Kill(); e != nil && !errors.Is(e, os.ErrProcessDone) {
		return ErrWorkbenchDesktopUnverified
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(4 * time.Second):
		return ErrWorkbenchDesktopUnverified
	}
}
