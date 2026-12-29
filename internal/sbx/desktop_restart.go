package sbx

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

// The browser receives a one-time confirmation, never a PID, profile path,
// node credential or a general-purpose force-stop switch.
type desktopRestartRequiredError struct {
	SandboxID string `json:"sandbox_id"`
	Name      string `json:"name"`
	Reason    string `json:"reason"`
	Token     string `json:"token"`
	message   string
}

func (e *desktopRestartRequiredError) Error() string { return e.message }

type desktopRestartTarget struct {
	Record                            desktopStartRecord
	Name, Created, Exe, Route, Reason string
}

type desktopRestartGrant struct {
	Target desktopRestartTarget
	Token  string
	Until  time.Time
}

func validDesktopRestartToken(v string) bool {
	if len(v) != 64 || v != strings.ToLower(v) {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

func (s *Service) desktopRestartRecord(id string) (desktopStartRecord, error) {
	var rec desktopStartRecord
	raw, e := s.Store.Setting(desktopStartKey(id))
	if e != nil || json.Unmarshal([]byte(raw), &rec) != nil || rec.Sandbox != id || rec.PID <= 0 || rec.CreatedMS <= 0 ||
		rec.Language == "" || rec.SOCKS < 1 || rec.SOCKS > 65535 {
		return desktopStartRecord{}, errDesktopInventoryChanged
	}
	return rec, nil
}

func (s *Service) restartMessage(zh, en string) string {
	if s.Prefs().Language == "en-US" {
		return en
	}
	return zh
}

func (s *Service) expiredDesktopRestart() error {
	return errors.New(s.restartMessage("重启确认已过期，或窗口、线路、沙箱设置已变化。请重新点击打开 Claude 桌面版。", "The restart confirmation expired or the client, route or sandbox settings changed. Open Claude Desktop again."))
}

func (s *Service) offerDesktopRestart(target desktopRestartTarget) error {
	token := randomHex(32)
	id := target.Record.Sandbox
	s.desktopMu.Lock()
	if s.desktopRestarts == nil {
		s.desktopRestarts = make(map[string]desktopRestartGrant)
	}
	for k, v := range s.desktopRestarts {
		if !time.Now().Before(v.Until) {
			delete(s.desktopRestarts, k)
		}
	}
	s.desktopRestarts[id] = desktopRestartGrant{target, token, time.Now().Add(2 * time.Minute)}
	s.desktopMu.Unlock()
	return &desktopRestartRequiredError{SandboxID: id, Name: target.Name, Reason: target.Reason, Token: token,
		message: s.restartMessage("此沙箱的 Claude Desktop 需要重启。请先保存工作，再从工作台确认重启，或完全退出该客户端后重新打开。", "Save your work and confirm a restart in the workbench, or fully quit this sandbox's Claude Desktop and reopen it.")}
}

func (s *Service) takeDesktopRestart(id, token string) (desktopRestartGrant, bool) {
	if !validDesktopRestartToken(token) {
		return desktopRestartGrant{}, false
	}
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	g, ok := s.desktopRestarts[id]
	if !ok || subtle.ConstantTimeCompare([]byte(g.Token), []byte(token)) != 1 {
		return desktopRestartGrant{}, false
	}
	delete(s.desktopRestarts, id)
	return g, time.Now().Before(g.Until) && g.Target.Record.Sandbox == id
}

func desktopRestartReason(rec desktopStartRecord, launch *desktopLaunchSettings) string {
	if rec.SOCKS != launch.socks || !strings.EqualFold(rec.Language, launch.lang) || rec.Timezone != launch.timezone {
		return "settings_changed"
	}
	if rec.RouteKey != "" && rec.RouteKey != launch.routeKey {
		return "route_changed"
	}
	return ""
}

// Open and confirm each make this observation under the same per-box and
// installation locks. A stored record may select a candidate, never authorize
// closing it. A changed port is compared against the OLD signed command.
func (s *Service) desktopRestartCandidate(ctx context.Context, sb *Sandbox, install *claudeinject.DesktopInstall, launch *desktopLaunchSettings, ev desktopRouteEvidence, existing *DesktopSession) (desktopRestartTarget, bool) {
	var none desktopRestartTarget
	if !install.SignedOnly() || !ev.Running || ev.Unavailable || ev.LegacyWebRTC || ev.MainPID <= 0 || ctx.Err() != nil ||
		!sameBrowserProfilePath(install.Exe, ev.observedExe) {
		return none, false
	}
	rec, e := s.desktopRestartRecord(sb.ID)
	if e != nil || ev.MainPID != rec.PID || (ev.MainStarted != 0 && ev.MainStarted != rec.CreatedMS) {
		return none, false
	}
	if existing != nil {
		s.desktopMu.Lock()
		same := s.desktops[sb.ID] == existing && existing.SandboxID == sb.ID && existing.State == DesktopStateRunning && existing.PID == rec.PID && existing.StartedMS == rec.CreatedMS
		s.desktopMu.Unlock()
		if !same {
			return none, false
		}
	}
	reason := desktopRestartReason(rec, launch)
	if ev.Conflict && rec.SOCKS == launch.socks {
		return none, false
	}
	matches, err := claudeinject.SignedDesktopLocaleMatches(s.Paths.BrowserDir(sb.ID), launch.lang)
	// A cold start cannot safely update a malformed or linked profile.
	// Leave the running instance alone if that failure is already known.
	if err != nil && !os.IsNotExist(err) {
		return none, false
	}
	if reason == "" && ev.observedRoute == launch.routeKey && ev.Outside == 0 && ev.OtherLocal == 0 {
		if err == nil && !matches {
			reason = "locale_changed"
		} else if ev.WindowState == "none" {
			reason = "background"
		}
	}
	if reason == "" || s.verifyDesktopRestartTarget(ctx, sb, install.Exe, rec.PID, rec.CreatedMS) != nil {
		return none, false
	}
	return desktopRestartTarget{rec, sb.Name, sb.CreatedAt, install.Exe, launch.routeKey, reason}, true
}

// No stop until the current signed installation and the replacement route
// have passed the normal cold-start preflight. Recheck after waiting for I/O.
func (s *Service) applyDesktopRestart(ctx context.Context, sb *Sandbox, p Ports, install *claudeinject.DesktopInstall, launch *desktopLaunchSettings, g desktopRestartGrant, log func(string)) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	release, e := install.HoldOfficialFiles()
	if e != nil {
		return e
	}
	defer release()
	existing := s.activeDesktop(sb.ID)
	ev := s.watchDesktopRoute(ctx, sb, "", 0)
	target, ok := s.desktopRestartCandidate(ctx, sb, install, launch, ev, existing)
	if !ok || target != g.Target || !time.Now().Before(g.Until) {
		return s.expiredDesktopRestart()
	}
	if err := s.confirmDesktopRoute(ctx, sb, p, target.Route); err != nil {
		return s.desktopRouteError(err)
	}
	if existing != nil {
		s.desktopMu.Lock()
		if existing.State != DesktopStateRunning || s.desktops[sb.ID] != existing {
			s.desktopMu.Unlock()
			return s.expiredDesktopRestart()
		}
		existing.State = DesktopStateStopping
		s.desktopMu.Unlock()
	}
	if log != nil {
		log(s.restartMessage("正在关闭此沙箱的 Claude 桌面版，保留登录资料…", "Closing this sandbox's previous Claude Desktop session and keeping the profile…"))
	}
	rec := target.Record
	stopCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if err := s.stopConfirmedDesktop(stopCtx, sb, target.Exe, rec.PID, rec.CreatedMS, log); err != nil {
		if existing != nil {
			s.desktopMu.Lock()
			if existing.State == DesktopStateStopping && s.desktops[sb.ID] == existing {
				existing.State = DesktopStateRunning
			}
			s.desktopMu.Unlock()
		}
		return err
	}
	if existing != nil {
		select {
		case <-existing.done:
		case <-stopCtx.Done():
			return stopCtx.Err()
		}
	}
	// Do not launch against a replacement process, a different installation
	// or a stale port allocation even if the old process has exited.
	after := s.watchDesktopRoute(ctx, sb, "", 0)
	if after.Running || after.Unavailable {
		return s.desktopRouteError(errDesktopOwnerActive)
	}
	if err := s.desktopLaunchOwner(sb.ID, install.Exe, after, liveDesktopStartMS); err != nil {
		return s.desktopRouteError(err)
	}
	if err := s.confirmDesktopRoute(ctx, sb, p, target.Route); err != nil {
		return s.desktopRouteError(err)
	}
	if log != nil {
		log(s.restartMessage("旧进程已退出，正在按本沙箱的语言、时区和代理重新打开…", "The previous instance exited. Applying this sandbox's language, time zone and proxy…"))
	}
	return nil
}

func (s *Service) RestartClaudeDesktop(ctx context.Context, id, token string, log func(string)) error {
	grant, ok := s.takeDesktopRestart(id, token)
	if !ok || runtime.GOOS != "windows" {
		return s.expiredDesktopRestart()
	}
	_, err := s.openClaudeDesktop(ctx, id, &grant, log)
	return err
}
