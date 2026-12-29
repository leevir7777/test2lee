package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var errBrowserSettingsChanged = errors.New("浏览器启动期间沙箱设置或代理已变化，请确认设置后重新打开")
var errBrowserExtensionUpdate = errors.New("此沙箱的浏览器扩展需要更新。已保留原窗口，请保存工作并关闭此沙箱的全部浏览器窗口，再从 Lee Sandbox 打开以更新隔离状态和书签栏")

// A missing or unreadable stamp is not evidence of an earlier build. Leave
// ambiguous cases to the original post-probe checks. Computing the embedded
// digest with an empty destination never rewrites the live profile.
func (s *Service) runningBrowserNeedsExtensionUpdate(sb *Sandbox, p Ports, dir string) bool {
	_, _, ok := s.staleBrowserIdentity(sb, p, dir)
	return ok
}

func (s *Service) staleBrowserIdentity(sb *Sandbox, p Ports, dir string) (browserLocaleRequest, string, bool) {
	if runtime.GOOS != "windows" || p.Debug <= 0 || p.Debug > 65535 {
		return browserLocaleRequest{}, "", false
	}
	pid, started := browserRecord(dir)
	if pid <= 0 || started <= 0 {
		return browserLocaleRequest{}, "", false
	}
	raw, err := os.ReadFile(filepath.Join(dir, extensionStampFile))
	if err != nil {
		return browserLocaleRequest{}, "", false
	}
	stamp := strings.TrimSpace(string(raw))
	if len(stamp) != 2*sha256.Size || stamp != strings.ToLower(stamp) {
		return browserLocaleRequest{}, "", false
	}
	if _, err := hex.DecodeString(stamp); err != nil {
		return browserLocaleRequest{}, "", false
	}
	current, err := processBrowserExtensions("")
	if err != nil || stamp == current || !browserLocaleReady(dir, pid, p.Debug) {
		return browserLocaleRequest{}, "", false
	}
	engine, err := s.selectedEngine(sb)
	if err != nil || engine == nil || checkBrowserLaunchEngine(engine) != nil {
		return browserLocaleRequest{}, "", false
	}
	req := browserLocaleRequest{
		PID: pid, Created: processCreationMS(pid), Debug: p.Debug, Exe: engine.Exe,
		Want: expectedBrowserLaunch(sb, browserProfileDir(s.Paths, sb.ID), p),
	}
	return req, stamp, req.Created/1000 == started && req.verify() == nil && req.ownsPipe()
}

// Recheck after the network probe. A positive answer from a previous proxy
// cannot authorize another listener that has reused the same port.
func (s *Service) confirmBrowserRoute(ctx context.Context, sb *Sandbox, ports Ports, before liveExitRoute) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	current, ok := s.liveRoute(ctx, sb)
	if !ok || current != before || current.Status != StatusRunning || current.Proxy.Socks != ports.BrowserSocks {
		return errBrowserSettingsChanged
	}
	fresh, err := s.Store.GetSandbox(sb.ID)
	if err != nil || fresh.Mode != sb.Mode || fresh.FingerprintSeed != sb.FingerprintSeed || fresh.Locale != sb.Locale || fresh.Timezone != sb.Timezone ||
		fresh.ProxyConfigJSON != sb.ProxyConfigJSON || fresh.BypassRulesJSON != sb.BypassRulesJSON {
		return errBrowserSettingsChanged
	}
	return s.verifyLaunchRoute(sb, ports)
}

// Never save the whole pre-probe sandbox. A settings edit, login update or
// line selection can finish while the browser is being prepared.
func (st *Store) saveLaunchProfile(ctx context.Context, sb *Sandbox, route liveExitRoute) error {
	if err := st.beginStateWrite(); err != nil {
		return err
	}
	defer st.endStateWrite()
	result, err := st.db.ExecContext(ctx, `UPDATE sandboxes SET browser_profile_json=?,updated_at=?
WHERE id=? AND created_at=? AND status=? AND custom_egress_id=? AND proxy_config_json=?
AND fingerprint_seed=? AND locale=? AND timezone=?
AND COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key=?),0)=?
AND COALESCE((SELECT value FROM settings WHERE key=?),'')=?`,
		sb.BrowserProfileJSON, now(), sb.ID, sb.CreatedAt, StatusRunning, sb.CustomEgressID, sb.ProxyConfigJSON,
		sb.FingerprintSeed, sb.Locale, sb.Timezone, lineRevKey(sb.ID), route.Revision, kernelSettingKey(sb.ID), route.Kernel)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errBrowserSettingsChanged
	}
	return nil
}

// Reuse the original private session without navigating existing pages.
// Only a user-initiated request can replace the ordinary startup pages.
// Never accept an arbitrary URL or offer account sync with the host profile.
type googleAccountIntent struct{}

const googleAccountPage = "https://accounts.google.com/"

func accountStartPages(ctx context.Context, args []string) []string {
	if ctx.Value(googleAccountIntent{}) != true {
		return args
	}
	out := make([]string, 0, len(args)+1)
	for _, arg := range args {
		if !containsString(LaunchURLs, arg) {
			out = append(out, arg)
		}
	}
	return append(out, googleAccountPage)
}

func (r browserLocaleRequest) openBlankWindow(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.verify(); err != nil {
		return err
	}
	c := r.control()
	if c == nil || !c.ready.Load() {
		return errors.New("无法连接当前沙箱浏览器，已保留原窗口")
	}
	session := c.session
	if !r.ownsPipe() || ctx.Err() != nil {
		return errBrowserSettingsChanged
	}
	var target struct{ TargetID string }
	raw := session.send("Target.createTarget", map[string]any{"url": "about:blank", "newWindow": true})
	if json.Unmarshal(raw, &target) != nil || target.TargetID == "" {
		return errors.New("当前浏览器未确认创建新窗口，已保留原窗口")
	}
	var window struct{ WindowID int }
	raw = session.send("Browser.getWindowForTarget", map[string]any{"targetId": target.TargetID})
	if json.Unmarshal(raw, &window) != nil || window.WindowID == 0 || !r.ownsPipe() {
		return errors.New("无法确认新窗口属于当前沙箱，已保留原窗口")
	}
	revealBrowserInstance(r)
	if ctx.Value(googleAccountIntent{}) == true {
		id, err := session.prepareBlankPage(target.TargetID)
		if err != nil {
			return err
		}
		if ctx.Err() != nil || !r.ownsPipe() || r.verify() != nil {
			return errBrowserSettingsChanged
		}
		wait, err := session.enqueue(id, "Page.navigate", map[string]any{"url": googleAccountPage})
		if err != nil {
			return errors.New("未能在当前沙箱打开 Google 账号网页")
		}
		go wait()
	}
	return nil
}
