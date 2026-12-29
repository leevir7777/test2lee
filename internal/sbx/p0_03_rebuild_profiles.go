package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The profile, downloads, uploads and Desktop data share a directory with
// generated proxy and browser state. They belong to the sandbox, not a WSL
// generation. Never put their parent on the rebuild deletion list.
func (s *Service) rebuildGuestDirs(id string, dirs []string) []string {
	var guest []string
	for _, dir := range dirs {
		if dir == s.Paths.RuntimeDir(id) || dir == filepath.Join(s.Paths.SSHAccessDir(), id) {
			guest = append(guest, dir)
		}
	}
	return guest
}

func (s *Service) cleanupRebuildCandidate(sb *Sandbox) error {
	release, err := s.lockGuestMembership(context.Background())
	if err != nil {
		return err
	}
	defer release()
	if err := StopProxyAt(s.Paths.BrowserDir(sb.ID)); err != nil {
		return err
	}
	res := s.removeWSLGeneration(sb)
	if res.QueryError != nil || res.DeleteError != nil {
		return errors.Join(res.QueryError, res.DeleteError)
	}
	if res.GoneUnconfirmed {
		return errors.New("未确认候选 WSL 已退出")
	}
	return s.reconcileGuestDeparture(sb.ID, false)
}

// Runtime-only removal and retrying a failed automatic restore both keep
// the sandbox's profiles. Full sandbox deletion deliberately does not use
// this helper.
func (s *Service) removeWSLGeneration(sb *Sandbox) DeleteRuntimeResult {
	res := s.runtime.DeleteRuntimeEx(sb, false, true)
	if res.QueryError != nil || res.DeleteError != nil || res.GoneUnconfirmed {
		return res
	}
	remove := s.runtime.removeAllFn
	if remove == nil {
		remove = os.RemoveAll
	}
	var failures []error
	for _, dir := range s.rebuildGuestDirs(sb.ID, res.Dirs) {
		if err := remove(dir); err != nil {
			failures = append(failures, err)
		}
	}
	res.DeleteError = errors.Join(failures...)
	return res
}

func (s *Service) checkRebuildProfilePaths(id string) error {
	if !desktopProfileSafe(s.Paths, id) {
		return errors.New("重建前无法确认客户端资料目录归属")
	}
	profile := browserProfileDir(s.Paths, id)
	for _, dir := range []string{profile, filepath.Join(profile, "Default")} {
		if link, err := isReparsePoint(dir); err != nil || link {
			return errors.New("重建前浏览器资料目录不可核实，已取消操作")
		}
		if fi, err := os.Lstat(dir); !os.IsNotExist(err) && (err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0) {
			return errors.New("重建前浏览器资料目录无效，已取消操作")
		}
	}
	return nil
}

// The sandbox operation lock excludes Desktop starts. Keep the same profile
// lock used by browser open, import and reset until compensation has finished.
func (s *Service) lockRebuildProfiles(ctx context.Context, id string) (func(), error) {
	if err := s.checkRebuildProfilePaths(id); err != nil {
		return nil, err
	}
	unlock, err := acquireBrowserProfileLock(s.Paths.BrowserDir(id), "rebuild", "")
	if err != nil {
		return nil, err
	}
	release := func() { _ = unlock() }
	if err := s.guardDesktopDelete(ctx, id); err != nil {
		release()
		return nil, fmt.Errorf("无法替换或卸载 WSL，请先确认客户端已退出：%w", err)
	}
	st, err := s.BrowserStatusFor(id)
	if err != nil || !st.Closed || st.Open || st.Unknown || st.Pending || st.Closing {
		release()
		if s.Prefs().Language == "en-US" {
			return nil, errors.New("Save your work and close all browser windows for this sandbox before replacing or removing WSL")
		}
		return nil, errors.New("请保存工作并关闭此沙箱的所有浏览器窗口，再重建或卸载 WSL")
	}
	return release, nil
}

// Reset only generated files. Pending/unknown proxy PID records must never
// be erased as residue. StopProxyAt already verified and removed owned PIDs.
func (s *Service) resetRebuildBrowserRuntime(id string) error {
	if err := s.checkRebuildProfilePaths(id); err != nil {
		return err
	}
	dir := s.Paths.BrowserDir(id)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var discard []string
	for _, ent := range entries {
		name := strings.ToLower(ent.Name())
		generatedDir := false
		switch name {
		case "host-singbox.pid", "host-clash.pid":
			return ErrProxyIdentityUnknown
		case browserPIDFile, browserStateFile, browserLocaleFile, "fingerprint.json", "browser.log", "host-clash.yaml", "host-clash.log", "host-singbox.json", "host-singbox.log":
		case "bypass", "fingerprint-guard-extension", "claude-session-login-extension":
			generatedDir = true
		default:
			if !strings.HasPrefix(name, "host-xray-") {
				continue
			}
			if strings.HasSuffix(name, ".pid") {
				return ErrProxyIdentityUnknown
			}
			ext := filepath.Ext(name)
			if ext != ".json" && ext != ".log" {
				continue
			}
			if _, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(name, "host-xray-"), ext), 10, 32); err != nil {
				continue
			}
		}
		if link, err := isReparsePoint(filepath.Join(dir, ent.Name())); err != nil || link || ent.Type()&os.ModeSymlink != 0 || ent.IsDir() != generatedDir {
			return errors.New("重建时临时配置路径异常，未清理浏览器资料")
		}
		discard = append(discard, ent.Name())
	}
	for _, name := range discard {
		if err := root.RemoveAll(name); err != nil {
			return fmt.Errorf("重建清理临时代理配置失败：%w", err)
		}
	}
	return nil
}
