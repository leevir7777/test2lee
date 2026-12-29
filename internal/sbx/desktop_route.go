package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

var errDesktopRouteChanged = errors.New("检查期间沙箱的代理进程、线路或设置已变化。请确认当前线路后重新打开 Claude Desktop。")
var errDesktopPriorRoute = errors.New("该客户端启动后，代理进程或线路已更改。请保存工作并完全退出此沙箱的 Claude Desktop 后重新打开。")
var errDesktopProfile = errors.New("无法确认 Claude Desktop 资料目录属于当前沙箱，已取消操作。")
var errDesktopInventoryChanged = errors.New("检查期间无法确认同一份 Claude Desktop 安装。请等待更新完成后重试。")
var errDesktopOwnerActive = errors.New("此沙箱先前启动的 Claude Desktop 仍在运行。请保存工作并完全退出该客户端后重试。")

func (s *Service) desktopRouteError(err error) error {
	if s.Prefs().Language == "en-US" {
		switch err {
		case errDesktopRouteChanged:
			return errors.New("The sandbox settings or proxy changed during the check. Verify the selected route and reopen Claude Desktop.")
		case errDesktopPriorRoute:
			return errors.New("The proxy process or route changed after launch. Save your work, quit this Claude Desktop instance and reopen it.")
		case errDesktopProfile:
			return errors.New("Could not confirm this sandbox owns the Claude Desktop profile.")
		case errDesktopInventoryChanged:
			return errors.New("Could not confirm the same Claude Desktop installation. Wait for any update to finish and try again.")
		case errDesktopOwnerActive:
			return errors.New("A previous Claude Desktop instance for this sandbox is still running. Save your work, quit that instance and try again.")
		}
	}
	return err
}

// Check each existing directory before reading the UI preference or starting
// Electron. A junction at the sandbox or managed folder can otherwise turn
// a syntactically correct --user-data-dir into a different sandbox's profile.
func desktopProfileSafe(paths Paths, id string) bool {
	if !filepath.IsAbs(paths.Local) || !filepath.IsLocal(id) || id == "." || filepath.Base(id) != id || strings.ContainsAny(id, "/\\:") || strings.TrimRight(id, " .") != id {
		return false
	}
	sandbox := paths.BrowserDir(id)
	dir := claudeinject.DefaultManagedDir(sandbox)
	profile := filepath.Join(dir, "user-data")
	for _, part := range []string{paths.BrowsersDir(), sandbox, dir, profile, filepath.Join(profile, "local"), filepath.Join(profile, "roaming")} {
		reparse, err := isReparsePoint(part)
		if reparse || err != nil && !os.IsNotExist(err) {
			return false
		}
		info, err := os.Lstat(part)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

// Xray can restart independently of the controller. Match confirmClashOutbound
// for the Mihomo pool and verifySingboxRuntime for the single active outbound.
func (s *Service) desktopRelayInstance(sb *Sandbox, kernel string, node *Egress) (trafficInstance, bool) {
	if node == nil || !isVLESSLink(node.NodeLink) {
		return trafficInstance{}, true
	}
	pool := []*Egress{node}
	switch kernel {
	case KernelClash:
		var err error
		pool, err = s.poolEgresses(sb)
		if err != nil {
			return trafficInstance{}, false
		}
	case KernelSingbox:
		// WriteProxyConfig launches only the selected VLESS node at #1.
	default:
		return trafficInstance{}, false
	}
	index := 0
	for _, eg := range pool {
		if isVLESSLink(eg.NodeLink) {
			index++
		}
		if eg.ID != node.ID {
			continue
		}
		if index == 0 || eg.NodeLink != node.NodeLink {
			return trafficInstance{}, false
		}
		rec, err := readProxyPIDRecord(filepath.Join(s.Paths.BrowserDir(sb.ID), fmt.Sprintf("host-xray-%d.pid", index)))
		if err != nil || rec == nil || rec.SandboxID != sb.ID || rec.Generation != proxyGeneration(sb) || rec.Role != proxyRoleXray || rec.PID <= 0 {
			return trafficInstance{}, false
		}
		started := rec.ProcessCreatedAtMS
		if started <= 0 {
			started = processCreationMS(rec.PID)
		}
		return trafficInstance{PID: rec.PID, StartedMS: started}, started > 0
	}
	return trafficInstance{}, false
}

// This opaque comparison key binds the proof to the selected route. It
// does not grant ownership: verifyLaunchRoute must still authenticate the
// live listener and its outbound. No URI, credentials or paths are saved.
func (s *Service) desktopRouteKey(ctx context.Context, sb *Sandbox, p Ports) (string, bool) {
	if sb == nil || sb.Status != StatusRunning || p.BrowserSocks <= 0 || p.ClashAPI <= 0 || !desktopProfileSafe(s.Paths, sb.ID) {
		return "", false
	}
	route, ok := s.liveRoute(ctx, sb)
	if !ok || route.Revision < 0 || route.Proxy.Socks != p.BrowserSocks || route.Proxy.Process.PID <= 0 || route.Proxy.Process.StartedMS <= 0 {
		return "", false
	}
	live, err := s.Paths.LookupPorts(sb.ID)
	if err != nil || live.BrowserSocks != p.BrowserSocks || live.ClashAPI != p.ClashAPI || live.VMSocks != p.VMSocks {
		return "", false
	}
	fresh, err := s.Store.GetSandbox(sb.ID)
	if err != nil || fresh.CreatedAt != sb.CreatedAt || fresh.Status != sb.Status || fresh.CustomEgressID != sb.CustomEgressID ||
		fresh.Locale != sb.Locale || fresh.Timezone != sb.Timezone || fresh.ProxyConfigJSON != sb.ProxyConfigJSON || fresh.BypassRulesJSON != sb.BypassRulesJSON {
		return "", false
	}
	var node *Egress
	if sb.CustomEgressID != "" {
		node, err = s.Store.GetEgress(sb.CustomEgressID)
		if err != nil || node == nil {
			return "", false
		}
	}
	relay, ok := s.desktopRelayInstance(sb, route.Proxy.ActualKernel, node)
	if !ok || ctx.Err() != nil {
		return "", false
	}
	var link, config string
	if node != nil {
		link, config = node.NodeLink, node.ProxyConfigJSON
	}
	data, err := json.Marshal([]any{route, p.ClashAPI, p.VMSocks, relay, sb.Locale, sb.Timezone, sb.BypassRulesJSON, sb.ProxyConfigJSON, link, config})
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), true
}

func (s *Service) sameDesktopRoute(ctx context.Context, sb *Sandbox, p Ports, before string) bool {
	current, ok := s.desktopRouteKey(ctx, sb, p)
	return ok && current == before
}

func (s *Service) confirmDesktopRoute(ctx context.Context, sb *Sandbox, p Ports, before string) error {
	if !s.sameDesktopRoute(ctx, sb, p, before) {
		return errDesktopRouteChanged
	}
	if err := s.verifyLaunchRoute(sb, p); err != nil {
		return err
	}
	// The controller request can itself overlap a restart or line edit.
	if !s.sameDesktopRoute(ctx, sb, p, before) {
		return errDesktopRouteChanged
	}
	return nil
}
