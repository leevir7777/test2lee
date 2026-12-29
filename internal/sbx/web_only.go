package sbx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

const usesArmLima = usesLima && runtime.GOARCH == "arm64"

// Only a new browser-only row or a fresh Apple Silicon full sandbox gets
// this single-use entitlement. A missing disk alone is never sufficient.
const firstLimaPrefix = "sandbox.first-lima."

// Several lifecycle operations resolve a name before they take the
// cross-process lock. Reject a concurrent mode change before touching
// either the retained guest or the browser profile.
func (s *Service) modeAfterLock(sb *Sandbox, guestRequired bool) (*Sandbox, error) {
	if usesLima {
		cur, err := s.Store.GetSandbox(sb.ID)
		if err != nil {
			return nil, err
		}
		if cur.CreatedAt != sb.CreatedAt || cur.Mode != sb.Mode {
			return nil, fmt.Errorf("%w: 沙箱模式已变化，请刷新后重试", ErrInvalid)
		}
		sb = cur
	}
	if guestRequired && sb.webOnly() {
		return nil, errFullSandboxRequired
	}
	return sb, nil
}

// Never stop a live process on the user's behalf while changing modes.
// A cached "stopped" row alone cannot rule out a detached proxy.
func (s *Service) requireIdleBrowserNetwork(sb *Sandbox) error {
	dir := s.Paths.BrowserDir(sb.ID)
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if !strings.HasPrefix(name, "host-") || !strings.HasSuffix(name, ".pid") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return ErrProxyIdentityUnknown
		}
		rec, err := readProxyPIDRecord(path)
		if err != nil || rec == nil {
			return ErrProxyIdentityUnknown
		}
		if state, _ := classifyProxyPIDBasic(rec, path); state != proxyStateExited {
			return errors.New("请先确认沙箱代理已停止，再切换模式")
		}
	}
	p, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	if !idleEditPorts(p) || p.SSH < 1024 || p.SSH > 65535 {
		return errors.New("沙箱网络端口仍被占用或无法核实，未切换模式")
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.SSH})
	if err != nil {
		return errors.New("沙箱 SSH 端口仍被占用，未切换模式")
	}
	return l.Close()
}

func (s *Service) checkBrowserModeSwitch(ctx context.Context, sb *Sandbox) error {
	if !usesLima || s.runtime == nil || s.runtime.limaService != s || sb.Status != StatusStopped {
		return fmt.Errorf("%w: 请先停止沙箱，再切换模式", ErrInvalid)
	}
	if err := s.requireIdleTasks(sb.ID); err != nil {
		return err
	}
	if err := s.requireBrowserIdle(ctx, sb); err != nil {
		return err
	}
	if err := s.guardDesktopDelete(ctx, sb.ID); err != nil {
		return err
	}
	if err := s.confirmSessionsStopped(ctx, []workbenchSession{{box: sb}}, nil); err != nil {
		return err
	}
	active := false
	s.mcpSessions.live.Range(func(_, value any) bool {
		active = value.(*mcpLocalSession).id == sb.ID
		return !active
	})
	if active {
		return errors.New("沙箱仍有活动的 MCP 会话，请稍后再试")
	}
	if err := s.requireIdleBrowserNetwork(sb); err != nil {
		return err
	}
	if initial, err := s.firstLimaPending(sb); err != nil || initial {
		return err
	}
	if state, err := s.runtime.limaState(sb); err != nil || state != RuntimeInstalled {
		return errors.New("无法确认原虚拟机归属，未切换模式")
	}
	live, err := limaTarget(ctx, sb)
	if err != nil {
		return fmt.Errorf("未确认虚拟机状态，未切换模式：%w", err)
	}
	if running, found := live[sb.DistroName()]; !found || running {
		return errors.New("未确认原虚拟机已停止，未切换模式")
	}
	return nil
}

func (s *Service) webOnlyUnprovisioned(sb *Sandbox) (bool, error) {
	if !usesLima || !sb.webOnly() {
		return false, nil
	}
	return s.firstLimaPending(sb)
}

func (s *Service) firstLimaMarker(sb *Sandbox) (bool, error) {
	if s == nil || s.Store == nil || sb == nil || !loginIdentifier.MatchString(sb.ID) || sb.CreatedAt == "" {
		return false, ErrInvalid
	}
	v, err := s.Store.Setting(firstLimaPrefix + sb.ID)
	if err != nil || v == "" {
		return false, err
	}
	if v != proxyGeneration(sb) {
		return false, errors.New("沙箱首次创建记录与当前身份不符，请检查虚拟机")
	}
	return true, nil
}

func (s *Service) firstLimaPending(sb *Sandbox) (bool, error) {
	ok, err := s.firstLimaMarker(sb)
	if err != nil || !ok {
		return false, err
	}
	if s.runtime == nil || s.runtime.limaService != s {
		return false, errors.New("无法确认虚拟机归属")
	}
	vacant, err := wsl2.LimaInstanceVacant(sb.DistroName())
	if err != nil {
		return false, err
	}
	if _, err := os.Lstat(s.runtime.limaLeasePath(sb)); !os.IsNotExist(err) || !vacant {
		return false, errors.New("发现已有虚拟机或归属记录，已保留原数据")
	}
	return true, nil
}

func (s *Service) provisionFirstLima(ctx context.Context, sb *Sandbox, log func(string)) error {
	if !usesLima || sb == nil || sb.Mode != ModeSandbox {
		return ErrInvalid
	}
	var ports Ports
	create := func() error {
		if err := verifyLimaVacant(ctx, sb.DistroName()); err != nil {
			return err
		}
		var err error
		ports, err = s.Paths.EnsurePorts(sb.ID)
		if err != nil {
			return err
		}
		return s.runtime.Create(ctx, sb, ports, writer(log))
	}
	provision := s.createVacantLima
	if usesArmLima {
		provision = s.createInitialLima
	}
	if err := provision(sb, create); err != nil {
		return err
	}
	return s.touchSandboxLeases(sb.ID, "", ports, LeaseActive)
}

// The marker survives a failed create. Never consume it until the new
// instance's identity is verified against the lease. On interruption
// ensureRuntimeForStart can finish this step for an installed, owned VM.
func (s *Service) createInitialLima(sb *Sandbox, create func() error) error {
	if sb == nil || sb.Mode != ModeSandbox {
		return ErrInvalid
	}
	if _, err := limaDir(sb); err != nil {
		return err
	}
	pending, err := s.firstLimaPending(sb)
	if err != nil {
		return err
	}
	if !pending {
		return errors.New("没有首次创建记录，未创建空白虚拟机")
	}
	current, err := s.Store.GetSandbox(sb.ID)
	if err != nil {
		return err
	}
	if current.CreatedAt != sb.CreatedAt || current.Mode != sb.Mode {
		return ErrLineRevisionConflict
	}
	dir := s.Paths.BackupsDir(sb.ID)
	if info, e := os.Lstat(dir); !os.IsNotExist(e) && (e != nil || !info.IsDir()) {
		return errors.New("无法确认原备份目录，未创建空白虚拟机")
	}
	return s.createVacantLima(sb, create)
}

func (s *Service) createVacantLima(sb *Sandbox, create func() error) error {
	placement, err := s.Store.Setting(wslPlacementPrefix + sb.ID)
	if err != nil {
		return err
	}
	// Even an incomplete backup must not silently become an empty workspace.
	entries, err := os.ReadDir(s.Paths.BackupsDir(sb.ID))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if placement != "" || len(entries) != 0 {
		return errors.New("存在原运行环境或备份记录，未创建空白虚拟机")
	}
	if err := create(); err != nil {
		return err
	}
	if _, err := s.runtime.limaPlacement(sb); err != nil {
		return err
	}
	return s.Store.DeleteSetting(firstLimaPrefix + sb.ID)
}
