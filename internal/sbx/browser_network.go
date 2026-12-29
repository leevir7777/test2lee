package sbx

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
)

var errFullSandboxRequired = fmt.Errorf("%w: 仅浏览器模式，请先启用完整沙箱", ErrInvalid)

// Only the two detached service launches relinquish their *Proxy. A caller
// retaining its handle (for example an exit probe) owns Wait via Proxy.Stop.
func reapServiceProxy(px *Proxy) {
	if runtime.GOOS == "darwin" {
		go func() { _ = px.cmd.Wait() }()
	}
}

// StatusRunning denotes the owned browser network for these rows. Never
// promote a stopped row on the strength of a PID file or a listening socket.
func (s *Service) observeBrowserNetwork(sb *Sandbox) {
	if sb.Status != StatusRunning {
		return
	}
	p, err := s.Paths.LookupPorts(sb.ID)
	if err == nil && s.proxyIdentityMatches(p, sb, s.kernel(sb)) {
		return
	}
	sb.Status = StatusUnknown
	if err == nil {
		if procs, e := s.networkProcesses(sb, p, s.kernel(sb)); e == nil && len(procs) == 0 {
			// Display a stopped network after a crash. Keep the stored row
			// until Start/Stop owns the operation lock and reconciles it.
			sb.Status = StatusStopped
		}
	}
}

// The caller owns the sandbox lock. Do not allocate a guest, start SSH,
// apply shared folders or publish a guest readiness signal.
func (s *Service) startBrowserNetworkLocked(ctx context.Context, sb *Sandbox, log func(string)) (result error) {
	if !usesLima || !sb.webOnly() {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A retained VM must remain stopped. Fresh browser profiles never
	// require a Lima executable or hardware virtualization.
	if fresh, err := s.webOnlyUnprovisioned(sb); err != nil {
		return err
	} else if !fresh {
		if _, err := s.runtime.limaPlacement(sb); err != nil {
			return err
		}
		live, err := limaTarget(ctx, sb)
		if err != nil {
			return err
		}
		if up, found := live[sb.DistroName()]; !found || up {
			return errors.New("未确认原虚拟机已停止，未启动浏览器网络")
		}
	}
	if log == nil {
		log = func(string) {}
	}
	s.limaStarting.Store(sb.ID, sb.CreatedAt)
	defer s.limaStarting.CompareAndDelete(sb.ID, sb.CreatedAt)
	op := s.BeginOp("start", sb.ID, "启动浏览器网络 "+sb.Name)
	defer func() {
		if result != nil {
			s.FinishOp(op, result, "")
		} else {
			s.FinishOp(op, nil, "浏览器网络已启动")
		}
	}()
	if err := s.recoverInterruptedKernelCommit(sb, log); err != nil {
		return err
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	kernel := s.kernel(sb)
	if sb.Status == StatusRunning && s.proxyIs(ports, sb, kernel) {
		if err := s.EgressUsable(sb.CustomEgressID); err != nil {
			return err
		}
		return s.verifyLaunchRoute(sb, ports)
	}
	if _, err := s.networkProcesses(sb, ports, kernel); err != nil {
		return err
	}
	if _, err = s.autoSelectLine(ctx, sb, log); err != nil {
		return err
	}
	if err = s.EgressUsable(sb.CustomEgressID); err != nil {
		return err
	}
	pending := s.ActivePendingKernel(sb.ID)
	if pending != nil {
		kernel = strings.TrimSpace(pending.Kernel)
		if kernel != KernelClash && kernel != KernelSingbox {
			return ErrInvalid
		}
	}
	if err = s.expireNetworkEvidence(ctx, sb); err != nil {
		return err
	}
	s.invalidateSandboxExit(sb.ID)
	if err = StopProxyAt(s.Paths.BrowserDir(sb.ID)); err != nil {
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.stopSandboxNetwork(sb.ID))
			s.fail(sb, "%s", result.Error())
		}
	}()
	if err = s.startProxyForKernel(ctx, sb, kernel, log); err != nil {
		return err
	}
	if !s.proxyIs(ports, sb, kernel) {
		return ErrProxyIdentityUnknown
	}
	if _, err = s.inspectLaunchRoute(sb, ports, kernel); err != nil {
		return err
	}
	if pending != nil {
		dp := s.verifyBrowserSOCKSDataPlane(ctx, sb, ports)
		if dp.Status != GuestDataPlaneOK || !dp.ResponseMatched {
			return fmt.Errorf("浏览器代理验证失败（%s）", dp.ErrorClass)
		}
		if !s.proxyIs(ports, sb, kernel) {
			return ErrProxyIdentityUnknown
		}
		if err = s.commitVerifiedKernel(sb.ID, kernel); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	sb.Status, sb.LastError = StatusRunning, ""
	return s.Store.SaveSandbox(sb)
}

func (s *Service) stopBrowserNetworkLocked(ctx context.Context, sb *Sandbox) error {
	if err := s.verifySandboxTerminalsClosed(ctx, sb.ID); err != nil {
		return err
	}
	s.flushProxyTraffic(sb)
	if err := s.stopSandboxNetwork(sb.ID); err != nil {
		return err
	}
	s.invalidateSandboxExit(sb.ID)
	if sb.Status == StatusStopped && sb.LastError == "" {
		return nil
	}
	sb.Status, sb.LastError = StatusStopped, ""
	return s.Store.SaveSandbox(sb)
}
