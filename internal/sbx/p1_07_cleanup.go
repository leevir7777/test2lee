package sbx

import (
	"errors"
	"fmt"
)

// cleanupCreatedRuntime removes a half-created clone/library-restore runtime
// and, only after the distribution is confirmed unregistered and no process
// is alive, releases its port leases/locks. The business DB row is deleted by
// the caller only when this returns nil.
//
// When deletion fails or the state stays Unknown/Installed, the sandbox row,
// port reservations and diagnostics are retained and a non-nil error is
// returned. The caller must not delete the DB row or release ports in that
// case.
func (s *Service) cleanupCreatedRuntime(sb *Sandbox, ports Ports, generation string, removePersistent bool, cause error) error {
	if sb == nil {
		return errors.New("nil sandbox")
	}
	// A proxy stop that cannot be confirmed (unknown/pending/other) must not
	// proceed to unregister/dir removal/port release. Retain everything and
	// report a retryable degraded failure.
	if perr := StopProxyAt(s.Paths.BrowserDir(sb.ID)); perr != nil {
		msg := fmt.Sprintf("创建失败且代理停止未确认（%v），运行时目录、端口租约与业务记录保留", perr)
		sb.Status = StatusError
		sb.LastError = msg
		_ = s.Store.SaveSandbox(sb)
		s.portLeaseManager().MarkError(sb.ID, generation, ports, msg)
		return errors.New(msg)
	}
	res := s.runtime.DeleteRuntimeEx(sb, removePersistent, false)

	gone := false
	switch {
	case res.DeleteError == nil && res.QueryError == nil:
		gone = true
	default:
		if g, gerr := s.runtime.ConfirmRuntimeGone(sb); gerr == nil {
			gone = g
		}
	}

	if !gone {
		msg := fmt.Sprintf("创建失败且半成品运行时未能确认清理（原始错误：%v；删除错误：%v；查询错误：%v）。业务记录、端口租约与诊断已保留",
			cause, res.DeleteError, res.QueryError)
		sb.Status = StatusError
		sb.LastError = msg
		_ = s.Store.SaveSandbox(sb)
		s.portLeaseManager().MarkError(sb.ID, generation, ports, msg)
		return errors.New(msg)
	}

	// Entity confirmed gone. Release only leases owned by this generation; a
	// blocked foreign lease keeps the DB row and ports untouched.
	released, blocked, rerr := s.releaseRuntimePorts(sb.ID, generation, ports, true)
	if rerr != nil || len(blocked) > 0 {
		msg := fmt.Sprintf("运行时已注销，但端口租约释放未完成（released=%v blocked=%+v err=%v），业务记录保留",
			released, blocked, rerr)
		sb.Status = StatusError
		sb.LastError = msg
		_ = s.Store.SaveSandbox(sb)
		return errors.New(msg)
	}
	return nil
}

// cleanupFailedStartRuntime is the stable-port variant used by
// ensureRuntimeForStart: ports are the sandbox's own persistent reservation
// and must never be released on a failed rebuild. It returns a descriptive
// error when the half runtime could not be confirmed removed; nil means the
// entity is gone (or no deletion was needed).
func (s *Service) cleanupFailedStartRuntime(sb *Sandbox, cause error) error {
	if sb == nil {
		return errors.New("nil sandbox")
	}
	res := s.removeWSLGeneration(sb)
	if res.DeleteError == nil && res.QueryError == nil {
		return nil
	}
	gone, gerr := s.runtime.ConfirmRuntimeGone(sb)
	if gerr != nil || !gone {
		return fmt.Errorf("重建失败且半成品运行时清理未确认（原始错误：%v；删除错误：%v；查询错误：%v），端口记录保留",
			cause, res.DeleteError, res.QueryError)
	}
	if res.DeleteError != nil {
		// Unregister succeeded but some host dirs failed to remove. The
		// distro is gone; report the partial cleanup but allow retry.
		return fmt.Errorf("发行版已注销，但部分宿主目录清理失败：%v（原始错误：%v）", res.DeleteError, cause)
	}
	return nil
}

// cloneBackupWorkspace is the clone pre-backup entry point. Tests override
// it to avoid a real guest tar; production is the real backupWorkspace.
var cloneBackupWorkspace = func(s *Service, src *Sandbox) (*BackupInfo, error) {
	return s.backupWorkspace(src, "克隆前自动备份")
}

// guardDestructiveRuntime refuses a destructive operation when WSL state is
// Unknown. A nil runtime handle (unit tests / worker process) is treated as
// absent, matching the legacy no-WSL behavior.
func (s *Service) guardDestructiveRuntime(sb *Sandbox, action string) error {
	if s == nil || s.runtime == nil || sb == nil {
		return nil
	}
	state, err := s.runtime.QueryRuntimeState(sb)
	if err != nil || state == RuntimeUnknown {
		return fmt.Errorf("%w: 无法确认沙箱 %s 的运行时状态（%v），为避免误删/误卸载已拒绝%s；请检查 WSL 后重试",
			ErrInvalid, sb.Name, err, action)
	}
	return nil
}
