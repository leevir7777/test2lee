package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// A deliberate restart reapplies the committed selection. Never infer this
// permission from a switch to another node or a background health check.
type networkProcess struct {
	file   string
	record ProxyPIDRecord
}

// Capture all identities before stopping any of them. A missing listener is
// recoverable only if no other process owns any of the three reservations.
func (s *Service) networkProcesses(sb *Sandbox, p Ports, kernel string) ([]networkProcess, error) {
	dir := s.Paths.BrowserDir(sb.ID)
	files, err := filepath.Glob(filepath.Join(dir, "host-xray-*.pid"))
	if err != nil {
		return nil, err
	}
	main := clashPIDPath(dir)
	if kernel == KernelSingbox {
		main = proxyPIDPath(dir)
	}
	var pinned []networkProcess
	seen := map[int]bool{}
	hasMain := false
	for _, file := range append([]string{proxyPIDPath(dir), clashPIDPath(dir)}, files...) {
		rec, err := readProxyPIDRecord(file)
		if err != nil {
			return nil, ErrProxyIdentityUnknown
		}
		if rec == nil {
			continue
		}
		state, _ := classifyProxyPID(rec, file)
		if state == proxyStateExited {
			continue
		}
		cfg := strings.TrimSuffix(file, ".pid") + ".json"
		if file == clashPIDPath(dir) {
			cfg = filepath.Join(dir, "host-clash.yaml")
		}
		if rec.PID <= 0 || seen[rec.PID] || rec.ConfigPath != cfg {
			return nil, ErrProxyIdentityUnknown
		}
		seen[rec.PID] = true
		if state != proxyStateOwn || rec.SandboxID != sb.ID || rec.Generation != proxyGeneration(sb) || rec.Role != proxyRoleFromPath(file) || rec.ProcessCreatedAtMS <= 0 {
			return nil, ErrProxyIdentityUnknown
		}
		if rec.Role != proxyRoleXray {
			if file != main || hasMain || !s.proxyIdentityMatches(p, sb, kernel) {
				return nil, ErrProxyIdentityUnknown
			}
			hasMain = true
		}
		pinned = append(pinned, networkProcess{file, *rec})
	}
	if !hasMain && !idleEditPorts(p) {
		return nil, errLinePortsBusy
	}
	return pinned, nil
}

// Track the pool and split rules as well as the active ID. An edit can
// replace the link behind the same ID while another process is still busy.
func (s *Service) networkSelection(ctx context.Context, sb *Sandbox, p Ports) ([32]byte, error) {
	var zero [32]byte
	cur, e := s.Store.GetSandbox(sb.ID)
	if e != nil || cur.Status != StatusRunning || cur.Mode != sb.Mode || cur.CreatedAt != sb.CreatedAt || cur.CustomEgressID != sb.CustomEgressID || cur.GuestProxyPassword == "" ||
		cur.GuestProxyPassword != sb.GuestProxyPassword || cur.RootPassword != sb.RootPassword ||
		cur.ProxyConfigJSON != sb.ProxyConfigJSON || cur.BypassMode != sb.BypassMode ||
		cur.BypassRulesJSON != sb.BypassRulesJSON || cur.TelemetryBlockRulesJSON != sb.TelemetryBlockRulesJSON {
		return zero, ErrLineRevisionConflict
	}
	route, ok := s.liveRoute(ctx, cur)
	if !ok {
		return zero, ErrLineRevisionConflict
	}
	if actual, err := s.Paths.LookupPorts(sb.ID); err != nil || actual != p {
		return zero, ErrProxyIdentityUnknown
	}
	pool, err := s.poolEgresses(cur)
	if err != nil {
		return zero, err
	}
	parts := []string{cur.ID, cur.CreatedAt, cur.CustomEgressID, route.Kernel, s.kernel(cur), fmt.Sprint(route.Revision), cur.ProxyConfigJSON, cur.BypassMode, cur.BypassRulesJSON, cur.TelemetryBlockRulesJSON, cur.GuestProxyPassword, cur.RootPassword}
	if cur.BypassMode != BypassModeCustom {
		rules, err := s.Store.Setting("bypass_rules")
		if err != nil {
			return zero, err
		}
		if strings.TrimSpace(rules) != "" {
			if err := validateBypassRulesJSON(rules); err != nil {
				return zero, err
			}
		}
		parts = append(parts, rules)
	} else if err := validateBypassRulesJSON(cur.BypassRulesJSON); err != nil {
		return zero, err
	}
	found := false
	for _, n := range pool {
		if n.ID == cur.CustomEgressID {
			found = true
		}
		parts = append(parts, n.ID, n.Name, n.CreatedAt, n.NodeLink, n.ProxyConfigJSON)
	}
	if !found {
		return zero, ErrLineRevisionConflict
	}
	if err := s.EgressUsable(cur.CustomEgressID); err != nil {
		return zero, err
	}
	data, err := json.Marshal(parts)
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(data), ctx.Err()
}

// Serialize public pool and kernel changes with component restarts across
// workbench, worker and CLI processes. Re-read the record after locking.
func (s *Service) lockNetworkEdit(id, op string) (*Sandbox, func() error, error) {
	sb, err := s.lookupSandbox(id)
	if err != nil {
		return nil, nil, err
	}
	if s.Paths.Local == "" { // In-memory service without a shared runtime.
		return sb, func() error { return nil }, nil
	}
	release, err := s.acquireSandboxOpLock(sb.ID, op, "")
	if err != nil {
		return nil, nil, err
	}
	cur, err := s.Store.GetSandbox(sb.ID)
	if err != nil || cur.CreatedAt != sb.CreatedAt {
		release()
		return nil, nil, ErrLineRevisionConflict
	}
	s.ensureFingerprintSeed(cur)
	return cur, release, nil
}

// Reject invalid inputs before disturbing any working listeners.
func preflightRestartPool(kernel, expected string, pool []*Egress) (bool, error) {
	switch kernel {
	case KernelClash:
		nodes, _, names, _ := clashNodes(pool)
		if len(nodes) == 0 || names[expected] == "" {
			return false, fmt.Errorf("%w: 当前出口无法解析，未重启网络组件", ErrInvalid)
		}
	case KernelSingbox:
		var selected *Egress
		for _, n := range pool {
			if n != nil && n.ID == expected {
				selected = n
				break
			}
		}
		var outbound map[string]any
		if selected == nil || json.Unmarshal([]byte(selected.ProxyConfigJSON), &outbound) != nil || len(outbound) == 0 {
			return false, fmt.Errorf("%w: 当前出口配置无效，未重启网络组件", ErrInvalid)
		}
		pool = []*Egress{selected}
	default:
		return false, ErrInvalid
	}
	plan, err := planXrayRoutes(pool)
	return len(plan) > 0, err
}

// A restart deliberately keeps line_rev unchanged. Advance the monitor
// sequence independently so a previous success (or a slow probe already
// running in another process) cannot reappear after reopening the UI.
func (s *Service) expireNetworkEvidence(ctx context.Context, sb *Sandbox) error {
	rev := s.Store.lineRevisionCounter(sb.ID)
	rc7MonitorStateMu.Lock()
	defer rc7MonitorStateMu.Unlock()
	if err := s.Store.beginStateWrite(); err != nil {
		return err
	}
	defer s.Store.endStateWrite()
	tx, err := s.Store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var order int64
	if err = tx.QueryRowContext(ctx, monitorOrderSQL, now()).Scan(&order); err != nil {
		return err
	}
	if order <= 0 {
		return errors.New("出口检测序号无效")
	}
	var raw string
	if err = tx.QueryRowContext(ctx, "SELECT coalesce((SELECT value FROM settings WHERE key=?),'')", exitMonitorStateKey).Scan(&raw); err != nil {
		return err
	}
	var report ExitMonitorReport
	if raw != "" {
		if err = json.Unmarshal([]byte(raw), &report); err != nil {
			return errors.New("无法读取出口检测记录，请先重新检测")
		}
	}
	if report.BySandbox == nil {
		report.BySandbox = map[string]ExitSandboxReport{}
	}
	report.BySandbox[sb.ID] = ExitSandboxReport{
		WebOnly:   sb.webOnly(),
		SandboxID: sb.ID, Name: sb.Name, CheckedLocale: sb.Locale, CheckedTimezone: sb.Timezone,
		EgressID: sb.CustomEgressID, EgressLabel: sb.EgressLabel, RouteRevision: rev,
		Status: rc7StatusNotVerified, Surfaces: map[string]ExitSurfaceStatus{}, SampleOrder: order,
		Error: "网络组件已变更，等待重新检测浏览器、终端与客户端。",
	}
	if sb.webOnly() {
		item := report.BySandbox[sb.ID]
		item.Error = "网络组件已变更，等待重新检测浏览器。"
		report.BySandbox[sb.ID] = item
	}
	b, err := json.Marshal(report)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO settings(key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at", exitMonitorStateKey, string(b), now()); err != nil {
		return err
	}
	return tx.Commit()
}

// RestartSandboxNetwork restarts only the selected sandbox's host proxy
// and its relays. It never stops WSL, changes the kernel, rewrites line mode,
// or assumes an uncommitted selector state is authoritative.
func (s *Service) RestartSandboxNetwork(ctx context.Context, id, expected string) (reply LinesReport, resultErr error) {
	var empty LinesReport
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if (runtime.GOOS != "windows" && runtime.GOOS != "darwin") || strings.TrimSpace(expected) == "" {
		return empty, fmt.Errorf("%w: 请先选择要恢复的当前线路", ErrInvalid)
	}
	sb, err := s.Store.GetSandbox(id)
	if err != nil {
		return empty, err
	}
	if sb.ID != id || sb.Status != StatusRunning || sb.CustomEgressID != expected {
		return empty, fmt.Errorf("%w: 沙箱状态或当前线路已变化，请刷新", ErrLineRevisionConflict)
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "restart-network", "")
	if err != nil {
		return empty, err
	}
	defer unlock()
	// Take the non-blocking per-sandbox lock first. A duplicate HTTP request
	// must not wait for the first restart and then interrupt the new proxy.
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	release, err := acquireFileLock(filepath.Join(s.Paths.PortsDir(), sb.ID+".selector.lock"), "restart-network", "", s.instanceID)
	if err != nil {
		return empty, err
	}
	defer release()
	p, err := s.Paths.LookupPorts(sb.ID)
	if err != nil || p.BrowserSocks <= 0 || p.VMSocks <= 0 || p.ClashAPI <= 0 || sb.GuestProxyPassword == "" {
		return empty, fmt.Errorf("%w: 端口或来宾代理配置缺失，请重启沙箱", ErrInvalid)
	}
	key, err := s.networkSelection(ctx, sb, p)
	if err != nil {
		return empty, err
	}
	kernel := s.kernel(sb)
	if kernel == KernelClash {
		_, err = ClashCore(s.Paths)
	} else if kernel == KernelSingbox {
		_, err = ProxyCore(s.Paths)
	} else {
		return empty, ErrInvalid
	}
	if err != nil {
		return empty, err
	}
	pool, err := s.poolEgresses(sb)
	if err != nil {
		return empty, err
	}
	needsRelay, err := preflightRestartPool(kernel, expected, pool)
	if err != nil {
		return empty, err
	}
	if needsRelay {
		if _, err := XrayCore(s.Paths); err != nil {
			return empty, err
		}
	}
	check := func(c context.Context) error {
		if err := c.Err(); err != nil {
			return err
		}
		if current, e := s.networkSelection(c, sb, p); e != nil {
			return e
		} else if key != current {
			return ErrLineRevisionConflict
		}
		return c.Err()
	}
	pinned, err := s.networkProcesses(sb, p, kernel)
	if err != nil {
		return empty, err
	}
	if err = check(ctx); err != nil {
		return empty, err
	}
	if len(pinned) > 0 {
		s.flushProxyTraffic(sb)
	}
	if again, e := s.networkProcesses(sb, p, kernel); e != nil || !slices.Equal(pinned, again) {
		return empty, ErrProxyIdentityUnknown
	}
	if err = check(ctx); err != nil {
		return empty, err
	}
	if err = s.expireNetworkEvidence(ctx, sb); err != nil {
		return empty, err
	}
	// Clear any mixed samples that began during the restart as well.
	defer func() {
		final, done := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer done()
		if e := s.expireNetworkEvidence(final, sb); e != nil {
			reply = empty
			resultErr = errors.Join(resultErr, e)
		}
	}()
	guard, err := beginGuardRefresh(s.Paths, sb, p.BrowserSocks)
	if err != nil {
		return empty, err
	}
	s.invalidateSandboxExit(id)
	defer s.invalidateSandboxExit(id)
	// Once shutdown starts finish bringing the same configuration back even
	// if the HTTP client disappears. Never certify an abandoned request.
	restart, done := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer done()
	for _, proc := range pinned {
		if err = check(restart); err != nil {
			return empty, err
		}
		if err = stopProxyPIDIfMatches(proc.file, &proc.record); err != nil {
			return empty, err
		}
	}
	until := time.Now().Add(2 * time.Second)
	for {
		remaining, e := s.networkProcesses(sb, p, kernel)
		if e == nil && len(remaining) == 0 {
			break
		}
		if !errors.Is(e, errLinePortsBusy) || time.Now().After(until) {
			return empty, ErrProxyIdentityUnknown
		}
		select {
		case <-restart.Done():
			return empty, restart.Err()
		case <-time.After(30 * time.Millisecond):
		}
	}
	if err = check(restart); err != nil {
		return empty, err
	}
	materialized := *sb
	if err = s.startProxyForKernel(restart, &materialized, kernel, nil); err != nil {
		return empty, fmt.Errorf("网络组件重启失败，未修改已保存线路：%w", err)
	}
	if err = check(ctx); err != nil {
		return empty, err
	}
	if err = s.verifyLaunchRoute(sb, p); err != nil {
		return empty, err
	}
	current, err := s.networkProcesses(sb, p, kernel)
	if err != nil || len(current) == 0 {
		return empty, ErrProxyIdentityUnknown
	}
	proof := s.probeManualLineSwitch(ctx, sb)
	if e := check(ctx); e != nil {
		return empty, e
	}
	verified := lineVerification(proof)
	if !proof.OK || proof.Degraded || verified == nil || verified.Valid < 2 {
		return empty, fmt.Errorf("网络组件已重新启动，出口尚未核实：%s", firstNonEmpty(proof.Error, "未获得一致的出口响应"))
	}
	if after, e := s.networkProcesses(sb, p, kernel); e != nil || !slices.Equal(current, after) {
		return empty, ErrProxyIdentityUnknown
	}
	if err = s.verifyLaunchRoute(sb, p); err != nil {
		return empty, err
	}
	rep, err := s.linesReport(sb)
	if err != nil {
		return empty, err
	}
	if err = check(ctx); err != nil {
		return empty, err
	}
	if !guard.complete(sb, proof) {
		return empty, errors.New("网络组件已重启，浏览器出口记录已更改，请重新核验")
	}
	rep.RouteState = "verified"
	rep.Verification = verified
	rep.SampledAt = now()
	return rep, nil
}
