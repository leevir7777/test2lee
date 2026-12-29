package sbx

// lines.go 是 Code Sandbox 0.4.22 的线路池：一个沙箱可以挂多条线路（出口），
// 由用户手动选一条，或者按顺序挑第一条连得上的。线路断开时沙箱就断网，绝不改走
// 本机网络——沙箱里的流量只认宿主代理这一个出口。

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// 线路池的两种选择方式，与 Code Sandbox 的取值一致。
const (
	LineModeManual = "manual"
	LineModeAuto   = "auto"
)

// Line 是线路池里的一条线路。
type Line struct {
	EgressID string `json:"egress_id"`
	Name     string `json:"name"`
	Label    string `json:"label"`
	Active   bool   `json:"active"`
	Position int    `json:"position"`
	Expires  string `json:"expires_at"`
}

// LineVerification contains only counters for this selection. Never expose
// proxy endpoints, credentials or provider response bodies in line reports.
type LineVerification struct {
	Attempts    int   `json:"attempts"`
	Valid       int   `json:"valid"`
	TLSTimeouts int   `json:"tls_timeouts"`
	DurationMS  int64 `json:"duration_ms"`
}

func lineVerification(probe ExitIPInfo) *LineVerification {
	if probe.Diagnostics == nil || len(probe.Diagnostics.Sources) == 0 {
		return nil
	}
	v := &LineVerification{Attempts: len(probe.Diagnostics.Sources), DurationMS: probe.DurationMS}
	for _, station := range probe.Diagnostics.Sources {
		if station.Result == "ok" {
			v.Valid++
		}
		if station.Result == ErrClassTimeout && station.Phase == "tls" {
			v.TLSTimeouts++
		}
	}
	return v
}

// LinesReport 是"线路"分页显示的内容。
type LinesReport struct {
	Verification *LineVerification `json:"verification,omitempty"`
	RouteState   string            `json:"route_state"`
	SandboxID    string            `json:"sandbox_id"`
	Mode         string            `json:"mode"`
	Active       string            `json:"active"`
	Lines        []Line            `json:"lines"`
	SampledAt    string            `json:"sampled_at"`
}

func (s *Store) listLineIDs(sandboxID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT egress_id FROM sandbox_lines WHERE sandbox_id = ? ORDER BY position, created_at`, sandboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) addLine(sandboxID, egressID string, position int) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(
		`INSERT INTO sandbox_lines (sandbox_id, egress_id, position, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(sandbox_id, egress_id) DO NOTHING`, sandboxID, egressID, position, now())
	if err != nil {
		return err
	}
	// Only a real membership change advances the monotonic revision; a
	// duplicate insert must not look like a third-party edit.
	if n, _ := res.RowsAffected(); n > 0 {
		if err := bumpLineRevisionTx(tx, sandboxID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) removeLine(sandboxID, egressID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM sandbox_lines WHERE sandbox_id = ? AND egress_id = ?`, sandboxID, egressID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if err := bumpLineRevisionTx(tx, sandboxID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// indexOfString returns the first index of v in list, or -1.
func indexOfString(list []string, v string) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

// removeLineMember is the fault-injectable pool-membership delete.
func (s *Service) removeLineMember(sandboxID, egressID string) error {
	if s.removeLineHook != nil {
		return s.removeLineHook(sandboxID, egressID)
	}
	return s.Store.removeLine(sandboxID, egressID)
}

// addLineMember is the fault-injectable pool-membership insert at position.
func (s *Service) addLineMember(sandboxID, egressID string, position int) error {
	if s.addLineHook != nil {
		return s.addLineHook(sandboxID, egressID, position)
	}
	return s.Store.addLine(sandboxID, egressID, position)
}

// reorderLinePositions rewrites positions to match the original ordered pool
// snapshot so a removed-then-restored member keeps its exact slot even when
// earlier deletes left duplicate positions.
func (s *Store) reorderLinePositions(sandboxID string, orderedIDs []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Only advance the revision when an actual position changed. Rewriting
	// identical positions (e.g. compensation after a no-op reorder) must not
	// look like a third-party line edit and invalidate preview bindings.
	rows, err := tx.Query(`SELECT egress_id, position FROM sandbox_lines WHERE sandbox_id = ?`, sandboxID)
	if err != nil {
		return err
	}
	current := map[string]int{}
	for rows.Next() {
		var eid string
		var pos int
		if err := rows.Scan(&eid, &pos); err != nil {
			rows.Close()
			return err
		}
		current[eid] = pos
	}
	rows.Close()
	changed := false
	for i, egressID := range orderedIDs {
		if old, ok := current[egressID]; !ok || old != i {
			changed = true
			break
		}
	}
	if !changed {
		return tx.Commit()
	}
	for i, egressID := range orderedIDs {
		if _, err := tx.Exec(
			`UPDATE sandbox_lines SET position = ? WHERE sandbox_id = ? AND egress_id = ?`,
			i, sandboxID, egressID); err != nil {
			return err
		}
	}
	if err := bumpLineRevisionTx(tx, sandboxID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) lineMode(sandboxID string) (string, error) {
	value, err := s.Setting("line_mode:" + sandboxID)
	if err != nil {
		return "", err
	}
	if value == LineModeAuto {
		return LineModeAuto, nil
	}
	return LineModeManual, nil
}

// Route state describes local ownership and selection, never HTTPS health.
// Reading the stored row alone cannot prove that a rollback took effect.
func reportRouteState(status Status, verified bool) string {
	if status == StatusStopped {
		return "stopped"
	}
	if status == StatusRunning && verified {
		return "verified"
	}
	return "unverified"
}

// Lines 的 active 保留已选配置，route_state 单独说明运行线路是否已核实。
func (s *Service) Lines(id string) (LinesReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return LinesReport{}, err
	}
	report, err := s.linesReport(sb)
	if err != nil {
		return LinesReport{}, err
	}
	// Only explicit reads probe the running proxy. Internal pool operations
	// and automatic failover use linesReport without another controller call.
	if sb.Status == StatusRunning && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") {
		ports, e := s.Paths.LookupPorts(sb.ID)
		report.RouteState = reportRouteState(sb.Status, e == nil && s.verifyLaunchRoute(sb, ports) == nil)
	}
	report.SampledAt = now()
	return report, nil
}

func (s *Service) linesReport(sb *Sandbox) (LinesReport, error) {
	mode, err := s.Store.lineMode(sb.ID)
	if err != nil {
		return LinesReport{}, err
	}
	ids, err := s.Store.listLineIDs(sb.ID)
	if err != nil {
		return LinesReport{}, err
	}
	report := LinesReport{SandboxID: sb.ID, Mode: mode, Active: sb.CustomEgressID, Lines: []Line{}, RouteState: reportRouteState(sb.Status, false)}
	for i, id := range ids {
		egress, err := s.Store.GetEgress(id)
		if err != nil {
			continue
		}
		report.Lines = append(report.Lines, Line{EgressID: egress.ID, Name: egress.Name, Label: egress.EgressLabel, Active: egress.ID == sb.CustomEgressID, Position: i, Expires: egress.ExpiresAt})
	}
	return report, nil
}

// AddLine 把一条已有出口加进线路池。
func (s *Service) AddLine(id, egressID string) (LinesReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	sb, release, err := s.lockNetworkEdit(id, "add-line")
	if err != nil {
		return LinesReport{}, err
	}
	defer release()
	return s.addLineLocked(sb.ID, egressID)
}

func (s *Service) addLineLocked(id, egressID string) (LinesReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return LinesReport{}, err
	}
	egressID = strings.TrimSpace(egressID)
	if egressID == "" {
		return LinesReport{}, fmt.Errorf("%w: 线路池成员无效：出口不能为空", ErrInvalid)
	}
	if _, err := s.Store.GetEgress(egressID); err != nil {
		return LinesReport{}, fmt.Errorf("%w: 出口不存在（%s）", ErrNotFound, egressID)
	}
	if err := s.EgressUsable(egressID); err != nil {
		return LinesReport{}, err
	}
	ids, err := s.Store.listLineIDs(sb.ID)
	if err != nil {
		return LinesReport{}, err
	}
	if containsString(ids, egressID) {
		return s.linesReport(sb)
	}
	if len(ids) >= 8 {
		return LinesReport{}, fmt.Errorf("%w: 线路池线路过多，最多 8 条", ErrInvalid)
	}
	if err := s.Store.addLine(sb.ID, egressID, len(ids)); err != nil {
		return LinesReport{}, err
	}
	if err := s.refreshPool(sb); err != nil {
		// Compensate: remove the newly added membership, then rebuild the old
		// pool so a running mihomo sandbox is not left on a half-applied pool.
		_ = s.Store.removeLine(sb.ID, egressID)
		StopProxyAt(s.Paths.BrowserDir(sb.ID))
		old := *sb
		if rerr := s.startProxy(context.Background(), &old, nil); rerr != nil {
			old.LastError = "degraded: 添加线路失败后宿主代理未能恢复：" + rerr.Error()
			old.Status = StatusError
			_ = s.Store.SaveSandbox(&old)
			return LinesReport{}, fmt.Errorf("%v（旧线路池代理恢复失败，已标记 degraded：%v）", err, rerr)
		}
		return LinesReport{}, err
	}
	return s.linesReport(sb)
}

// refreshPool 让正在跑的宿主代理重读线路池。mihomo 的 selector 只认启动时那份
// 节点清单，新增或移除线路后必须重建配置重启，否则会选不到新节点（控制口回 400）。
// sing-box 每条线路一个 outbound、配置里只有当前线路，换线路走 SelectLine，不用管。
func (s *Service) refreshPool(sb *Sandbox) error {
	if s.refreshPoolHook != nil {
		return s.refreshPoolHook(sb)
	}
	if sb.Status != StatusRunning || s.kernel(sb) != KernelClash {
		return nil
	}
	if err := StopProxyAt(s.Paths.BrowserDir(sb.ID)); err != nil {
		return fmt.Errorf("sbx: 本机代理没有按新线路池重启：%w", err)
	}
	if err := s.startProxy(context.Background(), sb, func(string) {}); err != nil {
		return fmt.Errorf("sbx: 本机代理没有按新线路池重启：%w", err)
	}
	s.invalidateSandboxExit(sb.ID)
	return nil
}

// RemoveLine 从线路池里去掉一条线路。剩下线路为空时不能再移除：沙箱总得有一个出口。
func (s *Service) RemoveLine(id, egressID string) (LinesReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	sb, release, err := s.lockNetworkEdit(id, "remove-line")
	if err != nil {
		return LinesReport{}, err
	}
	defer release()
	ids, err := s.Store.listLineIDs(sb.ID)
	if err != nil {
		return LinesReport{}, err
	}
	if !containsString(ids, egressID) {
		return s.linesReport(sb)
	}
	if len(ids) <= 1 {
		return LinesReport{}, fmt.Errorf("%w: 线路池为空：至少保留一条线路", ErrInvalid)
	}
	oldActive := sb.CustomEgressID
	// Save the mode BEFORE any switch: every compensation path (DB delete
	// failure, refresh failure) must restore the original mode, not force
	// manual. Empty/unreadable falls back to manual as the normal path does.
	oldMode, modeErr := s.Store.lineMode(sb.ID)
	if modeErr != nil || oldMode == "" {
		oldMode = LineModeManual
	}
	switched := false
	ctx := context.Background()
	if oldActive == egressID {
		// 生效的线路要被移走：先在旧线路仍在池内时把运行时切到池里的下一条并
		// 验证成功，再动数据库；切换失败就什么都不改。
		next := ""
		// Prefer a usable replacement (not disabled/expired) and keep the
		// sandbox's current selection mode instead of forcing manual.
		for _, candidate := range ids {
			if candidate != egressID && s.EgressUsable(candidate) == nil {
				next = candidate
				break
			}
		}
		if next == "" {
			return LinesReport{}, fmt.Errorf("%w: 线路池里没有其他可用线路可替换（不能切到禁用/过期线路）：至少保留一条可用线路", ErrInvalid)
		}
		if _, err := s.selectLineLocked(ctx, sb.ID, next, oldMode, nil); err != nil {
			return LinesReport{}, err
		}
		switched = true
		if sb, err = s.get(id); err != nil {
			return LinesReport{}, err
		}
	}
	if err := s.removeLineMember(sb.ID, egressID); err != nil {
		if switched {
			if _, serr := s.selectLineLocked(ctx, sb.ID, oldActive, oldMode, nil); serr != nil {
				return LinesReport{}, fmt.Errorf("移除线路的数据库操作失败（%v），且切回原线路失败（degraded：%v）", err, serr)
			}
		}
		return LinesReport{}, err
	}
	if err := s.refreshPool(sb); err != nil {
		// Put the membership back at its original position and rebuild the
		// old pool; if we had switched the active line, switch back to it as
		// well. A failed compensation switch/proxy restart is reported as
		// degraded instead of being silently ignored.
		pos := indexOfString(ids, egressID)
		if pos < 0 {
			pos = len(ids) - 1
		}
		_ = s.addLineMember(sb.ID, egressID, pos)
		var switchErr error
		if switched {
			if sb2, gerr := s.get(id); gerr == nil {
				if _, serr := s.selectLineLocked(ctx, sb2.ID, oldActive, oldMode, nil); serr != nil {
					switchErr = serr
				}
			}
		}
		runtimeErr := error(nil)
		if sb2, gerr := s.get(id); gerr == nil && sb2.Status == StatusRunning {
			StopProxyAt(s.Paths.BrowserDir(sb2.ID))
			old := *sb2
			if rerr := s.startProxy(ctx, &old, nil); rerr != nil {
				runtimeErr = rerr
				old.LastError = "degraded: 移除线路失败后宿主代理未能恢复：" + rerr.Error()
				old.Status = StatusError
				_ = s.Store.SaveSandbox(&old)
			}
		}
		if switchErr != nil || runtimeErr != nil {
			details := []string{}
			if switchErr != nil {
				details = append(details, "切回原线路失败："+switchErr.Error())
			}
			if runtimeErr != nil {
				details = append(details, "旧线路池代理恢复失败："+runtimeErr.Error())
			}
			return LinesReport{}, fmt.Errorf("刷新线路池失败（%v）；成员已加回原位置，但补偿未完全恢复（degraded：%s）", err, strings.Join(details, "；"))
		}
		return LinesReport{}, err
	}
	if sb2, gerr := s.get(id); gerr == nil {
		sb = sb2
	}
	return s.linesReport(sb)
}

// SelectLine 手动把沙箱切到一条线路上。只有实际切换成功且已验证后才写入数据库；
// 手动选择会把模式设为 manual。
func (s *Service) SelectLine(ctx context.Context, id, egressID string, log func(string)) (LinesReport, error) {
	return s.selectLine(ctx, id, egressID, LineModeManual, log)
}

func (s *Service) selectLine(ctx context.Context, id, egressID, mode string, log func(string)) (LinesReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	return s.selectLineLocked(ctx, id, egressID, mode, log)
}

func (s *Service) selectLineLocked(ctx context.Context, id, egressID, mode string, log func(string), mutationID ...string) (LinesReport, error) {
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.get(id)
	if err != nil {
		return LinesReport{}, err
	}
	if len(mutationID) > 0 {
		sb.lineMutationID = mutationID[0]
	}
	ids, err := s.Store.listLineIDs(sb.ID)
	if err != nil {
		return LinesReport{}, err
	}
	if !containsString(ids, egressID) {
		return LinesReport{}, fmt.Errorf("%w: 线路池选择不在线路内（%s）", ErrInvalid, egressID)
	}
	egress, err := s.Store.GetEgress(egressID)
	if err != nil {
		return LinesReport{}, fmt.Errorf("%w: 出口不存在（%s）", ErrNotFound, egressID)
	}
	if err := s.EgressUsable(egressID); err != nil {
		return LinesReport{}, err
	}
	return s.applyLineSwitch(ctx, sb, egress, mode, log, mutationID...)
}

// applyLineSwitch performs the runtime switch first and commits the sandbox
// record / line mode only after the switch succeeded. sb is updated in place
// on success so callers start proxies with the new selection, never a stale
// sandbox snapshot.
func (s *Service) applyLineSwitch(ctx context.Context, sb *Sandbox, egress *Egress, mode string, log func(string), mutationID ...string) (LinesReport, error) {
	return s.applyLineSwitchAt(ctx, sb, egress, mode, s.expectedLineRevision(sb.ID), log, mutationID...)
}

func (s *Service) applyLineSwitchAt(ctx context.Context, sb *Sandbox, egress *Egress, mode string, expectedRev int, log func(string), mutationID ...string) (LinesReport, error) {
	if err := ctx.Err(); err != nil {
		return LinesReport{}, err
	}
	if expectedRev < 0 || expectedRev != s.expectedLineRevision(sb.ID) {
		return LinesReport{}, ErrLineRevisionConflict
	}
	if log == nil {
		log = func(string) {}
	}
	// Freeze the expected line revision before the runtime switch. A
	// concurrent process that changes active/pool/mode while the kernel is
	// being restarted loses the SQLite CAS write and the runtime change is
	// rolled back instead of overwriting the winner.
	if len(mutationID) > 0 && mutationID[0] != "" {
		sb.lineMutationID = mutationID[0]
	}
	next := *sb
	if next.lineMutationID == "" && len(mutationID) > 0 {
		next.lineMutationID = mutationID[0]
	}
	next.CustomEgressID, next.EgressLabel, next.ProxyConfigJSON = egress.ID, egress.EgressLabel, egress.ProxyConfigJSON
	running := sb.Status == StatusRunning
	var ports Ports
	var err error
	var before liveExitRoute
	if running {
		// Startup may already hold the sandbox operation lock. Use the same
		// dedicated selector lock for both kernels, including compensation.
		unlock, lockErr := acquireFileLock(filepath.Join(s.Paths.PortsDir(), sb.ID+".selector.lock"), "select-line", next.lineMutationID, s.instanceID)
		if lockErr != nil {
			return LinesReport{}, lockErr
		}
		defer unlock()
		if ports, err = s.Paths.LookupPorts(sb.ID); err != nil {
			return LinesReport{}, err
		}
		var ok bool
		before, ok = s.liveRoute(ctx, sb)
		if err := ctx.Err(); err != nil {
			return LinesReport{}, err
		}
		if !ok || before.Revision != int64(expectedRev) {
			return LinesReport{}, ErrLineRevisionConflict
		}
	}
	if running && sb.CustomEgressID != next.CustomEgressID {
		s.flushProxyTraffic(sb)
	}
	// Invalidate before changing the live selector. Never republish the old
	// address on cancellation or compensation without a fresh measurement.
	guard, err := beginGuardRefresh(s.Paths, &next, ports.BrowserSocks)
	if err != nil {
		return LinesReport{}, fmt.Errorf("无法清除旧的浏览器预期出口：%w", err)
	}
	finishGuard := func(probe ExitIPInfo) {
		if guard.complete(sb, probe) {
			log("隔离标识的预期出口已按新线路更新")
		} else {
			log("浏览器预期出口未核实，请重新检测")
		}
	}
	verifiedReport := func(probe ExitIPInfo) (LinesReport, error) {
		report, err := s.linesReport(sb)
		if err == nil {
			report.Verification = lineVerification(probe)
			// Both kernels already validated the selected route before commit.
			report.RouteState = reportRouteState(sb.Status, (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && probe.OK)
		}
		return report, err
	}
	probeSwitch := s.probeLineSwitchCandidate
	if mode == LineModeManual && next.lineMutationID == "" {
		probeSwitch = s.probeManualLineSwitch
	}
	if running && before.Proxy.ActualKernel == KernelClash {
		s.invalidateSandboxExit(sb.ID)
		clashNode := s.clashNameOf(&next, egress.ID)
		if clashNode == "" {
			return LinesReport{}, fmt.Errorf("%w: 这条线路的分享链接解不开，内核里没有它的节点，先在出口页用能解开的链接重建（%s）", ErrInvalid, egress.ID)
		}
		restartedProxy := false
		if pool, perr := s.poolEgresses(&next); perr == nil && !xraySidecarsHealthy(s.Paths.BrowserDir(sb.ID), pool) {
			log("Xray 节点进程缺失，重新拉起宿主代理后再切线路")
			if err := StopProxyAt(s.Paths.BrowserDir(sb.ID)); err != nil {
				return LinesReport{}, fmt.Errorf("sbx: 本机代理切换线路未生效：%w", err)
			}
			if err := s.startProxy(ctx, &next, log); err != nil {
				rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
				old := *sb
				rerr := s.startProxy(rctx, &old, log)
				rcancel()
				if rerr != nil {
					return LinesReport{}, fmt.Errorf("sbx: 本机代理切换线路未生效（degraded，旧代理恢复失败：%v）：%w", rerr, err)
				}
				return LinesReport{}, fmt.Errorf("sbx: 本机代理切换线路未生效，已恢复旧代理：%w", err)
			}
			restartedProxy = true
		}
		bindCtx := ctx
		if restartedProxy {
			// The new process is already serving the candidate. Even on
			// caller cancellation, bind it so compensation can proceed.
			var done context.CancelFunc
			bindCtx, done = context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
		}
		selector, err := s.bindLineSelector(bindCtx, sb, &next, ports, expectedRev)
		if err != nil {
			if restartedProxy {
				return LinesReport{}, fmt.Errorf("重启后无法确认运行线路（degraded）：%w", err)
			}
			return LinesReport{}, fmt.Errorf("线路切换前核验失败：%w", err)
		}
		if !restartedProxy {
			if err := selector.selectNext(ctx); err != nil {
				return LinesReport{}, err
			}
		}
		// Verify REAL traffic through this specific sandbox proxy before committing:
		// strict probe, no cache, no independent egress fallback. A healthy node with
		// a broken sandbox path must fail here.
		s.invalidateSandboxExit(sb.ID)
		probe := probeSwitch(ctx, &next)
		if probe.OK {
			if err := s.verifyLaunchRoute(&next, ports); err != nil {
				probe.OK = false
				probe.Error = "切线后代理归属或实际出口发生变化"
			}
		}
		if !probe.OK {
			return LinesReport{}, selector.compensate(fmt.Errorf("sbx: 新线路沙箱真实代理探测失败：%s", firstNonEmpty(probe.Error, "出口不可达")))
		}
		if err := selector.check(ctx); err != nil {
			return LinesReport{}, selector.compensate(err)
		}
		if err := s.commitLineSelection(&next, mode, expectedRev); err != nil {
			return LinesReport{}, selector.compensate(fmt.Errorf("线路选择写入失败：%w", err))
		}
		*sb = next
		s.invalidateSandboxExit(sb.ID)
		s.flushProxyTraffic(sb)
		finishGuard(probe)
		log(fmt.Sprintf("线路已切换到 %s（%s）", egress.Name, egress.ID))
		return verifiedReport(probe)
	}
	if !running {
		if err := ctx.Err(); err != nil {
			return LinesReport{}, err
		}
		if err := s.commitLineSelection(&next, mode, expectedRev); err != nil {
			return LinesReport{}, err
		}
		*sb = next
		s.invalidateSandboxExit(sb.ID)
		return s.linesReport(sb)
	}
	sw := singboxLineSwitch{s: s, original: sb, before: before, ports: ports}
	probe, err := sw.run(ctx, &next, egress, mode, probeSwitch)
	if err != nil {
		return LinesReport{}, err
	}
	*sb = next
	s.invalidateSandboxExit(sb.ID)
	finishGuard(probe)
	log(fmt.Sprintf("宿主代理已按新线路重启：%s（%s）", egress.Name, egress.ID))
	return verifiedReport(probe)
}

// commitLineSelection performs the atomic active/mode/revision/mutation
// commit. expectedRev is the numeric counter frozen before the runtime
// switch; -1 disables the fence for legacy callers without a token.
func (s *Service) commitLineSelection(sb *Sandbox, mode string, expectedRev int) error {
	active := sb.CustomEgressID
	_, _, err := s.Store.CommitLineState(LineStateCommit{
		SandboxID:        sb.ID,
		ActiveEgressID:   &active,
		EgressLabel:      sb.EgressLabel,
		ProxyConfigJSON:  sb.ProxyConfigJSON,
		Mode:             mode,
		ExpectedRevision: expectedRev,
		MutationID:       sb.lineMutationID,
	})
	return err
}

// SetLineMode 设置线路池的选择方式。
func (s *Service) SetLineMode(id, mode string) (LinesReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	sb, release, err := s.lockNetworkEdit(id, "set-line-mode")
	if err != nil {
		return LinesReport{}, err
	}
	defer release()
	switch mode {
	case LineModeManual, LineModeAuto:
	default:
		// Code Sandbox 对未知取值的说法就是这一句。
		return LinesReport{}, fmt.Errorf("%w: 线路池选择模式无效（%s）", ErrInvalid, mode)
	}
	if err := s.Store.SetLineMode(sb.ID, mode); err != nil {
		return LinesReport{}, err
	}
	return s.linesReport(sb)
}

// autoSelectLine 在自动模式下按顺序试线路，第一条连得上的成为生效线路。全部连不上
// 时保留原线路并报出来（"线路连不上出口"），沙箱不会因此改走本机网络。成功切换时
// 保持 auto 模式并就地更新 sb；失败不写数据库、不改变当前线路。
func (s *Service) autoSelectLine(ctx context.Context, sb *Sandbox, log func(string)) (string, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	if log == nil {
		log = func(string) {}
	}
	if err := ctx.Err(); err != nil {
		return sb.CustomEgressID, err
	}
	rev := s.expectedLineRevision(sb.ID)
	mode, err := s.Store.lineMode(sb.ID)
	if err != nil || mode != LineModeAuto {
		return sb.CustomEgressID, err
	}
	if rev < 0 {
		return sb.CustomEgressID, ErrLineRevisionConflict
	}
	ids, err := s.Store.listLineIDs(sb.ID)
	if err != nil {
		return sb.CustomEgressID, err
	}
	if len(ids) == 0 {
		return sb.CustomEgressID, nil
	}
	sort.SliceStable(ids, func(i, j int) bool { return ids[i] == sb.CustomEgressID && ids[j] != sb.CustomEgressID })
	var lastErr error
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return sb.CustomEgressID, err
		}
		if s.expectedLineRevision(sb.ID) != rev {
			return sb.CustomEgressID, ErrLineRevisionConflict
		}
		if uerr := s.EgressUsable(id); uerr != nil {
			log(fmt.Sprintf("线路 %s 不可用：%v", id, uerr))
			lastErr = uerr
			continue
		}
		result, cerr := s.checkAutomaticEgress(ctx, id)
		if err := ctx.Err(); err != nil {
			return sb.CustomEgressID, err
		}
		if s.expectedLineRevision(sb.ID) != rev {
			return sb.CustomEgressID, ErrLineRevisionConflict
		}
		if cerr != nil || !result.OK || result.IP == "" {
			log(fmt.Sprintf("线路 %s 连不上出口，换下一条", id))
			if cerr != nil {
				lastErr = cerr
			} else {
				lastErr = fmt.Errorf("线路 %s 出口检测失败：%s", id, result.Error)
			}
			continue
		}
		if id == sb.CustomEgressID {
			log(fmt.Sprintf("自动选择线路 %s（%s）", id, result.IP))
			return id, nil
		}
		egress, gerr := s.Store.GetEgress(id)
		if gerr != nil {
			lastErr = gerr
			continue
		}
		if _, serr := s.applyLineSwitchAt(ctx, sb, egress, LineModeAuto, rev, log); serr != nil {
			log(fmt.Sprintf("线路 %s 切换失败：%v", id, serr))
			lastErr = serr
			continue
		}
		log(fmt.Sprintf("自动选择线路 %s（%s）", id, result.IP))
		return id, nil
	}
	log("线路连不上出口：保持原线路，沙箱不会改走本机网络")
	if lastErr == nil {
		lastErr = fmt.Errorf("所有线路均不可用")
	}
	return sb.CustomEgressID, lastErr
}
