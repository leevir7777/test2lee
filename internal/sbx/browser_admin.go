package sbx

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// BrowserStatus describes the sandbox's fingerprint browser on the host.
type BrowserStatus struct {
	SandboxID     string `json:"sandbox_id"`
	Open          bool   `json:"open"`
	PID           int    `json:"pid"`
	ProfileDir    string `json:"profile_dir"`
	ProfileBytes  int64  `json:"profile_bytes"`
	CacheBytes    int64  `json:"cache_bytes"`
	ProfileExists bool   `json:"profile_exists"`
	// Ready requires the private connection. Open alone blocks profile changes.
	Ready bool `json:"ready"`
	// Unknown 保留原语义：归属/命令行/创建时间无法确认。
	Unknown bool `json:"unknown,omitempty"`
	// Pending 是 P0-04 新增：关闭等待期间退出查询失败、或关闭超时仍未确认
	// 退出。此时 PID 记录保留，清理/导入书签等危险操作同样拒绝。
	Pending bool `json:"pending,omitempty"`
	// Closing 表示一次关闭操作正在进行（内存阶段标记）。
	Closing bool `json:"closing,omitempty"`
	// Phase 是跨进程持久化的关闭阶段：closing|pending|failed|closed。
	Phase string `json:"phase,omitempty"`
	// OperationID/Revision/StateUpdatedAt/CloseReason 来自持久状态文件，
	// 供 UI 展示一次具体关闭操作的身份、版本与失败原因。
	OperationID    string `json:"operation_id,omitempty"`
	Revision       int    `json:"revision,omitempty"`
	StateUpdatedAt string `json:"state_updated_at,omitempty"`
	CloseReason    string `json:"close_reason,omitempty"`
	// Closed 表示本轮查询确认进程已退出并已清理关闭记录。
	Closed bool `json:"closed,omitempty"`
	// StatePersistError 保留关闭状态写入/清理失败的可诊断信息（磁盘/权限/
	// 锁冲突等）。业务关闭结果与持久化失败分开记录，前端据此提示人工处理。
	StatePersistError string `json:"state_persist_error,omitempty"`
	// Capabilities 是统一的前端能力门控（由纯函数计算），避免各页面分别用
	// Open/Unknown/Pending/Phase 推断而出现“未确认却显示空书签/可导入”。
	Capabilities BrowserCapabilities `json:"capabilities"`
}

// BrowserCapabilities describes what the UI may safely offer for a browser
// observation. Backend handlers still re-validate; this is only presentation.
type BrowserCapabilities struct {
	// CanMutateProfile covers bookmark import, clear-data and other writes
	// that require a confirmed-closed, stable profile.
	CanMutateProfile bool `json:"can_mutate_profile"`
	CanRestart       bool `json:"can_restart"`
	CanClose         bool `json:"can_close"`
	// BookmarksReliable is false when state is unknown/pending/closing: the
	// bookmarks file may be stale or locked, so the UI must not show a
	// definitive "0 bookmarks" or enable import/export-as-current.
	BookmarksReliable bool   `json:"bookmarks_reliable"`
	StateLabel        string `json:"state_label"`
}

// browserActiveClosePhases are the durable phases that mean a close is not
// confirmed and profile mutation must be refused.
func browserActiveClosePhase(phase string) bool {
	switch phase {
	case BrowserPhaseClosing, BrowserPhasePending, BrowserPhaseFailed:
		return true
	}
	return false
}

// browserCapabilities normalizes a BrowserStatus into UI actions. It is pure
// so the same gating can be unit-tested without a running browser.
func browserCapabilities(st BrowserStatus) BrowserCapabilities {
	activeClose := st.Closing || st.Pending || browserActiveClosePhase(st.Phase)
	uncertain := st.Unknown || st.Pending
	mutate := !st.Open && !uncertain && !activeClose
	label := "未知"
	switch {
	case st.Open:
		label = "运行中"
	case st.Phase == BrowserPhaseFailed:
		label = "关闭失败"
	case st.Closing || st.Phase == BrowserPhaseClosing:
		label = "关闭中"
	case st.Pending || st.Phase == BrowserPhasePending:
		label = "关闭结果确认中"
	case st.Unknown:
		label = "状态未知"
	case st.Closed || st.Phase == BrowserPhaseClosed:
		label = "已关闭"
	}
	return BrowserCapabilities{
		CanMutateProfile:  mutate,
		CanRestart:        mutate,
		CanClose:          !st.Closed,
		BookmarksReliable: !st.Open && !uncertain && !st.Closing && !browserActiveClosePhase(st.Phase),
		StateLabel:        label,
	}
}

// browserCloseMark 是关闭流程的内存阶段标记（持久身份仍在 browser.pid）。
type browserCloseMark struct {
	Closing      bool
	Pending      bool
	Reason       string
	PersistError string
	At           time.Time
}

func (s *Service) setBrowserCloseMark(id string, m *browserCloseMark) {
	if m == nil {
		s.browserCloseMarks.Delete(id)
		return
	}
	s.browserCloseMarks.Store(id, m)
}

func (s *Service) browserCloseMark(id string) *browserCloseMark {
	v, ok := s.browserCloseMarks.Load(id)
	if !ok {
		return nil
	}
	m, _ := v.(*browserCloseMark)
	return m
}

// browserProfileStateAt 是可被测试注入的进程身份查询接缝。返回：
// 1=本 profile 的存活进程；0=确认已退出/被复用/外进程；-1=查询失败或信息
// 缺失（Unknown/Pending），调用方不得当成已退出。
var browserProfileStateAt = processProfileStateAt

func browserProfileDir(p Paths, id string) string {
	return filepath.Join(p.BrowserDir(id), "fingerprint-profile")
}

// removeBrowserPIDRecord removes browser.pid, treating a missing file as
// success. Other removal errors are returned so callers can surface them
// instead of silently dropping the PID evidence.
func removeBrowserPIDRecord(workDir string) error {
	err := os.Remove(filepath.Join(workDir, browserPIDFile))
	if err != nil && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

var browserCacheDirs = []string{"Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "GrShaderCache", "ShaderCache", "GraphiteDawnCache"}

// browserCloseWait is a test-injectable bounded wait for a recorded browser
// process to exit after termination. Production behavior remains 8 seconds.
var browserCloseWait = 8 * time.Second

// killBrowserProcess is the process-termination seam used by close logic.
var killBrowserProcess = killPID

// BrowserStatusFor reports whether the sandbox browser is open and how much
// disk its profile and caches use.
func (s *Service) BrowserStatusFor(id string) (BrowserStatus, error) {
	sb, err := s.get(id)
	if err != nil {
		return BrowserStatus{}, err
	}
	st, err := s.browserProcessSnapshot(sb.ID)
	if err != nil {
		return BrowserStatus{}, err
	}
	if st.ProfileExists {
		st.ProfileBytes = dirSize(st.ProfileDir)
	}
	def := filepath.Join(st.ProfileDir, "Default")
	for _, d := range browserCacheDirs {
		st.CacheBytes += dirSize(filepath.Join(def, d))
	}
	return st, nil
}

// The workbench polls by exact ID. Avoid reading login data, initializing
// missing fingerprints or walking profile and cache trees on each focus.
func (s *Service) browserProcessStatusFor(ctx context.Context, id string) (BrowserStatus, error) {
	var sandboxID string
	if err := s.Store.db.QueryRowContext(ctx, "SELECT id FROM sandboxes WHERE id=?", id).Scan(&sandboxID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BrowserStatus{}, ErrNotFound
		}
		return BrowserStatus{}, err
	}
	return s.browserProcessSnapshot(sandboxID)
}

// Both views use the same process ownership, close state and capability checks.
// This helper accepts a canonical ID already resolved by the caller.
func (s *Service) browserProcessSnapshot(id string) (BrowserStatus, error) {
	return s.browserSnapshot(id, true)
}
func (s *Service) browserSnapshot(id string, includeMirror bool) (BrowserStatus, error) {
	ports, portsErr := s.Paths.LookupPorts(id)
	if portsErr != nil && !errors.Is(portsErr, ErrPortsNotAllocated) {
		return BrowserStatus{}, portsErr
	}
	workDir := s.Paths.BrowserDir(id)
	profile := browserProfileDir(s.Paths, id)
	st := BrowserStatus{SandboxID: id, ProfileDir: profile}
	recorded, recCreated := browserRecord(workDir)
	uncertain := false
	if recorded > 0 {
		switch browserProfileStateAt(recorded, profile, recCreated) {
		case 1:
			st.Open, st.PID = true, recorded
			st.Ready = browserLocaleReady(workDir, recorded, ports.Debug)
		case -1:
			// 查询失败/权限不足/创建时间读不到：不能当成已退出，也不能静默删记录。
			st.Unknown = true
			uncertain = true
		}
	}
	if !st.Open && ports.Debug > 0 {
		if owner := debugPortOwnerPID(ports.Debug); owner > 0 {
			switch processProfileState(owner, profile) {
			case 1:
				st.Open, st.PID = true, owner // Legacy browser, never authorize reuse.
			case -1:
				st.Unknown = true
				uncertain = true
			}
		} else if portsOpen(ports.Debug) {
			// 端口在监听但属主查询为空（权限/WMI 异常）：归属未知。
			st.Unknown = true
			uncertain = true
		}
	}
	// A recorded PID whose live image is still a browser executable but whose
	// command line cannot be read must not be treated as "closed".
	if !st.Open && !st.Unknown && recorded > 0 && processAlive(recorded) && processExecutablePath(recorded) != "" && browserProfileStateAt(recorded, profile, recCreated) == 0 {
		exe := strings.ToLower(filepath.Base(processExecutablePath(recorded)))
		for _, b := range []string{"chrome", "msedge", "brave", "chromium"} {
			if strings.Contains(exe, b) {
				st.Unknown = true
				uncertain = true
				break
			}
		}
	}
	if !st.Open && !st.Unknown {
		busy, e := browserJobBusy(workDir)
		if e != nil {
			st.Unknown = true
			uncertain = true
		} else if busy {
			st.Pending = true
			st.Open = true
		}
	}
	// Durable cross-process close evidence. A corrupt state file is unknown
	// and must not be silently deleted or treated as closed.
	persisted, perr := loadBrowserCloseState(workDir)
	if perr != nil {
		st.Unknown = true
		uncertain = true
		st.CloseReason = perr.Error()
	}
	if persisted != nil {
		st.Phase = persisted.Phase
		st.OperationID = persisted.OperationID
		st.Revision = persisted.Revision
		st.StateUpdatedAt = persisted.UpdatedAt
		if persisted.Reason != "" {
			st.CloseReason = persisted.Reason
		}
	}
	if uncertain {
		// 身份查询不确定时，关闭结果也无法确认，UI 按 Pending 展示并阻止危险操作。
		st.Pending = true
	}
	// 内存阶段标记只作为同进程等待者的快速镜像；持久文件才是跨进程事实源。
	if m := s.browserCloseMark(id); includeMirror && m != nil {
		st.Closing = st.Closing || m.Closing
		if m.Pending {
			st.Pending = true
			st.Unknown = true
		}
		// 持久化失败等诊断信息优先从内存标记透出（状态文件可能因磁盘故障
		// 根本没写成，此时没有 persisted.Reason 可读）。
		if m.Reason != "" && st.CloseReason == "" {
			st.CloseReason = m.Reason
		}
		if m.PersistError != "" {
			st.StatePersistError = m.PersistError
		}
	}
	activeClose := persisted != nil &&
		(persisted.Phase == BrowserPhaseClosing || persisted.Phase == BrowserPhasePending || persisted.Phase == BrowserPhaseFailed)
	if activeClose {
		// GET/status is strictly read-only. It reports the durable phase and
		// uncertainty but never deletes browser.pid or browser-close-state.json.
		// Convergence is performed by the authorized close/reconcile worker
		// under the profile lock and optimistic operation/revision CAS.
		st.Pending = true
		if persisted.Phase == BrowserPhaseClosing {
			st.Closing = true
		}
		if uncertain {
			st.Unknown = true
		}
	} else if !st.Open && !st.Unknown {
		st.Closed = true
		if st.Phase == "" {
			st.Phase = BrowserPhaseClosed
		}
	}
	if fi, err := os.Stat(profile); err == nil && fi.IsDir() {
		st.ProfileExists = true
	}
	st.Capabilities = browserCapabilities(st)
	return st, nil
}

// ReconcileBrowserCloseState is the authorized convergence worker for a
// durable close record. GET/status probes must not mutate files; this method
// takes the profile operation lock, positively verifies absence, and clears
// PID/state only through operation/revision and process-identity CAS.
func (s *Service) ReconcileBrowserCloseState(id string) (BrowserStatus, error) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	sb, err := s.get(id)
	if err != nil {
		return BrowserStatus{}, err
	}
	workDir := s.Paths.BrowserDir(sb.ID)
	unlock, lockErr := acquireBrowserProfileLock(workDir, "browser-reconcile", "")
	if lockErr != nil {
		return BrowserStatus{}, lockErr
	}
	defer func() { _ = unlock() }()

	st, err := s.BrowserStatusFor(sb.ID)
	if err != nil {
		return BrowserStatus{}, err
	}
	active := st.Pending || st.Closing ||
		st.Phase == BrowserPhaseClosing || st.Phase == BrowserPhasePending || st.Phase == BrowserPhaseFailed
	if active && !st.Open && !st.Unknown {
		pid, created := browserRecord(workDir)
		identity := &browserProcessIdentity{PID: pid, CreatedAtMS: created}
		if cerr := clearBrowserEvidenceCAS(workDir, identity, st.OperationID, st.Revision); cerr != nil {
			if errors.Is(cerr, ErrBrowserEvidenceSuperseded) {
				return st, cerr
			}
			persistErr := fmt.Errorf("%w：浏览器进程已确认退出，但关闭证据清理失败：%v", ErrBrowserStatePersist, cerr)
			s.setBrowserCloseMark(sb.ID, &browserCloseMark{
				Pending:      true,
				Reason:       "浏览器进程已退出，但 PID/关闭状态清理失败",
				PersistError: persistErr.Error(),
			})
			if refreshed, rerr := s.BrowserStatusFor(sb.ID); rerr == nil {
				st = refreshed
			}
			return st, persistErr
		}
		s.setBrowserCloseMark(sb.ID, nil)
	}
	return s.BrowserStatusFor(sb.ID)
}

// CloseBrowser closes only processes proven to belong to this sandbox's
// browser profile (pid record and port owner are both verified through the
// process command line). A foreign process on the debug port is never killed.
func (s *Service) CloseBrowser(ctx context.Context, id string) error {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	return s.closeBrowserLocked(ctx, id)
}

func (s *Service) closeBrowserLocked(ctx context.Context, id string) error {
	// On macOS a managed browser is closed through its inherited pipe.
	// Use the same ownership and exit checks for Close, Restart and Stop.
	return s.closeBrowserWithPolicy(ctx, id, !usesLima, nil)
}

func (s *Service) requestBrowserShutdown(ctx context.Context, id string, confirm func(string) bool) error {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	return s.closeBrowserWithPolicy(ctx, id, false, confirm)
}
func (s *Service) closeBrowserWithPolicy(ctx context.Context, id string, allowForce bool, confirm func(string) bool) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	op := s.BeginOp("browser-close", sb.ID, "关闭 "+sb.Name+" 的浏览器")
	ports, _ := s.Paths.LookupPorts(sb.ID)
	workDir := s.Paths.BrowserDir(sb.ID)
	profile := browserProfileDir(s.Paths, sb.ID)
	operationID := randomHex(12)
	// Cross-process serialization: open/close/clear/import for the same profile
	// share one lock. Another CLI/GUI/worker closing the profile must not kill
	// or remove state concurrently.
	unlock, lockErr := acquireBrowserProfileLock(workDir, "browser-close", operationID)
	if lockErr != nil {
		s.FinishOp(op, lockErr, "另一个进程正在操作该浏览器资料")
		return lockErr
	}
	defer func() { _ = unlock() }()
	s.setBrowserCloseMark(sb.ID, &browserCloseMark{Closing: true, At: time.Now()})
	identity := &browserProcessIdentity{}
	if pid, created := browserRecord(workDir); pid > 0 {
		identity.PID = pid
		identity.CreatedAtMS = created
		identity.ExePath = processExecutablePath(pid)
	}
	// earlierPersistErr 记录启动时 Closing 写入失败。若后续 Pending/Failed
	// 写入成功，说明持久化已恢复，该瞬时错误被覆盖（置 nil）；若最终写入也
	// 失败，则随业务错误一并返回，绝不静默吞掉。
	var earlierPersistErr error
	closeRevision := 0
	clearCloseEvidence := func() error {
		return clearBrowserEvidenceCAS(workDir, identity, operationID, closeRevision)
	}
	// finishCloseFailure 是 Pending/Failed 终态的统一收尾：先保留业务错误，
	// 再尝试持久化；持久化失败时用 errors.Join 附带明确说明与可诊断信息，
	// 同时写入内存标记，保证同进程查询/重试也能看到“状态未能持久化”。
	finishCloseFailure := func(cause error, phase, reason string) error {
		if reason == "" {
			reason = cause.Error()
		}
		// 保留人工可读的业务说明（如“请求已取消但退出未确认”），避免持久化
		// 失败拼接时只留下底层 context.Canceled 而丢失业务语境。
		businessErr := cause
		if reason != cause.Error() {
			businessErr = fmt.Errorf("%s: %w", reason, cause)
		}
		finalErr := businessErr
		persistMsg := ""
		_, perr := s.persistBrowserPhase(sb, workDir, phase, reason, operationID, identity)
		if perr != nil {
			persistMsg = perr.Error()
			finalErr = errors.Join(businessErr, perr, earlierPersistErr)
			reason = finalErr.Error()
		} else {
			earlierPersistErr = nil
		}
		s.setBrowserCloseMark(sb.ID, &browserCloseMark{
			Pending:      true,
			Reason:       reason,
			PersistError: persistMsg,
			At:           time.Now(),
		})
		s.FinishOp(op, finalErr, "")
		return finalErr
	}
	// finishConfirmedExit 用于已 positively 确认进程退出的分支：业务结果是
	// 关闭成功，但 PID/状态清理失败时不得谎报干净成功，返回持久化错误并保留
	// 可恢复状态，供下次查询 reconcile 或人工清理。
	finishConfirmedExit := func(detail string) error {
		if cerr := clearCloseEvidence(); cerr != nil {
			finalErr := fmt.Errorf("%w：浏览器进程已确认退出，但关闭记录清理失败（%v）；请检查目录权限/磁盘后重试，或手动删除 %s 下的 %s 与 %s",
				ErrBrowserStatePersist, cerr, workDir, browserPIDFile, browserStateFile)
			s.setBrowserCloseMark(sb.ID, &browserCloseMark{
				Pending:      true,
				Reason:       finalErr.Error(),
				PersistError: cerr.Error(),
				At:           time.Now(),
			})
			s.FinishOp(op, finalErr, "")
			return finalErr
		}
		s.setBrowserCloseMark(sb.ID, nil)
		s.FinishOp(op, nil, detail)
		return nil
	}
	// Durable "closing" evidence before any kill/query, so a crash or a
	// cancelled HTTP request still leaves a cross-process visible state.
	if closingState, perr := s.persistBrowserPhase(sb, workDir, BrowserPhaseClosing, "", operationID, identity); perr != nil {
		earlierPersistErr = perr
	} else if closingState != nil {
		closeRevision = closingState.Revision
	}
	pids := map[int]bool{}
	pidCreated := map[int]int64{}
	unknown := false
	if pid, created := browserRecord(workDir); pid > 0 {
		switch browserProfileStateAt(pid, profile, created) {
		case 1:
			pids[pid] = true
			pidCreated[pid] = created
		case -1:
			unknown = true
		}
	}
	if ports.Debug > 0 {
		if owner := debugPortOwnerPID(ports.Debug); owner > 0 {
			switch processProfileState(owner, profile) {
			case 1:
				pids[owner] = true
				pidCreated[owner] = processCreationUnix(owner)
			case -1:
				unknown = true
			}
		}
	}
	// BrowserStatusFor also marks a live browser image as unknown when the
	// recorded PID cannot be matched to this profile (for example a reused
	// PID or another browser instance). Closing must not treat that as a
	// cleanly stopped sandbox browser or delete the record.
	if !unknown {
		if st, serr := s.BrowserStatusFor(id); serr == nil && st.Unknown {
			unknown = true
		}
	}
	// browserExitPoll 三态轮询：
	//   own=true, uncertain=false ：确认仍有属于本 profile 的进程存活；
	//   own=false, uncertain=false：确认已退出/记录已过期（PID 复用或外进程）；
	//   uncertain=true：查询失败/身份缺失，不能判定退出，必须继续等并保留记录。
	browserExitPoll := func() (own bool, uncertain bool) {
		if pid, created := browserRecord(workDir); pid > 0 {
			switch browserProfileStateAt(pid, profile, created) {
			case 1:
				own = true
			case -1:
				uncertain = true
			}
		}
		for pid := range pids {
			if created, ok := pidCreated[pid]; ok {
				switch browserProfileStateAt(pid, profile, created) {
				case 1:
					own = true
				case -1:
					uncertain = true
				}
			} else if processAlive(pid) {
				switch processProfileState(pid, profile) {
				case 1:
					own = true
				case -1:
					uncertain = true
				}
			}
		}
		if ports.Debug > 0 {
			if owner := debugPortOwnerPID(ports.Debug); owner > 0 {
				switch processProfileState(owner, profile) {
				case 1:
					own = true
				case -1:
					uncertain = true
				}
			}
		}
		return
	}
	pendingCloseError := func(cause error) error {
		// 关闭结果未确认：保留 browser.pid 与持久 pending 状态，返回明确错误；
		// 若 pending 落盘失败，错误中必须附带“状态未能持久化”，不得静默。
		return finishCloseFailure(cause, BrowserPhasePending, cause.Error())
	}
	if unknown {
		err := errors.New("无法确认记录的浏览器进程归属，未结束任何进程，PID 记录已保留，请稍后重试或人工核对")
		return pendingCloseError(err)
	}
	if own, uncertain := browserExitPoll(); !own && !uncertain {
		// 确认没有属于本 profile 的存活进程：清过期 PID 与关闭状态记录；
		// 清理失败时返回持久化错误并保留可恢复状态，不谎报已干净关闭。
		if err := closeOrphanBrowser(ctx, sb, workDir, profile, confirm); err != nil {
			return pendingCloseError(err)
		}
		return finishConfirmedExit("浏览器未在运行")
	}
	if !allowForce {
		if len(pids) != 1 {
			return pendingCloseError(errors.New("无法唯一核对浏览器主进程，请关闭对应浏览器后重试"))
		}
		for pid := range pids {
			if err := shutdownBrowserTree(ctx, sb, workDir, profile, pid, pidCreated[pid], confirm); err != nil {
				return pendingCloseError(err)
			}
		}
		if own, uncertain := browserExitPoll(); own || uncertain {
			return pendingCloseError(errors.New("浏览器尚未确认退出，请关闭对应浏览器后重试"))
		}
		return finishConfirmedExit("浏览器进程已退出")
	}
	killErrs := []string{}
	for pid := range pids {
		// Let a confirmed Chromium window commit History, downloads and
		// profile preferences. Killing the tree immediately loses recent writes.
		if strings.EqualFold(filepath.Base(processExecutablePath(pid)), "chrome.exe") || macBrowserPath(processExecutablePath(pid)) != "" {
			if ctx.Err() != nil {
				return pendingCloseError(ctx.Err())
			}
			if browserProfileStateAt(pid, profile, pidCreated[pid]) != 1 {
				continue
			}
			_ = gracefulDesktopTree(pid)
			continue
		}
		if err := killBrowserProcess(pid); err != nil && processAlive(pid) {
			killErrs = append(killErrs, fmt.Sprintf("PID %d 结束失败：%v", pid, err))
		}
	}
	deadline := time.Now().Add(browserCloseWait)
	for time.Now().Before(deadline) {
		own, uncertain := browserExitPoll()
		if !own {
			if uncertain {
				// 查询失败时不能当已退出：继续等待，直到超时由上层返回 Pending。
			} else {
				break
			}
		}
		select {
		case <-ctx.Done():
			err := ctx.Err()
			// HTTP/请求上下文取消不是退出确认：必须保留 pending 持久状态，
			// 不能清空标记，否则另一个进程会误以为浏览器已关闭。pending 写
			// 失败时把持久化错误并入返回值，避免只报 context.Canceled 而
			// 掩盖“跨进程状态未保存”。
			reason := "关闭请求被取消，但浏览器是否退出尚未确认：" + err.Error()
			return finishCloseFailure(err, BrowserPhasePending, reason)
		case <-time.After(120 * time.Millisecond):
		}
	}
	own, uncertain := browserExitPoll()
	if !own && !uncertain {
		return finishConfirmedExit("浏览器进程已退出")
	}
	if uncertain {
		return pendingCloseError(errors.New("浏览器关闭结果无法确认：等待期间进程身份/退出查询失败（可能权限不足或 WMI 异常），PID 记录已保留、未删除；请稍后重试，或人工核对 PID/可执行路径后手动结束进程"))
	}
	// 仍确认 Own 存活时，定向强制结束（仅对已证明属于本 profile 的进程）。
	if owner := debugPortOwnerPID(ports.Debug); owner > 0 && processProfileState(owner, profile) == 1 {
		if err := killBrowserProcess(owner); err != nil && processAlive(owner) {
			killErrs = append(killErrs, fmt.Sprintf("PID %d 强制结束失败：%v", owner, err))
		}
		pids[owner] = true
	}
	if pid, created := browserRecord(workDir); pid > 0 && browserProfileStateAt(pid, profile, created) == 1 {
		if err := killBrowserProcess(pid); err != nil && processAlive(pid) {
			killErrs = append(killErrs, fmt.Sprintf("PID %d 强制结束失败：%v", pid, err))
		}
	}
	time.Sleep(500 * time.Millisecond)
	own, uncertain = browserExitPoll()
	if !own && !uncertain {
		return finishConfirmedExit("浏览器进程已退出")
	}
	if uncertain {
		return pendingCloseError(errors.New("浏览器关闭结果无法确认：强制结束后仍无法确认进程退出（查询失败），PID 记录已保留；请人工核对后重试或手动结束"))
	}
	// 确认 Own 仍存活：保留 PID 与持久 failed 状态，返回明确失败，不报告成功、不删文件；
	// failed 落盘失败时错误必须附带持久化失败说明。
	var failErr error
	if len(killErrs) > 0 {
		failErr = fmt.Errorf("浏览器进程仍在运行，未能关闭：%s", strings.Join(killErrs, "；"))
	} else {
		failErr = errors.New("浏览器进程仍在运行，请稍后重试或手动结束该浏览器进程")
	}
	return finishCloseFailure(failErr, BrowserPhaseFailed, failErr.Error())
}

// RestartBrowser closes and reopens the sandbox's fingerprint browser.
func (s *Service) RestartBrowser(ctx context.Context, id string, log func(string)) (Ports, error) {
	if s.launchDisabled {
		return Ports{}, ErrDesktopRequired
	}
	if log == nil {
		log = func(string) {}
	}
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	sb, err := s.get(id)
	if err != nil {
		return Ports{}, err
	}
	op := s.BeginOp("browser-restart", sb.ID, "重启 "+sb.Name+" 的浏览器")
	log("正在关闭浏览器 …")
	if err := s.closeBrowserLocked(ctx, sb.ID); err != nil {
		s.FinishOp(op, err, "")
		return Ports{}, err
	}
	log("正在重新打开浏览器 …")
	ports, err := s.openBrowserLocked(ctx, sb.ID, log)
	s.FinishOp(op, err, "")
	if err != nil {
		return ports, err
	}
	log("浏览器已重启")
	return ports, nil
}

// ClearBrowserDataResult reports what a cache/data cleanup removed.
type ClearBrowserDataResult struct {
	Mode          string `json:"mode"`
	RemovedBytes  int64  `json:"removed_bytes"`
	FreedFiles    int    `json:"freed_files"`
	KeptBookmarks bool   `json:"kept_bookmarks"`
	ProfileReset  bool   `json:"profile_reset"`
}

// ClearBrowserData removes browser caches (mode=cache) or resets the whole
// profile (mode=reset). The browser must be closed first. In reset mode
// keepBookmarks copies Default/Bookmarks aside and restores it afterwards.
func (s *Service) ClearBrowserData(id, mode string, keepBookmarks bool) (ClearBrowserDataResult, error) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	sb, err := s.get(id)
	if err != nil {
		return ClearBrowserDataResult{}, err
	}
	return s.clearBrowserDataLocked(sb, mode, keepBookmarks)
}

func (s *Service) clearBrowserDataLocked(sb *Sandbox, mode string, keepBookmarks bool) (ClearBrowserDataResult, error) {
	workDir := s.Paths.BrowserDir(sb.ID)
	unlock, lockErr := acquireBrowserProfileLock(workDir, "browser-clear", "")
	if lockErr != nil {
		return ClearBrowserDataResult{}, lockErr
	}
	defer func() { _ = unlock() }()
	if mode != "cache" && mode != "reset" {
		return ClearBrowserDataResult{}, fmt.Errorf("%w: 清理模式无效（%s）", ErrInvalid, mode)
	}
	st, err := s.BrowserStatusFor(sb.ID)
	if err != nil {
		return ClearBrowserDataResult{}, err
	}
	if err := browserMutationBlocked(st); err != nil {
		return ClearBrowserDataResult{}, err
	}
	profile := browserProfileDir(s.Paths, sb.ID)
	if mode == "cache" {
		res := ClearBrowserDataResult{Mode: mode}
		def := filepath.Join(profile, "Default")
		for _, name := range browserCacheDirs {
			dir := filepath.Join(def, name)
			size, files := countDir(dir)
			if err := os.RemoveAll(dir); err == nil {
				res.RemovedBytes += size
				res.FreedFiles += files
			} else {
				return res, fmt.Errorf("清理缓存 %s 失败: %w", name, err)
			}
		}
		// Chromium top-level caches too.
		for _, name := range []string{"ShaderCache", "GrShaderCache", "GraphiteDawnCache"} {
			dir := filepath.Join(profile, name)
			size, files := countDir(dir)
			if err := os.RemoveAll(dir); err == nil {
				res.RemovedBytes += size
				res.FreedFiles += files
			} else {
				return res, fmt.Errorf("清理缓存 %s 失败: %w", name, err)
			}
		}
		op := s.BeginOp("browser-clean", sb.ID, "清理浏览器缓存 "+sb.Name)
		s.FinishOp(op, nil, fmt.Sprintf("释放 %d 字节", res.RemovedBytes))
		return res, nil
	}
	res := ClearBrowserDataResult{Mode: mode, ProfileReset: true, KeptBookmarks: keepBookmarks}
	size, files := countDir(profile)
	if !st.ProfileExists || size == 0 && files == 0 {
		return res, nil
	}
	// Stage the whole old profile aside. It is only deleted after the new
	// profile has been created and (when requested) bookmarks restored and read
	// back successfully; on any failure the old profile is put back.
	tmp := profile + ".reset-" + randomHex(4)
	if err := os.Rename(profile, tmp); err != nil {
		return ClearBrowserDataResult{}, fmt.Errorf("无法重置浏览器资料：%w", err)
	}
	restoreOld := func() error {
		// Move the half-built new profile away, then rename the snapshot back.
		if err := os.RemoveAll(profile); err != nil {
			return err
		}
		return os.Rename(tmp, profile)
	}
	failReset := func(cause error) (ClearBrowserDataResult, error) {
		if rerr := restoreOld(); rerr != nil {
			return res, fmt.Errorf("%v；且恢复旧浏览器资料失败：%v（旧资料暂存于 %s）", cause, rerr, tmp)
		}
		return res, fmt.Errorf("重置失败，已恢复原浏览器资料：%w", cause)
	}
	if err := os.MkdirAll(filepath.Join(profile, "Default"), 0o755); err != nil {
		return failReset(fmt.Errorf("无法创建新浏览器资料目录：%w", err))
	}
	restored := false
	if keepBookmarks {
		srcDef := filepath.Join(tmp, "Default")
		dstDef := filepath.Join(profile, "Default")
		bookmarks, berr := readBookmarkFileStrict(filepath.Join(srcDef, "Bookmarks"))
		bookmarksBak, bakErr := readBookmarkFileStrict(filepath.Join(srcDef, "Bookmarks.bak"))
		if (berr != nil && !os.IsNotExist(berr)) || (bakErr != nil && !os.IsNotExist(bakErr)) {
			return failReset(fmt.Errorf("读取原有书签失败（%v / %v），为保留资料已取消重置", berr, bakErr))
		}
		if berr == nil || bakErr == nil {
			if berr == nil {
				if err := writeFileAtomic(filepath.Join(dstDef, "Bookmarks"), bookmarks, 0o600); err != nil {
					return failReset(fmt.Errorf("保存书签失败：%w", err))
				}
			}
			if bakErr == nil {
				if err := writeFileAtomic(filepath.Join(dstDef, "Bookmarks.bak"), bookmarksBak, 0o600); err != nil {
					return failReset(fmt.Errorf("保存书签备份失败：%w", err))
				}
			}
			// Read back and validate JSON before declaring the new profile ready.
			if berr == nil {
				check, rerr := os.ReadFile(filepath.Join(dstDef, "Bookmarks"))
				if rerr != nil || !json.Valid(check) {
					return failReset(fmt.Errorf("新资料中的书签无法读取或不是有效 JSON"))
				}
			}
			if bakErr == nil {
				check, rerr := os.ReadFile(filepath.Join(dstDef, "Bookmarks.bak"))
				if rerr != nil || !json.Valid(check) {
					return failReset(fmt.Errorf("新资料中的书签备份无法读取或不是有效 JSON"))
				}
			}
			restored = true
		} else {
			res.KeptBookmarks = false
		}
	}
	// New profile is verified; only now drop the staged old directory.
	if err := os.RemoveAll(tmp); err != nil {
		return res, fmt.Errorf("新浏览器资料已就绪，但旧资料暂存目录删除失败：%w（可稍后手动删除 %s）", err, tmp)
	}
	_ = restored
	res.RemovedBytes, res.FreedFiles = size, files
	op := s.BeginOp("browser-reset", sb.ID, "重置浏览器资料 "+sb.Name)
	s.FinishOp(op, nil, fmt.Sprintf("释放 %d 字节，书签保留=%v", res.RemovedBytes, res.KeptBookmarks))
	return res, nil
}

// BrowserFingerprintRotationResult reports a fingerprint rotation.
type BrowserFingerprintRotationResult struct {
	OldSeed       string                 `json:"old_seed"`
	NewSeed       string                 `json:"new_seed"`
	ProfileReset  bool                   `json:"profile_reset"`
	KeptBookmarks bool                   `json:"kept_bookmarks"`
	Clear         ClearBrowserDataResult `json:"clear"`
	Written       bool                   `json:"written"`
	BackupDir     string                 `json:"backup_dir,omitempty"`
	DataReset     bool                   `json:"data_reset"`
	RolledBack    bool                   `json:"rolled_back,omitempty"`
}

var errBrowserFingerprintConflict = errors.New("浏览器正在运行、关闭中或状态未知，不能轮换指纹")

// FingerprintRotationError distinguishes a failure after the old profile was
// moved aside from a failure before destructive data movement. Callers can
// tell whether the active profile was reset and where the timestamped backup
// remains.
type FingerprintRotationError struct {
	DataReset         bool
	BackupDir         string
	SeedRollbackError error
	RestoreError      error
	Err               error
}

func (e *FingerprintRotationError) Error() string {
	var prefix string
	switch {
	case e.DataReset && e.RestoreError != nil:
		prefix = "浏览器资料已重置，但轮换未完成，且恢复原目录失败；旧资料保留在备份目录 " + e.BackupDir
	case e.DataReset:
		prefix = "浏览器资料已重置，但轮换未完成；旧资料保留在备份目录 " + e.BackupDir
	case e.BackupDir != "":
		prefix = "浏览器资料未重置，已从备份恢复原目录（备份：" + e.BackupDir + "）"
	default:
		prefix = "浏览器资料未重置"
	}
	if e.SeedRollbackError != nil {
		prefix += "；种子回滚失败：" + e.SeedRollbackError.Error()
	}
	if e.RestoreError != nil {
		prefix += "；目录恢复错误：" + e.RestoreError.Error()
	}
	if e.Err != nil {
		prefix += "：" + e.Err.Error()
	}
	return prefix
}

func (e *FingerprintRotationError) Unwrap() error { return e.Err }

type fingerprintRotationIO struct {
	now              func() time.Time
	move             func(src, dst string) error
	removeAll        func(path string) error
	rename           func(oldPath, newPath string) error
	saveSandbox      func(sb *Sandbox) error
	writeFingerprint func(sb *Sandbox) (bool, error)
}

// RotateBrowserFingerprint gives a closed sandbox a brand-new random seed and
// clears its browser profile so cookies, local storage and the fingerprint
// never mix with the previous identity. The old BrowserDir is moved to a
// timestamped backup before the seed/fingerprint commit. Any later failure
// rolls the seed back and restores the old directory when it was moved.
func (s *Service) RotateBrowserFingerprint(id string, keepBookmarks bool) (BrowserFingerprintRotationResult, error) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	sb, err := s.get(id)
	if err != nil {
		return BrowserFingerprintRotationResult{}, err
	}
	if st, serr := s.BrowserStatusFor(id); serr != nil {
		return BrowserFingerprintRotationResult{}, serr
	} else if blocked := browserMutationBlocked(st); blocked != nil {
		return BrowserFingerprintRotationResult{}, fmt.Errorf("%w: %w", errBrowserFingerprintConflict, blocked)
	}

	io := fingerprintRotationIO{
		now:              time.Now,
		move:             os.Rename,
		removeAll:        os.RemoveAll,
		rename:           os.Rename,
		saveSandbox:      s.Store.SaveSandbox,
		writeFingerprint: s.writeRotationFingerprint,
	}
	return s.rotateBrowserFingerprintWithIO(sb, keepBookmarks, io)
}

func (s *Service) rotateBrowserFingerprintWithIO(sb *Sandbox, keepBookmarks bool, io fingerprintRotationIO) (BrowserFingerprintRotationResult, error) {
	if io.now == nil {
		io.now = time.Now
	}
	if io.move == nil {
		io.move = os.Rename
	}
	if io.removeAll == nil {
		io.removeAll = os.RemoveAll
	}
	if io.rename == nil {
		io.rename = os.Rename
	}
	if io.saveSandbox == nil {
		io.saveSandbox = s.Store.SaveSandbox
	}
	if io.writeFingerprint == nil {
		io.writeFingerprint = s.writeRotationFingerprint
	}

	oldSeed := sb.FingerprintSeed
	oldProfileJSON := sb.BrowserProfileJSON
	target := s.Paths.BrowserDir(sb.ID)
	backupRoot := filepath.Join(s.Paths.BrowsersDir(), "backups", sb.ID)
	backupDir := ""
	dataMoved := false
	result := BrowserFingerprintRotationResult{
		OldSeed:       oldSeed,
		KeptBookmarks: keepBookmarks,
		Clear:         ClearBrowserDataResult{Mode: "reset", KeptBookmarks: keepBookmarks},
	}

	restoreMovedProfile := func() error {
		if !dataMoved || backupDir == "" {
			return nil
		}
		if err := io.removeAll(target); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return io.rename(backupDir, target)
	}
	rollbackSeed := func() error {
		sb.FingerprintSeed = oldSeed
		sb.BrowserProfileJSON = oldProfileJSON
		return io.saveSandbox(sb)
	}
	failAfterMove := func(cause error) (BrowserFingerprintRotationResult, error) {
		restoreErr := restoreMovedProfile()
		seedRollbackErr := rollbackSeed()
		dataReset := dataMoved && restoreErr != nil
		result.DataReset = dataReset
		result.BackupDir = backupDir
		result.RolledBack = restoreErr == nil && seedRollbackErr == nil
		return result, &FingerprintRotationError{
			DataReset:         dataReset,
			BackupDir:         backupDir,
			SeedRollbackError: seedRollbackErr,
			RestoreError:      restoreErr,
			Err:               cause,
		}
	}

	if info, lerr := os.Lstat(target); lerr == nil {
		if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			if merr := os.MkdirAll(backupRoot, 0o755); merr != nil {
				return result, fmt.Errorf("浏览器资料未重置，无法创建时间戳备份目录：%w", merr)
			}
			backupDir = filepath.Join(backupRoot, "pre-rotate-"+io.now().Format("20060102-150405")+"-"+randomHex(4))
			if merr := io.move(target, backupDir); merr != nil {
				return result, fmt.Errorf("浏览器资料未重置，移动旧 BrowserDir 到备份失败：%w", merr)
			}
			dataMoved = true
			result.ProfileReset = true
			result.DataReset = true
			result.BackupDir = backupDir
			result.Clear.ProfileReset = true

			kept, berr := preserveRotationBookmarks(backupDir, target, keepBookmarks, io.removeAll)
			if berr != nil {
				return failAfterMove(fmt.Errorf("读取/保留书签失败：%w", berr))
			}
			result.KeptBookmarks = kept
			result.Clear.KeptBookmarks = kept
		}
	} else if !os.IsNotExist(lerr) {
		return result, fmt.Errorf("浏览器资料未重置，读取 BrowserDir 失败：%w", lerr)
	}

	newSeed := s.uniqueFingerprintSeed(sb.ID)
	sb.FingerprintSeed = newSeed
	sb.BrowserProfileJSON = ""
	if err := io.saveSandbox(sb); err != nil {
		if dataMoved {
			return failAfterMove(fmt.Errorf("保存新指纹种子失败：%w", err))
		}
		sb.FingerprintSeed = oldSeed
		return result, fmt.Errorf("浏览器资料未重置，保存新指纹种子失败：%w", err)
	}
	result.NewSeed = newSeed

	written, werr := io.writeFingerprint(sb)
	if werr != nil {
		return failAfterMove(fmt.Errorf("重写 fingerprint.json 失败：%w", werr))
	}
	result.Written = written
	if err := io.saveSandbox(sb); err != nil {
		return failAfterMove(fmt.Errorf("保存浏览器指纹状态失败：%w", err))
	}

	// Keep the latest timestamped backup (the one just created) and remove
	// older rotation snapshots. A prune failure does not undo a successful
	// rotation; the current backup remains and can be cleaned manually.
	if dataMoved {
		_ = pruneBrowserBackups(backupRoot, backupDir)
	}

	op := s.BeginOp("browser-fingerprint-rotate", sb.ID, "轮换浏览器指纹 "+sb.Name)
	s.FinishOp(op, nil, "新种子已生成，浏览器资料已重置")
	return result, nil
}

func (s *Service) writeRotationFingerprint(sb *Sandbox) (bool, error) {
	ports, perr := s.Paths.LookupPorts(sb.ID)
	if perr != nil || ports.VMSocks <= 0 {
		return false, nil
	}
	engine, eerr := s.selectedEngine(sb)
	if eerr != nil || engine == nil {
		return false, nil
	}
	var egress *Egress
	if e, gerr := s.Store.GetEgress(sb.CustomEgressID); gerr == nil {
		egress = e
	}
	if _, err := WriteFingerprint(s.Paths, sb, ports, engine, egress); err != nil {
		return true, err
	}
	return true, nil
}

// preserveRotationBookmarks copies the two Chromium bookmark files from the
// timestamped backup into the freshly created profile and validates JSON.
func preserveRotationBookmarks(backupDir, target string, keep bool, removeAll func(string) error) (bool, error) {
	if !keep {
		return false, nil
	}
	oldDef := filepath.Join(backupDir, "fingerprint-profile", "Default")
	newDef := filepath.Join(target, "fingerprint-profile", "Default")
	bookmarks, berr := readBookmarkFileStrict(filepath.Join(oldDef, "Bookmarks"))
	bookmarksBak, bakErr := readBookmarkFileStrict(filepath.Join(oldDef, "Bookmarks.bak"))
	if (berr != nil && !os.IsNotExist(berr)) || (bakErr != nil && !os.IsNotExist(bakErr)) {
		return false, fmt.Errorf("读取原有书签失败（%v / %v）", berr, bakErr)
	}
	if berr != nil && bakErr != nil {
		return false, nil
	}
	if err := os.MkdirAll(newDef, 0o755); err != nil {
		return false, err
	}
	if berr == nil {
		if err := writeFileAtomic(filepath.Join(newDef, "Bookmarks"), bookmarks, 0o600); err != nil {
			return false, err
		}
		check, rerr := os.ReadFile(filepath.Join(newDef, "Bookmarks"))
		if rerr != nil || !json.Valid(check) {
			return false, errors.New("新资料中的书签无法读取或不是有效 JSON")
		}
	}
	if bakErr == nil {
		if err := writeFileAtomic(filepath.Join(newDef, "Bookmarks.bak"), bookmarksBak, 0o600); err != nil {
			return false, err
		}
		check, rerr := os.ReadFile(filepath.Join(newDef, "Bookmarks.bak"))
		if rerr != nil || !json.Valid(check) {
			return false, errors.New("新资料中的书签备份无法读取或不是有效 JSON")
		}
	}
	return true, nil
}

// pruneBrowserBackups keeps the newest backup directory (or explicitly kept
// current backup) and removes older timestamped rotations.
func pruneBrowserBackups(root, keep string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	keepBase := filepath.Base(keep)
	for _, name := range names {
		if name == keepBase {
			continue
		}
		if err := os.RemoveAll(filepath.Join(root, name)); err != nil {
			return err
		}
	}
	return nil
}

// readBookmarkFileStrict reads a bookmarks file, keeping "does not exist"
// (os.IsNotExist) separate from permission/IO errors so callers never treat an
// unreadable file as an empty one.
func readBookmarkFileStrict(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func countDir(root string) (int64, int) {
	var bytes int64
	files := 0
	_ = filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			bytes += info.Size()
			files++
		}
		return nil
	})
	return bytes, files
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// normalizeTags trims, deduplicates and limits tags (max 8, 24 chars each).
func normalizeTags(tags []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if len([]rune(t)) > 24 {
			t = string([]rune(t)[:24])
		}
		key := strings.ToLower(t)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
		if len(out) >= 8 {
			break
		}
	}
	return out
}
