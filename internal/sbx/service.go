package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Service ties the pieces together: the state database, the WSL2 runtime, the
// host proxy and the sandbox browser. Every operation on a sandbox goes
// through it, and each leaves the sandbox's status and last error in the
// database.
type Service struct {
	mcpSessions   mcpRegistry
	mountMonitor  mountMonitor
	cliChecks     sync.Map
	cliWriting    sync.Map
	limaTerminals sync.Map // clientWindowID -> *limaTerminalSession, private to this workbench
	limaStarting  sync.Map // sandbox ID -> creation time, only while startLocked owns this instance

	launchDisabled bool // CLI and detached helpers may never start environments.
	Paths          Paths
	Store          *Store
	runtime        *Runtime
	// forwards 是每个沙箱正在跑的端口映射监听，按沙箱 id 归堆。
	forwardMu        sync.Mutex
	forwards         map[string]map[int]*forward
	drainingForwards map[string][]*forward
	// exitMu 保护 exitCache：实时出口 IP 的短缓存，避免每次轮询都起 sing-box。
	exitMu       sync.Mutex
	exitCache    map[string]exitCacheEntry
	exitInflight map[string]bool
	// 后台 AI 任务的实时输出与取消句柄。
	taskMu sync.Mutex
	tasks  *taskManager
	// opsMu serialises the operation journal read-modify-write cycles.
	opsMu sync.Mutex
	// egressMu serialises egress edits/deletes and line-pool switches so a
	// running sandbox never sees half of two conflicting proxy mutations.
	egressMu     sync.Mutex
	lineTickMu   sync.Mutex
	lineFailures map[liveExitRoute]int
	// browserMu serialises browser open/close/restart/reset so a sandbox
	// profile is never reset or restarted concurrently.
	browserMu sync.Mutex
	// Only our own launches can supply proof that their specific child exited.
	// browserCloseMarks records the in-progress/unconfirmed-close phase for a
	// sandbox. sync.Map avoids re-entrant locking: BrowserStatusFor is called
	// while closeBrowserLocked already holds browserMu. key=sandbox id.
	browserCloseMarks sync.Map
	// desktopMu protects desktops, the per-sandbox host Claude Desktop
	// lifecycle registry.
	desktopMu       sync.Mutex
	desktops        map[string]*DesktopSession
	desktopRestarts map[string]desktopRestartGrant // one outstanding confirmation per sandbox, guarded by desktopMu
	desktopSampling sync.WaitGroup
	samplingClosed  bool // guarded by desktopMu
	// instanceID identifies this Service instance in the shared operation
	// journal so two live processes do not reconcile each other's work.
	instanceID string

	// A02: fail-closed DB resolution state. When non-nil the service entered
	// RecoveryRequired and must not create/overwrite a default database.
	dbRecoveryMu        sync.Mutex
	dbRecovery          *StateDBRecovery
	candidateBinding    *CommitRequest
	candidateLegacyHTTP bool

	// A01: fault injection for the controlled commit transaction. Nil in
	// production; package-internal tests set individual failures.
	commitFaults *commitFaultInjector

	// Fault-injection seams used by package-internal tests. They are nil in
	// production and every wrapper falls back to the real implementation.
	removeLineHook      func(sandboxID, egressID string) error
	addLineHook         func(sandboxID, egressID string, position int) error
	refreshPoolHook     func(sb *Sandbox) error
	deleteEgressHook    func(id string) error
	clearEgressMetaHook func(id string) error
	applySwitchHook     func(ctx context.Context, sb *Sandbox, egress *Egress, mode string, log func(string)) (LinesReport, error)
	// materializeEgressPoolHook overrides the "rebuild the running proxy from
	// the restored pool and prove the target node is selectable" phase of
	// strong-delete compensation. nil uses refreshPool + control-plane check.
	materializeEgressPoolHook func(sb *Sandbox, egressID string) error
	// verifyEgressActiveHook overrides the post-switch actual-selection
	// readback. nil uses ClashSelected for running mihomo sandboxes.
	verifyEgressActiveHook func(sb *Sandbox, egressID string) error
	startProxyHook         func(ctx context.Context, sb *Sandbox, log func(string)) error
	startKernelProxyHook   func(ctx context.Context, sb *Sandbox, kernel string, log func(string)) error
	writeKernelSettingHook func(key, value string) error
	// guestDataPlaneProbeHook 注入 SetKernel 候选内核的 Guest 数据面验证结果；
	// nil 时走真实 guest 探测（无 WSL/runtime 时返回 unavailable）。
	guestDataPlaneProbeHook func(ctx context.Context, sb *Sandbox, spec GuestProxySpec) GuestDataPlaneResult
	// installGuestProxyEnvHook 注入 Guest profile.d 写入，便于无 WSL 测试断言。
	installGuestProxyEnvHook func(ctx context.Context, sb *Sandbox, spec GuestProxySpec) error
	// guestDataPlaneStrict 为 true 时，guest 不可探测（unavailable）也按失败
	// 处理：不提交内核设置并回滚。默认 false：明确报告未验证但允许提交，
	// 可由 LEE_SANDBOX_KERNEL_GUEST_STRICT=1 开启严格模式。
	guestDataPlaneStrict bool
	// saveBatchReportHook injects batch receipt persistence failures for
	// crash-window tests; nil uses the real settings write.
	saveBatchReportHook func(rep *BatchAssignReport) error
	// subscriptionCommitHook injects a failure at the atomic subscription
	// commit boundary (nil = real single-transaction commit).
	subscriptionCommitHook func(sub *Subscription, expectedRevision int, isNew bool, writes []subEgressWrite, detachIDs []string) error
}

// Open opens the service on the default paths.
func Open() (*Service, error) {
	p, err := DefaultPaths()
	if err != nil {
		return nil, err
	}
	return OpenAt(p)
}

// OpenCLI cannot acquire desktop launch authority via command options or environment variables.
func OpenCLI() (*Service, error) {
	s, err := Open()
	if s != nil {
		s.launchDisabled = true
	}
	return s, err
}

// OpenAt opens the service on given paths. The state database is created
// when missing. A machine without WSL2 still opens: the workbench has to be
// reachable so its environment wizard can install WSL2; operations that need
// the guest then report a clear error from Runtime.
func OpenAt(p Paths) (*Service, error) { return OpenForUpdate(p, "") }

// OpenForUpdate validates the updater handoff before opening an isolated DB.
func OpenForUpdate(p Paths, operationID string) (*Service, error) {
	rt := &Runtime{Paths: p}
	svc := &Service{Paths: p, runtime: rt, forwards: map[string]map[int]*forward{}, desktops: map[string]*DesktopSession{}, instanceID: fmt.Sprintf("pid-%d-%s", os.Getpid(), randomHex(4))}

	// A02: strict resolution. A corrupted/missing-pointer/generation
	// mismatch must never silently open a fresh default state.db. The
	// service starts in RecoveryRequired (Store stays nil) so the read-only
	// repair wizard and update-control reconciliation can run.
	if os.Getenv("LEE_SANDBOX_CANDIDATE") == "1" {
		if err := svc.bindCandidate(operationID); err != nil {
			_ = svc.Close()
			return nil, err
		}
	}
	res, resolveErr := svc.ResolveStateDBForService()
	if resolveErr != nil {
		// An explicit invalid LEE_SANDBOX_STATE_DB is operator configuration
		// failure, not a recoverable generation/pointer condition. Do not
		// return a half-open service that could later create a default DB.
		if IsExplicitStateDBInvalid(resolveErr) {
			_ = svc.Close()
			return nil, resolveErr
		}
		if !IsStateDBRecovery(resolveErr) {
			_ = svc.Close()
			return nil, resolveErr
		}
		svc.reconcileCommitDecisions()
		res, resolveErr = svc.ResolveStateDBForService()
		if resolveErr != nil {
			return svc, nil
		}
	}
	dbPath := ""
	if res != nil && res.Path != "" {
		dbPath = res.Path
	}
	if dbPath == "" {
		var resolvePathErr error
		dbPath, resolvePathErr = p.StateDBResolved()
		if resolvePathErr != nil {
			return nil, resolvePathErr
		}
	}
	store, err := OpenStore(dbPath)
	if err != nil {
		// OpenStore failure on a real (non-recovery) path is still fatal and
		// must not be swallowed into an empty database.
		return nil, err
	}
	// 过期分桶只留着占地方，开服务时清一次。
	cutoff := time.Now().AddDate(0, 0, -trafficRetentionDays).Format("2006-01-02")
	_ = store.pruneTraffic(cutoff)
	svc.Store = store
	rt.wslStore = store
	if usesLima {
		rt.limaService = svc
	}
	// A normal desktop launch has no update-ready arguments. Establish the
	// same schema ledger before the first maintenance snapshot on this path.
	if err := svc.EnsureDatabaseSchema(); err != nil {
		_ = svc.Close()
		return nil, err
	}
	if operationID != "" && os.Getenv("LEE_SANDBOX_CANDIDATE") == "1" {
		// bindCandidate already checked the operation, lease, path and build.
		// Persist a generation marker inside this writable copy, never in the source.
		if err := store.SetSetting(activeGenerationSetting, "gen-"+operationID); err != nil {
			_ = svc.Close()
			return nil, err
		}
	}
	svc.ReconcileOps()
	svc.ReconcileTasks()
	svc.reconcileUpdateState()
	// A01: recover any durable commit decision whose pointer materialization
	// was interrupted (crash after the control transaction, before/while
	// writing the JSON pointer). Best-effort; failures stay visible.
	svc.reconcileCommitDecisions()
	return svc, nil
}

// OpenWorker opens the service for the worker a Claude Desktop spawns: the
// state database only, since that process sends requests through a proxy and
// never touches the WSL2 runtime.
func OpenWorker() (*Service, error) {
	p, err := DefaultPaths()
	if err != nil {
		return nil, err
	}
	return openWorkerAt(p)
}

func openWorkerAt(p Paths) (*Service, error) {
	svc := &Service{Paths: p, launchDisabled: true, forwards: map[string]map[int]*forward{}, desktops: map[string]*DesktopSession{}, instanceID: fmt.Sprintf("pid-%d-%s", os.Getpid(), randomHex(4))}
	res, resolveErr := svc.ResolveStateDBForService()
	if resolveErr != nil {
		// A worker must not silently create/open the wrong database.
		_ = svc.Close()
		return nil, resolveErr
	}
	dbPath := p.StateDB()
	if res != nil && res.Path != "" {
		dbPath = res.Path
	}
	store, err := OpenStore(dbPath)
	if err != nil {
		_ = svc.Close()
		return nil, err
	}
	svc.Store = store
	return svc, nil
}

// Close releases the state and update-control databases. Running sandboxes,
// their proxies and browsers keep running.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.closeMCP("")
	s.stopMountMonitor()
	s.desktopMu.Lock()
	s.samplingClosed = true
	s.cliChecks.Range(func(_, v any) bool { v.(*cliCheck).cancel(); return true })
	s.desktopMu.Unlock()
	s.closeDesktopSampling()
	var firstErr error
	if s.Store != nil {
		firstErr = s.Store.Close()
	}
	// The update control DB is lazily opened (best-effort phase/event writes)
	// and cached globally per Service; release it so Windows TempDir cleanup
	// does not fail with a locked update-control.db.
	if v, ok := updateCtlCache.Load(s); ok {
		if err := v.(*UpdateControlDB).Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		updateCtlCache.Delete(s)
	}
	return firstErr
}

// Runtime exposes the WSL2 runtime of the service.
func (s *Service) Runtime() *Runtime { return s.runtime }

func (s *Service) fail(sb *Sandbox, format string, args ...any) {
	sb.Status = StatusError
	sb.LastError = fmt.Sprintf(format, args...)
	s.Store.SaveSandbox(sb)
}

func (s *Service) get(id string) (*Sandbox, error) {
	sb, err := s.lookupSandbox(id)
	if err == nil {
		s.ensureFingerprintSeed(sb)
	}
	return sb, err
}

// lookupSandbox resolves a name or ID without performing legacy row repairs.
// Mutation entry points can obtain a lock before any write, including repairs.
func (s *Service) lookupSandbox(id string) (*Sandbox, error) {
	if sb, err := s.Store.GetSandbox(id); err == nil {
		return sb, nil
	}
	// A name identifies a sandbox as well as its id, when it is unique.
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return nil, err
	}
	var hits []*Sandbox
	for _, sb := range all {
		if strings.EqualFold(sb.Name, id) {
			hits = append(hits, sb)
		}
	}
	if len(hits) == 1 {
		return hits[0], nil
	}
	if len(hits) > 1 {
		return nil, fmt.Errorf("sbx: several sandboxes are named %q; use the id", id)
	}
	return nil, fmt.Errorf("sbx: no sandbox %q", id)
}

// AddEgress records a share link as an egress sandboxes can be created with.
func (s *Service) AddEgress(name, nodeLink string) (*Egress, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	e, err := NewEgress(name, nodeLink)
	if err != nil {
		return nil, err
	}
	return e, s.Store.CreateEgress(e)
}

// Create makes a sandbox: a row in the state database, its ports, and its
// distribution imported from the rootfs and provisioned. The sandbox exists
// afterwards whether or not the import succeeded, so that the failure can be
// seen and it can be deleted.
func (s *Service) Create(ctx context.Context, name, egressID string, log func(string)) (*Sandbox, error) {
	if s.launchDisabled {
		return nil, ErrDesktopRequired
	}
	if log == nil {
		log = func(string) {}
	}
	egress, err := s.Store.GetEgress(egressID)
	if err != nil {
		return nil, fmt.Errorf("sbx: unknown egress %q; add it first", egressID)
	}
	if err := s.EgressUsable(egressID); err != nil {
		return nil, err
	}
	sb := NewSandbox(name)
	sb.FingerprintSeed = s.uniqueFingerprintSeed(sb.ID)
	// Global preferences supply the default timezone/locale for new sandboxes.
	if p := s.Prefs(); strings.TrimSpace(p.DefaultTimezone) != "" {
		sb.Timezone = strings.TrimSpace(p.DefaultTimezone)
	}
	if p := s.Prefs(); strings.TrimSpace(p.DefaultLocale) != "" {
		sb.Locale = strings.TrimSpace(p.DefaultLocale)
	}
	sb.CustomEgressID, sb.EgressLabel = egress.ID, egress.EgressLabel
	sb.ProxyConfigJSON = egress.ProxyConfigJSON
	ports, err := s.Paths.AllocatePorts()
	if err != nil {
		return nil, err
	}
	if err := s.Paths.savePorts(sb.ID, ports); err != nil {
		s.Paths.ReleasePorts(ports)
		return nil, err
	}
	// Ordinary Create is a real allocation: record owner/generation/allocation
	// leases before any DB write, so a DB/line failure can roll back atomically
	// and a later delayed cleanup cannot release a newer generation's ports.
	generation := proxyGeneration(sb)
	if err := s.acquireSandboxLeases(sb.ID, generation, ports); err != nil {
		if rerr := s.releaseCreatedPorts(sb.ID, generation, ports); rerr != nil {
			log("端口租约/记录回滚失败：" + rerr.Error())
		}
		return nil, err
	}
	sb.Status = StatusCreating
	firstFullLima := usesArmLima && s.runtime != nil && s.runtime.limaService == s
	if err := s.insertSandboxRecord(ctx, sb, "", firstFullLima); err != nil {
		if rerr := s.releaseCreatedPorts(sb.ID, generation, ports); rerr != nil {
			log("端口租约/记录回滚失败：" + rerr.Error())
		}
		return nil, err
	}
	// 每条线路进线路池：沙箱总得有一条生效的线路，以后可以在池里加更多。
	if err := s.Store.addLine(sb.ID, egress.ID, 0); err != nil {
		if rerr := s.releaseCreatedPorts(sb.ID, generation, ports); rerr != nil {
			log("端口租约/记录回滚失败：" + rerr.Error())
		}
		return nil, err
	}
	if !sb.webOnly() {
		create := func() error { return s.runtime.Create(ctx, sb, ports, writer(log)) }
		if firstFullLima {
			err = s.createInitialLima(sb, create)
		} else {
			err = create()
		}
		if err != nil {
			// The row, ports and leases are retained for diagnosis/retry; the
			// explicit delete path is responsible for confirmed release.
			s.fail(sb, "%s", err.Error())
			return sb, err
		}
	}
	if err := s.touchSandboxLeases(sb.ID, generation, ports, LeaseActive); err != nil {
		s.fail(sb, "端口租约登记失败: %s", err.Error())
		return sb, err
	}
	sb.Status = StatusStopped
	sb.LastError = ""
	if err := s.Store.SaveSandbox(sb); err != nil {
		return sb, err
	}
	log(fmt.Sprintf("created sandbox %s (%s)", sb.Name, sb.ID))
	return sb, nil
}

// releaseCreatedPorts rolls back a just-created allocation after a pre-runtime
// DB/line/lease failure. The guest has not started, so gone is confirmed. A
// blocked foreign lease or deletion error leaves locks/ports.json in place and
// is returned to the caller for explicit logging.
func (s *Service) releaseCreatedPorts(id, generation string, ports Ports) error {
	_, blocked, err := s.releaseRuntimePorts(id, generation, ports, true)
	if err != nil {
		return err
	}
	if len(blocked) > 0 {
		return fmt.Errorf("部分端口租约被阻塞，端口记录保留: %d", len(blocked))
	}
	return nil
}

// Start brings a sandbox up: the distribution, its SSH access record, and the
// host proxy carrying its traffic.
func (s *Service) Start(ctx context.Context, id string, log func(string)) error {
	if s.launchDisabled {
		return ErrDesktopRequired
	}
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "start", "")
	if lockErr != nil {
		return lockErr
	}
	defer func() { _ = unlock() }()
	current, err := s.Store.GetSandbox(sb.ID)
	if err != nil {
		return err
	}
	if current.CreatedAt != sb.CreatedAt || current.Mode != sb.Mode {
		return ErrLineRevisionConflict
	}
	return s.startLocked(ctx, current, log)
}

// startLocked is the Start body. Callers must hold the per-sandbox operation
// lock; Rebuild uses it after its own lock acquisition to avoid non-reentrant
// cross-process lock deadlocks.
func (s *Service) startLocked(ctx context.Context, sb *Sandbox, log func(string)) error {
	if s.launchDisabled {
		return ErrDesktopRequired
	}
	if sb.webOnly() {
		return s.startBrowserNetworkLocked(ctx, sb, log)
	}
	if usesLima {
		s.limaStarting.Store(sb.ID, sb.CreatedAt)
		defer s.limaStarting.CompareAndDelete(sb.ID, sb.CreatedAt)
	}
	release, err := s.lockGuestMembership(ctx)
	if err != nil {
		return err
	}
	defer release()
	op := s.BeginOp("start", sb.ID, "启动沙箱 "+sb.Name)
	admission, err := s.resourcePreflight(ctx, sb, false)
	if err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	if err := s.ensureRuntimeForStart(ctx, sb, log); err != nil {
		s.fail(sb, "%s", err.Error())
		s.FinishOp(op, err, "")
		return err
	}
	if err := s.recoverInterruptedKernelCommit(sb, log); err != nil {
		s.fail(sb, "%s", err.Error())
		s.FinishOp(op, err, "")
		return err
	}
	if err := s.ensureGuestProxyCredential(sb); err != nil {
		s.fail(sb, "%s", err.Error())
		s.FinishOp(op, err, "")
		return err
	}
	peers, err := s.guestPeers(ctx, sb.ID)
	if err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err == nil {
		_, err = peers.with(sb, ports.VMSocks)
	}
	if err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	attempt := &startAttempt{admission: admission, peerPorts: peers.portsExcept(sb.ID)}
	err = s.start(ctx, sb, log, attempt)
	if err == nil {
		err = s.syncGuestMembers(ctx, peers, sb, false)
	}
	if err == nil {
		sb.Status = StatusRunning
		sb.LastError = ""
		err = s.Store.SaveSandbox(sb)
	}
	if err != nil {
		cleanupErr := s.compensateFailedStart(sb, attempt, log)
		if attempt.startedDistribution() && len(peers) > 0 {
			up, observeErr := s.runtime.Observe(sb)
			if observeErr != nil || up {
				cleanupErr = errors.Join(cleanupErr, errors.New("未确认启动失败的 WSL 已退出，未缩减共享规则"))
			} else {
				cleanupErr = errors.Join(cleanupErr, s.reconcileGuestDeparture(sb.ID, true))
			}
		}
		s.fail(sb, "%s", err.Error())
		if cleanupErr != nil {
			s.FinishOp(op, fmt.Errorf("%w；启动补偿失败：%v", err, cleanupErr), "")
			return fmt.Errorf("%w；启动补偿失败：%v", err, cleanupErr)
		}
		s.FinishOp(op, err, "")
		return err
	}
	s.FinishOp(op, nil, "实例与代理已就绪")
	log("沙箱已启动：" + sb.Name)
	if runtime.GOOS == "windows" && s.runtime.startFn == nil && s.runtime.wslStore != nil {
		log("正在后台核实 WSL 代理隔离、认证和 Claude API 应答")
		s.scheduleCLI(ctx, sb, true)
	}
	return nil
}

type startAttempt struct {
	peerPorts         []int
	admission         ResourceAdmission
	holdCreated       bool
	wasRunning        bool
	proxyStarted      bool
	guestAgentStarted bool
}

// A replacement hold for an already-running WSL does not confer ownership
// of the distribution, its guest services, or its shared network membership.
func (a *startAttempt) startedDistribution() bool {
	return a.holdCreated && !a.wasRunning
}

func (s *Service) start(ctx context.Context, sb *Sandbox, log func(string), attempt *startAttempt) error {
	if attempt == nil {
		attempt = &startAttempt{}
	}
	// setupLogin publishes the /run marker and opens ssh.socket. Keep the
	// listener gated until both the authenticated proxy and this guest's
	// firewall have passed the same checks as a normal sandbox start.
	beforeLogin := func(ctx context.Context, sb *Sandbox) error {
		if err := s.runtime.checkStartResources(ctx, sb, attempt.admission); err != nil {
			return err
		}
		if err := s.prepareSSHLogin(ctx, sb); err != nil {
			return err
		}
		ports, err := s.Paths.LookupPorts(sb.ID)
		if err != nil {
			return err
		}
		// 自动模式下先按顺序试线路，第一条连得上的作为出口；代理重启后累计流量从零
		// 开始，采样基线也跟着清掉。
		if _, serr := s.autoSelectLine(ctx, sb, log); serr != nil {
			return fmt.Errorf("自动选线失败：%w", serr)
		}
		if sb.CustomEgressID != "" {
			if uerr := s.EgressUsable(sb.CustomEgressID); uerr != nil {
				return fmt.Errorf("当前线路不可用：%w", uerr)
			}
		}
		// 停止态保存的内核选择（pending）必须在本次 Start 真正消费：按候选启动并
		// 验证 Guest/浏览器双数据面，通过才提交 effective/last_good 并清 pending；
		// 失败恢复 last-good 或明确 degraded，绝不能在 pending 仍存在时报告启动成功。
		if handled, perr := s.startPendingKernelOnStart(ctx, sb, log, attempt.peerPorts...); handled {
			if perr != nil {
				return perr
			}
			attempt.proxyStarted = true
		} else if s.proxyIs(ports, sb, s.kernel(sb)) {
			// 端口开着不等于要的内核在跑：换过内核之后，旧内核可能还占着同一套端口。
			// 要的是这一个内核没起，就先把残留的停掉再起。
			pool, poolErr := s.poolEgresses(sb)
			if poolErr != nil {
				return poolErr
			}
			if s.kernel(sb) == KernelSingbox {
				e, err := s.Store.GetEgress(sb.CustomEgressID)
				if err != nil {
					return err
				}
				pool = []*Egress{e}
			}
			sidecarsOK := xraySidecarsHealthy(s.Paths.BrowserDir(sb.ID), pool)
			if !sidecarsOK || !guestBindingsCurrent(s.Paths.BrowserDir(sb.ID), s.kernel(sb), ports.VMSocks, sb) {
				if !sidecarsOK {
					log("Xray 节点进程不齐，重新拉起宿主代理")
				} else {
					log("来宾代理的监听或凭据配置未通过核对，正在重启宿主代理")
				}
				if err := stopProxyAtFn(s.Paths.BrowserDir(sb.ID)); err != nil {
					return err
				}
				if err := s.startProxy(ctx, sb, log); err != nil {
					return err
				}
				attempt.proxyStarted = true
			} else {
				log("宿主代理已经在跑")
			}
		} else {
			if err := stopProxyAtFn(s.Paths.BrowserDir(sb.ID)); err != nil {
				return err
			}
			if err := s.startProxy(ctx, sb, log); err != nil {
				return err
			}
			attempt.proxyStarted = true
		}
		if err := s.runtime.ensureGuestAgentContext(ctx, sb, attempt.peerPorts...); err != nil {
			return err
		}
		// Record ownership before exposing SSH. A later cancellation or
		// login failure still needs the normal inverse cleanup.
		attempt.guestAgentStarted = attempt.holdCreated || attempt.proxyStarted
		log("guest agent running: guest traffic can only leave through the sandbox proxy")
		return nil
	}
	startErr := s.runtime.startWithAttempt(ctx, sb, writer(log), attempt, beforeLogin)
	if startErr != nil {
		return startErr
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	hostKey, err := s.runtime.hostKeyContext(ctx, sb)
	if err != nil {
		return err
	}
	if _, err := s.Paths.WriteSSHAccess(sb, ports.SSH, hostKey, s.sshIdentityFiles(sb)...); err != nil {
		return err
	}
	log(fmt.Sprintf("ssh: 127.0.0.1:%d (user workspace)", ports.SSH))
	// R7-P1-05：locale/timezone 必须真实生成并生效；失败时不得继续报告启动
	// 成功（否则用户会看到 locale 已应用但实际回退 POSIX）。错误经 startLocked
	// 的补偿与 fail 持久化到 LastError。
	if err := s.runtime.applyLocaleTimezoneContext(ctx, sb); err != nil {
		log("语言/时区应用失败：" + err.Error())
		return fmt.Errorf("语言/时区初始化失败：%w", err)
	} else if sb.Locale != "" || sb.Timezone != "" {
		log(fmt.Sprintf("语言/时区已应用：LANG=%s · TZ=%s", sb.Locale, sb.Timezone))
	}
	if sb.ClaudeConfigJSON == "" {
		sb.SetClaudeConfig(NewClaudeConfig())
		if err := s.Store.SaveSandbox(sb); err != nil {
			return err
		}
	}
	if err := s.runtime.InstallClaudeSettings(sb); err != nil {
		return err
	}
	// 沙箱内 Claude Code CLI 的网络出口：/etc/profile.d/lee-sandbox-claude.sh
	// 指向本沙箱 Guest mixed 入口（HTTP CONNECT / SOCKS5 同一端口，带认证），
	// 与浏览器、Claude Desktop 共用同一节点、同一出口 IP。URL/协议/凭据统一
	// 由 GuestProxySpec 生成，不再在各处硬编码。
	host, hostErr := s.runtime.GuestHostAddressContext(ctx, sb)
	if hostErr != nil {
		log("Claude CLI 代理环境：" + hostErr.Error())
		return fmt.Errorf("Guest 代理地址不可用：%w", hostErr)
	}
	spec, specErr := s.guestProxySpecForHost(sb, s.kernel(sb), host)
	if specErr != nil {
		log("Claude CLI 代理环境：" + specErr.Error())
		return fmt.Errorf("Guest 代理规格生成失败：%w", specErr)
	}
	if err := s.installGuestProxyEnv(ctx, sb, spec); err != nil {
		log("Claude CLI 代理环境写入失败：" + err.Error())
		return fmt.Errorf("Guest 全局代理环境写入失败：%w", err)
	}
	log(fmt.Sprintf("Claude CLI 代理已配置：%s:%d（%s mixed，与浏览器 / Claude Desktop 同一出口）", spec.Host, spec.Port, spec.Kernel))
	// SSH 同步已在开放登录之前完成。Git 身份仍在这里按需补写。
	s.applyIdentityOnStart(sb, log)
	// 目录映射和端口映射跟着沙箱一起生效；哪条没成不影响启动，前端在各自页面里看到状态。
	if mounts := s.loadMounts(sb.ID); len(mounts) > 0 {
		s.applyMountsContext(ctx, sb, mounts)
		ok := 0
		for _, m := range mounts {
			if m.Status == "mounted" {
				ok++
			}
		}
		log(fmt.Sprintf("目录映射 %d 条，挂上 %d 条", len(mounts), ok))
	}
	if err := s.applyPortMaps(sb); err != nil {
		log("端口映射：" + err.Error())
	}
	return nil
}

// startProxy 按沙箱选的宿主代理内核把它拉起来：sing-box 一条线路走到底，
// mihomo 一个进程装下整池节点。分流规则先按"跟随全局 / 自定义"补齐。
func (s *Service) startProxy(ctx context.Context, sb *Sandbox, log func(string)) error {
	if s.startProxyHook != nil {
		return s.startProxyHook(ctx, sb, log)
	}
	if log == nil {
		log = func(string) {}
	}
	return s.startProxyForKernel(ctx, sb, s.kernel(sb), log)
}

// startProxyForKernel brings the host proxy up for an explicit kernel. The
// kernel argument is used for config rendering/startup; the persisted
// proxy_kernel setting is not read here, which lets SetKernel start a
// candidate before committing the new kernel choice.
func (s *Service) startProxyForKernel(ctx context.Context, sb *Sandbox, kernel string, log func(string)) (startErr error) {
	if s.startKernelProxyHook != nil {
		return s.startKernelProxyHook(ctx, sb, kernel, log)
	}
	if log == nil {
		log = func(string) {}
	}
	if err := s.ensureGuestProxyCredential(sb); err != nil {
		return err
	}
	// "跟随全局" takes the split rules of the system settings;
	// "自定义" takes the sandbox's own.
	if sb.BypassMode != BypassModeCustom {
		if global, err := s.Store.Setting("bypass_rules"); err == nil && strings.TrimSpace(global) != "" {
			sb.BypassRulesJSON = global
		} else {
			sb.BypassRulesJSON = "[]"
		}
	}
	// Actual proxy startup is an explicit allocation/repair action. A
	// missing reservation is allocated here; a corrupt record is not
	// overwritten. Read-only status and probes must use LookupPorts.
	ports, err := s.Paths.EnsurePorts(sb.ID)
	if err != nil {
		return err
	}
	// A failing candidate must not leave its sidecars or a half-configured
	// host proxy behind. Only processes with verified ownership may be stopped.
	prepared := false
	started := false
	defer func() {
		if startErr != nil && prepared {
			dir := s.Paths.BrowserDir(sb.ID)
			if started {
				startErr = errors.Join(startErr, StopProxyAt(dir))
			} else {
				startErr = errors.Join(startErr, stopXraySidecars(dir))
			}
		}
	}()
	if kernel == KernelClash {
		pool, err := s.poolEgresses(sb)
		if err != nil {
			return err
		}
		_, config, err := WriteClashConfig(s.Paths, sb, pool)
		prepared = err == nil
		if err != nil {
			return err
		}
		core, err := ClashCore(s.Paths)
		if err != nil {
			return err
		}
		px, err := StartClash(ctx, core, config, ports,
			WithProxyIdentity(sb.ID, proxyGeneration(sb), proxyRoleClash))
		if err != nil {
			return err
		}
		reapServiceProxy(px)
		started = true
		// 控制口要是报的是 sing-box，说明旧内核还占着端口，新内核根本没起来。
		if version, ok := proxyVersion(ports, clashSecret(sb)); !ok || isSingboxVersion(version) {
			return errors.New("sbx: 宿主代理没有起来：端口上跑的还是别的内核")
		}
		log(fmt.Sprintf("mihomo: browser socks 127.0.0.1:%d, guest socks %d, 线路池 %d 个节点", ports.BrowserSocks, ports.VMSocks, len(pool)))
		// 上次的选择可能已经不在池子里了，落到沙箱当前的出口上。
		if name := s.clashNameOf(sb, sb.CustomEgressID); name != "" {
			if err := ClashSelect(ports, clashSecret(sb), name); err != nil {
				return fmt.Errorf("sbx: 本机代理切换线路未生效：%w", err)
			}
		}
		return nil
	}
	egress, _ := s.Store.GetEgress(sb.CustomEgressID)
	_, config, err := WriteProxyConfig(s.Paths, sb, egress)
	prepared = err == nil
	if err != nil {
		return err
	}
	core, err := ProxyCore(s.Paths)
	if err != nil {
		return err
	}
	px, err := StartProxy(ctx, core, config, ports,
		WithProxyIdentity(sb.ID, proxyGeneration(sb), proxyRoleSingbox))
	if err != nil {
		return err
	}
	reapServiceProxy(px)
	started = true
	// 端口通了也可能是上一个内核还占着；控制口自己报 sing-box 才算起来。
	if version, ok := proxyVersion(ports, clashSecret(sb)); !ok || !isSingboxVersion(version) {
		return errors.New("sbx: 宿主代理没有起来：端口上跑的还是别的内核")
	}
	log(fmt.Sprintf("sing-box: browser socks 127.0.0.1:%d, guest socks port %d", ports.BrowserSocks, ports.VMSocks))
	return nil
}

// clashNameOf 给出某个出口在 mihomo 里的节点名。
func (s *Service) clashNameOf(sb *Sandbox, egressID string) string {
	pool, err := s.poolEgresses(sb)
	if err != nil {
		return ""
	}
	_, _, nameByID, _ := clashNodes(pool)
	return nameByID[egressID]
}

// Stop ends the sandbox's proxy and terminates its distribution. Its files
// and the state row stay: it can be started again.
func (s *Service) Stop(ctx context.Context, id string, log func(string)) error {
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.lookupSandbox(id)
	if err != nil {
		return err
	}
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "stop", "")
	if lockErr != nil {
		return lockErr
	}
	defer func() { _ = unlock() }()
	current, err := s.Store.GetSandbox(sb.ID)
	if err != nil {
		return err
	}
	if current.CreatedAt != sb.CreatedAt {
		return errors.New("沙箱已变化，请重试")
	}
	return s.stopLocked(ctx, current, log)
}

// stopLocked is the Stop body. Rebuild holds the same per-sandbox lock and
// calls this directly, so the cross-process lock is not re-acquired.
func (s *Service) stopLocked(ctx context.Context, sb *Sandbox, log func(string)) error {
	if check, ok := s.cliChecks.LoadAndDelete(sb.ID); ok {
		check.(*cliCheck).cancel()
	}
	if err := s.requireIdleTasks(sb.ID); err != nil {
		return err
	}
	boxes := []*Sandbox{sb}
	browserConfirm, _ := ctx.Value(stopConfirmationKey{true}).(func(string) bool)
	confirm, _ := ctx.Value(stopConfirmationKey{}).(func(string) bool)
	if err := s.shutdownSessions(ctx, boxes, workbenchExitProgress{confirmForce: confirm, confirmBrowser: browserConfirm, report: log, english: s.Prefs().Language == "en-US"}, log); err != nil {
		if errors.Is(err, ErrWorkbenchExitCancelled) {
			return errors.New(s.restartMessage("已取消强制结束。请完全关闭对应客户端或浏览器后重试。", "Force quit cancelled. Quit the client or browser and retry."))
		}
		return err
	}
	sessions, err := s.inspectWorkbench(ctx, boxes)
	if err != nil {
		return err
	}
	return s.confirmSessionsStopped(ctx, sessions, nil)
}

func (s *Service) stopSandboxNetwork(id string) error {
	// An unverifiable proxy must not prevent closing our own listeners.
	return errors.Join(StopProxyAt(s.Paths.BrowserDir(id)), s.drainSandboxForwards(id))
}

// A terminal, proxy or shared-network failure after --terminate must still
// veto the next exit, even after GUI restart or status reconciliation.
func pendingDepartureKey(id string) string { return "pending-guest-departure:" + id }

// Only a proven local stop can produce this late failure. Do not infer
// it from the text of an earlier observation, save or ownership error.
type deferredGuestDeparture struct{ cause error }

func (e *deferredGuestDeparture) Error() string { return e.cause.Error() }
func (e *deferredGuestDeparture) Unwrap() error { return e.cause }

func (s *Service) stopRuntimeLocked(ctx context.Context, sb *Sandbox, log func(string), terminate bool) (err error) {
	s.closeMCP(sb.ID)
	if sb.webOnly() && !terminate {
		return s.stopBrowserNetworkLocked(ctx, sb)
	}
	release, err := s.lockGuestMembership(ctx)
	if err != nil {
		return err
	}
	defer release()
	op := s.BeginOp("stop", sb.ID, "停止沙箱 "+sb.Name)
	defer func() {
		if err != nil {
			s.FinishOp(op, err, "")
		} else {
			s.FinishOp(op, nil, "已停止")
		}
	}()
	s.flushProxyTraffic(sb)
	if err = ctx.Err(); err != nil {
		return err
	}
	if terminate {
		if err = s.Store.SetSetting(pendingDepartureKey(sb.ID), "pending"); err != nil {
			return err
		}
		if err = s.runtime.Stop(sb); err != nil {
			return err
		}
	}
	up, err := s.runtime.ObserveContext(ctx, sb)
	if err != nil {
		return err
	}
	if up {
		return errors.New("WSL 仍在运行，请稍后重试")
	}
	if err = s.verifySandboxTerminalsClosed(ctx, sb.ID); err != nil {
		return err
	}
	if err = s.stopSandboxNetwork(sb.ID); err != nil {
		return err
	}
	sb.Status = StatusStopped
	sb.LastError = ""
	saved := s.Store.SaveSandbox(sb)
	synced := s.reconcileGuestDeparture(sb.ID, false)
	if saved == nil && errors.Is(synced, errExternalGuest) {
		marker, e := s.Store.Setting(pendingDepartureKey(sb.ID))
		if e != nil {
			return errors.Join(e, synced)
		}
		if marker == "pending" {
			return &deferredGuestDeparture{synced}
		}
	}
	err = errors.Join(saved, synced)
	if err == nil {
		err = s.Store.SetSetting(pendingDepartureKey(sb.ID), "")
	}
	if err == nil && log != nil {
		log(fmt.Sprintf("stopped sandbox %s", sb.Name))
	}
	return err
}

// Delete is the single safe delete entry used by the card action and CLI:
// it goes through DeleteWithOptions so the workspace is archived first by
// default. Permanent removal must explicitly call DeleteWithOptions with
// Permanent=true.
func (s *Service) Delete(ctx context.Context, id string, log func(string)) error {
	return s.DeleteWithOptions(ctx, id, DeleteOptions{}, log)
}

// OpenBrowser starts the sandbox's fingerprint browser through the sandbox's
// proxy. A browser already open on the sandbox is left alone.
func (s *Service) OpenBrowser(ctx context.Context, id string, log func(string)) (Ports, error) {
	if s.launchDisabled {
		return Ports{}, ErrDesktopRequired
	}
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	return s.openBrowserLocked(ctx, id, log)
}

func (s *Service) openBrowserLocked(ctx context.Context, id string, log func(string)) (Ports, error) {
	return s.openBrowserWithUpdateLocked(ctx, id, log, "")
}

func (s *Service) openBrowserWithUpdateLocked(ctx context.Context, id string, log func(string), generation string) (Ports, error) {
	if s.launchDisabled {
		return Ports{}, ErrDesktopRequired
	}
	sb, err := s.get(id)
	if err != nil {
		return Ports{}, err
	}
	release, err := s.acquireSandboxOpLock(sb.ID, "browser-open", "")
	if err != nil {
		return Ports{}, err
	}
	defer release()
	// A stopped browser-only sandbox can start its network on demand. Resolve
	// the row again while holding the operation lock: a concurrent conversion
	// to a full sandbox must never turn a browser click into a VM start.
	if usesLima || sb.webOnly() {
		current, e := s.Store.GetSandbox(sb.ID)
		if e != nil || current.CreatedAt != sb.CreatedAt || current.Mode != sb.Mode {
			return Ports{}, errBrowserSettingsChanged
		}
		if current.webOnly() {
			if !usesLima || generation != "" || current.Status != sb.Status {
				return Ports{}, errBrowserSettingsChanged
			}
			// The inventory can show a stopped network after a crash even
			// while its DB row still says running. Only a confirmed absence
			// permits restart. Ambiguous ownership must fail closed.
			observed := *current
			s.observeBrowserNetwork(&observed)
			if observed.Status == StatusStopped {
				if err := ctx.Err(); err != nil {
					return Ports{}, err
				}
				startLog := log
				if startLog == nil {
					startLog = func(string) {}
				}
				// Same lock and startup path as Start. Acquire the profile
				// lock only after network startup, never recursively.
				if err := s.startLocked(ctx, current, startLog); err != nil {
					return Ports{}, err
				}
				current, e = s.Store.GetSandbox(sb.ID)
				if e != nil || current.CreatedAt != sb.CreatedAt || !current.webOnly() {
					return Ports{}, errBrowserSettingsChanged
				}
			} else if observed.Status != StatusRunning {
				return Ports{}, errBrowserShowRoute
			}
			if current.Status != StatusRunning {
				return Ports{}, errBrowserSettingsChanged
			}
		}
		sb = current
	}
	workDir := s.Paths.BrowserDir(sb.ID)
	unlock, lockErr := acquireBrowserProfileLock(workDir, "browser-open", "")
	if lockErr != nil {
		return Ports{}, lockErr
	}
	defer func() { _ = unlock() }()
	if !sb.webOnly() {
		running, err := s.runtime.ObserveContext(ctx, sb)
		if err != nil {
			return Ports{}, fmt.Errorf("无法确认沙箱运行状态，未启动浏览器：%w", err)
		}
		if !running {
			return Ports{}, fmt.Errorf("sbx: sandbox %s is not running; start it first", sb.Name)
		}
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return ports, err
	}
	if !ProxyRunning(ports) {
		return ports, fmt.Errorf("sbx: the proxy of sandbox %s is not running; start the sandbox again", sb.Name)
	}
	route, ok := s.liveRoute(ctx, sb)
	if !ok || route.Status != StatusRunning || sb.webOnly() && (route.Proxy.Process.PID <= 0 || route.Proxy.Socks != ports.BrowserSocks) {
		return ports, errBrowserSettingsChanged
	}
	if err := s.verifyLaunchRoute(sb, ports); err != nil {
		return ports, err
	}
	// Refuse an identified, already-running outdated instance before asking
	// any HTTPS provider. This check never authorizes a launch or reuse.
	if err := ctx.Err(); err != nil {
		return ports, err
	}
	if generation != "" {
		if id != sb.ID {
			return ports, errUpdateWindowsChanged
		}
		if _, _, err := s.confirmExtensionWindows(sb, ports, workDir, generation); err != nil {
			return ports, err
		}
	} else if req, stamp, ok := s.staleBrowserIdentity(sb, ports, workDir); ok {
		if err := ctx.Err(); err != nil {
			return ports, err
		}
		return ports, extensionPrompt(sb, req, stamp)
	}
	// R7-P1-08/P1-05：控制面（Clash/mihomo API）在线不等于浏览器 SOCKS 数据面
	// 可用。每次打开都实时探测，不缓存成功结果；失败即返回 proxy_unavailable，
	// 浏览器不会被当作可复用/可直连。
	measured, err := s.browserOpenProbe(ctx, sb, ports, log)
	if err != nil {
		return ports, err
	}
	if err := s.confirmBrowserRoute(ctx, sb, ports, route); err != nil {
		return ports, err
	}
	if generation != "" {
		if err := s.finishOldBrowser(ctx, sb, ports, workDir, generation, log); err != nil {
			return ports, err
		}
		if err := s.confirmBrowserRoute(ctx, sb, ports, route); err != nil {
			return ports, err
		}
	}
	profileDir := browserProfileDir(s.Paths, sb.ID)
	want := expectedBrowserLaunch(sb, profileDir, ports)
	// Only this workbench's live, verified pipe can authorize reuse.
	if owner := browserPID(workDir); browserLocaleReady(workDir, owner, ports.Debug) {
		if generation != "" {
			return ports, errUpdateWindowsChanged
		}
		if browserInOtherSession(workDir, ports, profileDir) > 0 {
			return ports, errors.New("此沙箱的浏览器正在另一个登录会话中运行，请先在该会话中保存工作并关闭此沙箱的所有浏览器窗口，再从当前会话打开")
		}
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			image := processExecutablePath(owner)
			current, err := s.selectedEngine(sb)
			if err != nil {
				return ports, err
			}
			if current == nil || browserBinary(image) == "" || !sameBrowserProfilePath(current.Exe, image) {
				return ports, errors.New("此沙箱的旧浏览器仍在运行，请保存工作并关闭旧窗口，再从 Lee Sandbox 打开浏览器")
			}
		}
		if !browserExtensionsCurrent(workDir) {
			return ports, errBrowserExtensionUpdate
		}
		if err := browserReuseError(rc7ProcessCommandLine(owner), want); err != nil {
			return ports, err
		}
		if err := s.confirmBrowserRoute(ctx, sb, ports, route); err != nil {
			return ports, err
		}
		if measured != nil {
			if resume := s.resumeGuard(ctx, sb); resume != nil {
				resume(*measured)
			}
		}
		if err := s.openBrowserNewWindow(ctx, sb, ports, owner, log); err != nil {
			return ports, err
		}
		return ports, nil
	}
	// Never attach to another workbench or an older TCP-based browser.
	if pid, created := browserRecord(workDir); (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && pid > 0 {
		switch browserProfileStateAt(pid, profileDir, created) {
		case 1:
			return ports, errors.New("此沙箱的浏览器进程仍在运行，工作台私有连接尚未就绪。请稍后重试，若仍无法打开，请保存工作并关闭此沙箱的所有浏览器窗口后重开")
		case -1:
			return ports, errors.New("无法确认此沙箱的旧浏览器是否已退出，已保留原配置，请检查进程状态和权限后重试")
		}
	}
	if log != nil && sessionHasNoDesktop() {
		log("提示：当前进程跑在会话 0（服务会话，没有桌面）里——浏览器会启动，但窗口不会出现在登录用户的桌面上。请在桌面里打开 LeeSandbox.exe，再点「打开浏览器」。")
	}
	engine, err := s.selectedEngine(sb)
	if err != nil {
		return ports, err
	}
	if err := checkBrowserLaunchEngine(engine); err != nil {
		return ports, err
	}
	if err := verifyBrowserProfileVacant(ctx, engine.Exe, profileDir); err != nil {
		return ports, err
	}
	egress, err := s.Store.GetEgress(sb.CustomEgressID)
	if err != nil {
		return ports, err
	}
	args, err := writeFingerprintWithGuard(s.Paths, sb, ports, engine, egress, func(g guardRefresh) {
		// Bind the fresh measurement to this generation. The extension must
		// still verify its own independent reading before it can turn green.
		if measured != nil {
			if now, ok := s.liveRoute(ctx, sb); ok && now == route && ctx.Err() == nil && g.complete(sb, *measured) {
				return
			}
		}
		if !s.refreshBrowserGuard(ctx, sb, g) && log != nil {
			log("浏览器预期出口未核实，隔离标识将显示未知")
		}
	}, route.Proxy.ActualKernel)
	if err != nil {
		return ports, err
	}
	if err := s.confirmBrowserRoute(ctx, sb, ports, route); err != nil {
		return ports, err
	}
	if err := s.Store.saveLaunchProfile(ctx, sb, route); err != nil {
		return ports, err
	}
	args = accountStartPages(ctx, args)
	browser, err := LaunchBrowser(ctx, engine, args, ports, workDir)
	if err != nil {
		return ports, err
	}
	go func() { _ = browser.cmd.Wait(); browser.control.session.close() }()
	if limaARMGuest {
		// Keep the existing launch lock until WindowServer has actually
		// presented this PID. A second click must not race first paint.
		// A timeout leaves the verified browser managed and recoverable.
		if err := confirmArmBrowserWindow(ctx, browser.control); err != nil {
			return ports, err
		}
	}
	if log != nil {
		log("浏览器已打开")
	}
	return ports, nil
}

// SSHAccess returns how to enter a running sandbox over SSH.
func (s *Service) SSHAccess(id string) (SSHAccessConfig, error) {
	sb, err := s.get(id)
	if err != nil {
		return SSHAccessConfig{}, err
	}
	if sb.webOnly() {
		return SSHAccessConfig{}, errFullSandboxRequired
	}
	return s.Paths.SSHAccess(sb)
}

// SandboxSettings reads the settings pages of a sandbox.
func (s *Service) SandboxSettings(id string) (SandboxSettings, error) {
	sb, err := s.get(id)
	if err != nil {
		return SandboxSettings{}, err
	}
	return SandboxSettingsOf(sb, sb.Status == StatusRunning), nil
}

// List observes all distributions from one snapshot. A failed query must
// never become an empty list or change the last known state on disk.
func (s *Service) List() ([]*Sandbox, error) {
	return s.listContext(context.Background(), false)
}

// The workbench can still list sandboxes with unknown status. A live exit
// check must surface a failed WSL query instead of reusing a previous success.
func (s *Service) listContext(ctx context.Context, requireObservation bool) ([]*Sandbox, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	list, err := s.Store.ListSandboxes()
	if err != nil || s.runtime == nil {
		return list, err
	}
	observe := s.runtime.runningSnapshotContext(ctx)
	lima := usesLima && s.runtime.limaService != nil
	for _, sb := range list {
		if sb.webOnly() {
			s.observeBrowserNetwork(sb)
			continue
		}
		// Query the Lima inventory once for the list. Checking the WSL hold
		// on each stopped VM would instead spawn limactl once per sandbox.
		// Recovery still verifies ownership, guestd and the proxy under lock.
		if sb.Status != StatusRunning && (sb.Status != StatusStopped || (!lima && !s.runtime.holdSessionOwned(sb))) {
			continue
		}
		if lima && s.limaStartPending(sb) && !requireObservation {
			continue
		}
		up, err := observe(sb.DistroName())
		if err != nil {
			if requireObservation {
				if lima {
					return nil, fmt.Errorf("未能确认虚拟机运行状态：%w", err)
				}
				return nil, fmt.Errorf("未能确认 WSL 运行状态：%w", err)
			}
			sb.Status = StatusUnknown
			continue
		}
		if up == (sb.Status == StatusRunning) {
			continue
		}
		if err := s.reconcileObservedStatusContext(ctx, sb, up); err != nil && requireObservation {
			if lima {
				return nil, fmt.Errorf("未能复核虚拟机运行状态：%w", err)
			}
			return nil, fmt.Errorf("未能复核 WSL 运行状态：%w", err)
		}
	}
	return list, nil
}

func (s *Service) reconcileObservedStatus(sb *Sandbox, up bool) {
	_ = s.reconcileObservedStatusContext(context.Background(), sb, up)
}

func (s *Service) reconcileObservedStatusContext(ctx context.Context, sb *Sandbox, up bool) error {
	unlock, err := s.acquireSandboxOpLock(sb.ID, "observe", "")
	if err != nil {
		return nil
	}
	defer unlock()
	// Recheck after taking the same lock as start, stop, restore and delete.
	stillUp, err := s.runtime.ObserveContext(ctx, sb)
	if err != nil || stillUp != up {
		sb.Status = StatusUnknown
		return err
	}
	next := StatusStopped
	if up {
		p, e := s.Paths.LookupPorts(sb.ID)
		if e != nil || !s.runtime.holdSessionOwned(sb) || !s.proxyIdentityMatches(p, sb, s.kernel(sb)) {
			sb.Status = StatusUnknown
			return nil
		}
		if err := s.runtime.verifyGuestRecovery(ctx, sb); err != nil {
			sb.Status = StatusUnknown
			return err
		}
		if usesLima && s.runtime.limaService != nil {
			if err := s.verifyLimaResumption(ctx, sb, p); err != nil {
				sb.Status = StatusUnknown
				return err
			}
		}
		if !s.runtime.holdSessionOwned(sb) || !s.proxyIdentityMatches(p, sb, s.kernel(sb)) {
			sb.Status = StatusUnknown
			return nil
		}
		next = StatusRunning
	} else if s.runtime.holdSessionOwned(sb) {
		// Do not persist a stop while the managed hold still exists.
		sb.Status = StatusUnknown
		return nil
	}
	if err := s.Store.beginStateWrite(); err != nil {
		sb.Status = StatusUnknown
		return err
	}
	defer s.Store.endStateWrite()
	stamp := now()
	result, err := s.Store.db.ExecContext(ctx, "UPDATE sandboxes SET status=?,last_error='',updated_at=? WHERE id=? AND status=? AND updated_at=?", next, stamp, sb.ID, sb.Status, sb.UpdatedAt)
	if err != nil {
		sb.Status = StatusUnknown
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		sb.Status = StatusUnknown
		return err
	}
	sb.Status, sb.LastError, sb.UpdatedAt = next, "", stamp
	return nil
}

// Sandbox returns the sandbox an id or a unique name denotes.
func (s *Service) Sandbox(id string) (*Sandbox, error) { return s.get(id) }

// ListEgresses returns every egress.
func (s *Service) ListEgresses() ([]*Egress, error) { return s.Store.ListEgresses() }

// SetupPaths is where the first-run setup installs the runtime's files.
func (s *Service) SetupPaths() Paths { return s.Paths }

// writer adapts a line logger to an io.Writer.
func writer(log func(string)) *logWriter { return &logWriter{log: log} }

type logWriter struct{ log func(string) }

func (w *logWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			w.log(line)
		}
	}
	return len(p), nil
}
