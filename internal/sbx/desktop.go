package sbx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/claudeinject/worker"
)

// DesktopVersion is the fallback for the split SDK. The Windows status
// display and launch checks use the version of the discovered installation.
const DesktopVersion = claudeinject.PlatformDesktopVersion

// RelayRunner returns the worker's runner for a sandbox: every request goes
// through that sandbox's own proxy inbound, so the Claude session leaves with
// the sandbox's egress, DNS and telemetry blocks.
func (s *Service) RelayRunner(sb *Sandbox) (*RelayRunner, error) {
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return nil, err
	}
	user, password := vmSocksCredential(sb)
	return &RelayRunner{
		Proxy:    fmt.Sprintf("127.0.0.1:%d", ports.VMSocks),
		Username: user,
		Password: password,
		APIBase:  DefaultAPIBase,
	}, nil
}

const (
	DesktopStateStarting = "starting"
	DesktopStateRunning  = "running"
	DesktopStateStopping = "stopping"
	DesktopStateStopped  = "stopped"
	DesktopStateExited   = "exited"
	DesktopStateFailed   = "failed"
)

// DesktopStatus says whether Claude Desktop can be opened for a sandbox.
type DesktopStatus struct {
	Installed bool   `json:"installed"`
	Ready     bool   `json:"ready"`
	Version   string `json:"version"`
	Patched   bool   `json:"patched"`
	Exe       string `json:"exe"`
	Error     string `json:"error,omitempty"`
	Issue     string `json:"issue,omitempty"`

	SignatureValid     bool   `json:"signature_valid"`
	SignatureStatus    string `json:"signature_status,omitempty"`
	ASAROriginal       bool   `json:"asar_original"`
	ASAROriginalKnown  bool   `json:"asar_original_known"`
	ASARInjected       bool   `json:"asar_injected"`
	StagedReady        bool   `json:"staged_ready"`
	StagedPath         string `json:"staged_path,omitempty"`
	StageRoot          string `json:"stage_root,omitempty"`
	LegacyCSCjs        bool   `json:"legacy_cs_cjs"`
	LegacyExeOrig      bool   `json:"legacy_exe_orig"`
	LegacyAsarUpstream bool   `json:"legacy_asar_upstream"`

	Audit *claudeinject.InstallAudit `json:"audit,omitempty"`
}

// DesktopInstanceStatus is the per-sandbox host lifecycle record.
type DesktopInstanceStatus struct {
	SandboxID  string     `json:"sandbox_id"`
	LaunchID   string     `json:"launch_id,omitempty"`
	StagedPath string     `json:"staged_path,omitempty"`
	Profile    string     `json:"profile,omitempty"`
	State      string     `json:"state"`
	PID        int        `json:"pid,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	StoppedAt  *time.Time `json:"stopped_at,omitempty"`
}

// DesktopSession is the in-process lifecycle handle for one sandbox's
// Claude Desktop launch. It is not shared across independent Service
// processes; cross-process file locks protect staging and explicit repair.
type DesktopSession struct {
	SandboxID  string
	LaunchID   string
	StagedPath string
	Profile    string
	State      string
	PID        int
	StartedAt  time.Time
	StoppedAt  *time.Time
	LastError  string
	StartedMS  int64

	cmd            *exec.Cmd
	stdin          io.Closer
	done           chan struct{}
	waitErr        error
	launchSettings *desktopLaunchSettings
	stopSampling   context.CancelFunc
	launchSample   *DesktopLaunchSample
	// sandbox-exec replaces itself with the signed image on macOS.
	// Keep its actual identity separate from the launcher path.
	image string
	relay *desktopTunnel
}

func (s *DesktopSession) wait() error {
	if s == nil || s.done == nil {
		return nil
	}
	<-s.done
	return s.waitErr
}

func (s *DesktopSession) status() DesktopInstanceStatus {
	out := DesktopInstanceStatus{
		SandboxID:  s.SandboxID,
		LaunchID:   s.LaunchID,
		StagedPath: s.StagedPath,
		Profile:    s.Profile,
		State:      s.State,
		PID:        s.PID,
		LastError:  s.LastError,
	}
	if !s.StartedAt.IsZero() {
		t := s.StartedAt
		out.StartedAt = &t
	}
	if s.StoppedAt != nil {
		t := *s.StoppedAt
		out.StoppedAt = &t
	}
	return out
}

// ClaudeDesktopStatus locates and read-only audits the original install.
// Staged readiness is reported for the default user stage root.
func ClaudeDesktopStatus() DesktopStatus {
	if runtime.GOOS == "darwin" {
		return macDesktopStatus(context.Background(), "")
	}
	return claudeDesktopStatusForRoot(claudeinject.DefaultStageRoot(""))
}

// ClaudeDesktopStatusForRoot reports status against a specific stage root.
func ClaudeDesktopStatusForRoot(stageRoot string) DesktopStatus {
	return claudeDesktopStatusForRoot(stageRoot)
}

// ClaudeDesktopStatus is the Service-aware status entry point. It uses the
// sandbox-local managed root so the GUI and CLI see the same stage location.
func (s *Service) ClaudeDesktopStatus() DesktopStatus {
	return s.desktopStatusContext(context.Background())
}

func (s *Service) desktopStatusContext(ctx context.Context) DesktopStatus {
	root := ""
	if s != nil && s.Paths.Local != "" {
		root = filepath.Join(s.Paths.Local, claudeinject.StageDirName)
	}
	if limaARMGuest {
		return macDesktopStatus(ctx, root)
	}
	return claudeDesktopStatusForRoot(root)
}

func claudeDesktopStatusForRoot(stageRoot string) DesktopStatus {
	if runtime.GOOS == "darwin" {
		return macDesktopStatus(context.Background(), stageRoot)
	}
	install, err := claudeinject.Locate()
	if err != nil {
		st := DesktopStatus{StageRoot: stageRoot, Error: err.Error()}
		switch {
		case errors.Is(err, claudeinject.ErrDesktopUpgradeIncomplete):
			st.Issue = "upgrade_incomplete"
		case errors.Is(err, claudeinject.ErrDesktopInventory):
			st.Issue = "inventory_unavailable"
		case errors.Is(err, claudeinject.ErrOfficialFiles):
			st.Issue = "official_files"
		}
		return st
	}
	return desktopStatusForInstall(install, stageRoot)
}

func desktopStatusForInstall(install *claudeinject.DesktopInstall, stageRoot string) DesktopStatus {
	audit := claudeinject.AuditInstallAt(install, claudeinject.AuditOptions{})
	return desktopStatusFromAudit(install, stageRoot, audit)
}

func desktopStatusFromAudit(install *claudeinject.DesktopInstall, stageRoot string, audit *claudeinject.InstallAudit) DesktopStatus {
	st := DesktopStatus{StageRoot: stageRoot}
	st.Audit = audit
	st.Installed = true
	st.Version = audit.Version
	st.Exe = install.Exe
	st.Patched = audit.ASARInjected
	st.SignatureValid = audit.ExeSignatureValid
	st.SignatureStatus = audit.ExeSignatureStatus
	st.ASAROriginal = audit.ASAROriginal
	st.ASAROriginalKnown = audit.ASAROriginalKnown
	st.ASARInjected = audit.ASARInjected
	st.LegacyCSCjs = audit.LegacyCSCjs
	st.LegacyExeOrig = audit.LegacyExeOrig
	st.LegacyAsarUpstream = audit.LegacyAsarUpstream

	if audit.SignedOnly && !audit.OriginalTreeValid {
		st.Issue = "official_files"
		st.Error = claudeinject.ErrOfficialFiles.Error()
		return st
	}
	if !audit.ExeSignatureValid {
		st.Error = audit.ExeSignatureError
		return st
	}
	if runtime.GOOS == "windows" && audit.ExpectedASARHash == "" {
		st.Issue = "unsupported_version"
		st.Error = "Claude Desktop 签名有效，但 Lee Sandbox 尚无此版本的原始资源校验信息。请更新 Lee Sandbox 后重新检测。"
		return st
	}
	if audit.VersionMismatch {
		st.Issue = "version_mismatch"
		st.Error = "无法确认 Claude Desktop 签名程序与安装目录的版本一致。请完成官方客户端更新后重新检测。"
		return st
	}
	if audit.ASAROriginalKnown && !audit.ASAROriginal {
		if audit.ASARRepairable {
			st.Error = "检测到可恢复的旧版资源，请先运行 sandbox.exe claude-desktop --repair-legacy --dry-run 预览。程序不会自动改动客户端。"
		} else {
			st.Error = "原始 app.asar 与合约哈希不一致且缺少可验证 upstream；请从官方安装包修复 Claude Desktop。"
		}
		return st
	}
	if runtime.GOOS == "windows" && (!audit.ASAROriginalKnown || audit.ASARInjected) {
		st.Error = "未能确认原始资源版本，已暂停启动"
		return st
	}
	st.Ready = true

	if !audit.SignedOnly && stageRoot != "" {
		if stage, err := claudeinject.FindPreparedStage(install, stageRoot); err == nil && stage != nil {
			st.StagedReady = true
			st.StagedPath = stage.StageDir
		}
	}
	return st
}

func (st DesktopStatus) packageReady() bool {
	if runtime.GOOS == "darwin" {
		return st.Ready && st.SignatureValid && st.Version == macDesktopVersion
	}
	// The executable version may omit the package identity's zero revision.
	return st.Ready && (st.Version == claudeinject.OfficialMSIXVersion || st.Version+".0" == claudeinject.OfficialMSIXVersion)
}

// A timeout or an unavailable system tool provides no signature verdict.
func macAuditMessage(issue string, english bool) string {
	switch issue {
	case "audit_timeout":
		if english {
			return "Local app verification timed out. Try again."
		}
		return "本机应用验证超时，请重试。"
	case "audit_cancelled":
		if english {
			return "Local app verification was cancelled."
		}
		return "已取消本机应用验证。"
	case "audit_failed":
		if english {
			return "Local app verification failed to finish. Try again."
		}
		return "本机应用验证未完成，请重试。"
	}
	return ""
}

// The local audit contains full file paths, OS errors and backup details.
// Limit the web response to the fields used to describe the installation.
// Never echo the raw lookup or signature error to the workbench.
func (st DesktopStatus) publicDesktopStatus() map[string]any {
	if runtime.GOOS == "darwin" {
		out := map[string]any{
			"platform": "darwin", "download_mode": "official",
			"package_version": macDesktopVersion, "package_size": macDesktopBytes, "package_ready": st.packageReady(),
			"installed": st.Installed, "ready": st.Ready, "version": st.Version,
			"signature_valid": st.SignatureValid, "signature_status": st.SignatureStatus,
		}
		if !st.packageReady() {
			out["issue"] = st.Issue
			out["error"] = "请安装已核验的 macOS 版 Claude Desktop。"
			if st.Installed {
				out["error"] = "无法确认 Claude Desktop 版本或 Anthropic 签名。已阻止启动。"
			}
			switch st.Issue {
			case "audit_timeout", "audit_cancelled", "audit_failed":
				out["error"] = macAuditMessage(st.Issue, false)
			case "isolation_unavailable":
				out["error"] = macDesktopIsolationMessage
			case "isolation_check_failed":
				out["error"] = macIsolationRetry
			}
		}
		return out
	}
	out := map[string]any{
		"package_version": claudeinject.OfficialMSIXVersion, "package_size": claudeinject.OfficialMSIXBytes,
		"package_ready": st.packageReady(),
		"installed":     st.Installed, "ready": st.Ready, "version": st.Version,
		"patched": st.Patched, "signature_valid": st.SignatureValid,
		"signature_status": st.SignatureStatus, "asar_original": st.ASAROriginal,
		"asar_original_known": st.ASAROriginalKnown, "asar_injected": st.ASARInjected,
		"staged_ready": st.StagedReady, "legacy_cs_cjs": st.LegacyCSCjs,
		"legacy_exe_orig": st.LegacyExeOrig, "legacy_asar_upstream": st.LegacyAsarUpstream,
	}
	// Use a closed set of safe errors. The original inspection error can
	// contain an installation path or a Windows account name.
	switch st.Issue {
	case "official_files":
		out["issue"], out["error"] = st.Issue, claudeinject.ErrOfficialFiles.Error()
		return out
	case "upgrade_incomplete":
		out["issue"], out["error"] = st.Issue, claudeinject.ErrDesktopUpgradeIncomplete.Error()
		return out
	case "inventory_unavailable":
		out["issue"], out["error"] = st.Issue, claudeinject.ErrDesktopInventory.Error()
		return out
	case "version_mismatch":
		out["issue"], out["error"] = st.Issue, "无法确认 Claude Desktop 签名程序与安装目录的版本一致。请完成官方客户端更新后重新检测。"
		return out
	case "unsupported_version":
		out["issue"], out["error"] = st.Issue, "当前 Claude Desktop 版本暂不支持。可在 Lee Sandbox 中安装已核验的固定版本。"
		return out
	}
	switch {
	case !st.Installed:
		out["error"] = "未找到 Claude Desktop，可单独使用沙箱内的 Claude Code CLI。"
	case st.Ready:
		return out
	case !st.SignatureValid:
		out["error"] = "无法验证 Claude Desktop 的 Anthropic 签名，已暂停启动。请检查客户端或安装已核验的固定版本。"
	case st.Audit != nil && st.Audit.ExpectedASARHash == "":
		out["error"] = "当前版本暂无匹配的资源校验信息，已暂停启动。"
	case !st.ASAROriginalKnown:
		out["error"] = "当前版本的资源尚未通过校验，已暂停启动。"
	default:
		out["error"] = "客户端资源与版本不匹配，已暂停启动。请从官方渠道修复客户端。"
	}
	if a := st.Audit; st.Installed && a != nil && (a.ExeRepairable || a.ASARRepairable) &&
		(st.SignatureValid || a.ExeRepairable) && (st.ASAROriginal || a.ASARRepairable) {
		out["error"] = "检测到可修复的旧安装。请保存工作并退出所有 Claude Desktop 窗口，再运行 sandbox.exe claude-desktop --repair-legacy --dry-run 预览。"
	}
	return out
}

// RunWorker is the worker the split SDK of a sandbox's Claude Desktop spawns:
// this program re-entered with `worker --sandbox <id>`. The grant comes from
// the environment the launcher gave the Desktop.
func (s *Service) RunWorker(sb *Sandbox) error {
	runner, err := s.RelayRunner(sb)
	if err != nil {
		return err
	}
	// The bridge pipe is a fourth stdio handle, which Windows does not pass on
	// to a child; there the inherited grant alone is the worker's credential.
	fd := uintptr(3)
	if os.PathSeparator == '\\' {
		fd = 0
	}
	return worker.RunWithGrant(fd, os.Stdin, os.Stdout, runner)
}

// OpenClaudeDesktop uses the original signed application with a separate
// profile on Windows. Other hosts use a private staged copy.
// Duplicate open calls for an active
// sandbox return the existing process's wait channel instead of spawning a
// second Desktop.
func (s *Service) OpenClaudeDesktop(id string, log func(string)) (wait func() error, err error) {
	return s.openClaudeDesktop(context.Background(), id, nil, log)
}

func (s *Service) openClaudeDesktop(ctx context.Context, id string, restart *desktopRestartGrant, log func(string)) (wait func() error, err error) {
	if s.launchDisabled {
		return nil, ErrDesktopRequired
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}

	if sb.webOnly() {
		return nil, errFullSandboxRequired
	}
	if restart != nil && (id != sb.ID || sb.ID != restart.Target.Record.Sandbox || sb.CreatedAt != restart.Target.Created || runtime.GOOS != "windows") {
		return nil, s.expiredDesktopRestart()
	}
	id = sb.ID
	if runtime.GOOS == "darwin" {
		return s.openMacDesktop(ctx, sb, log)
	}
	if runtime.GOOS != "windows" {
		if existing := s.activeDesktop(id); existing != nil {
			return existing.wait, nil
		}
	} else {
		// A GUI and a separate CLI must not race to launch the same profile.
		unlock, lockErr := s.acquireSandboxOpLock(id, "claude-desktop", "")
		if lockErr != nil {
			return nil, lockErr
		}
		defer unlock()
		sb, err = s.get(id)
		if err != nil {
			return nil, err
		}
	}

	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return nil, err
	}
	if !ProxyRunning(ports) {
		return nil, fmt.Errorf("沙箱「%s」的代理未运行，请先启动沙箱", sb.Name)
	}
	launch := settingsForDesktop(sb, ports)
	routeCtx := ctx
	install, err := claudeinject.Locate()
	if err != nil {
		if errors.Is(err, claudeinject.ErrDesktopUpgradeIncomplete) || errors.Is(err, claudeinject.ErrDesktopInventory) || errors.Is(err, claudeinject.ErrOfficialFiles) {
			return nil, err
		}
		return nil, errors.New("未找到 Claude Desktop，请先安装受支持的官方版本")
	}
	if runtime.GOOS == "windows" {
		// Shared across the GUI and CLI. Hold through activation or cmd.Start
		// and initial process registration, never for the session lifetime.
		unlockInstall, lockErr := install.AcquireLaunchLock()
		if lockErr != nil {
			return nil, lockErr
		}
		defer unlockInstall()
		if !desktopProfileSafe(s.Paths, id) {
			return nil, s.desktopRouteError(errDesktopProfile)
		}
		var ok bool
		launch.routeKey, ok = s.desktopRouteKey(routeCtx, sb, ports)
		if !ok {
			return nil, s.desktopRouteError(errDesktopRouteChanged)
		}
		if err := s.verifyLaunchRoute(sb, ports); err != nil {
			return nil, err
		}
		existing := s.activeDesktop(id)
		ev := s.watchDesktopRoute(ctx, sb, "", 0)
		target, offer := s.desktopRestartCandidate(ctx, sb, install, launch, ev, existing)
		if restart != nil {
			if !offer || target != restart.Target || !time.Now().Before(restart.Until) {
				return nil, s.expiredDesktopRestart()
			}
		} else if offer {
			return nil, s.offerDesktopRestart(target)
		} else if existing != nil {
			if err := s.checkDesktopSettings(existing, sb, ports); err != nil {
				return nil, err
			}
		}
		if err := s.desktopLaunchOwner(id, install.Exe, ev, liveDesktopStartMS); err != nil {
			return nil, s.desktopRouteError(err)
		}
		if restart == nil && (ev.Running || ev.Unavailable || existing != nil) {
			if ev.observedRoute != "" && ev.observedRoute != launch.routeKey {
				return nil, s.desktopRouteError(errDesktopRouteChanged)
			}
			if install.SignedOnly() {
				if st := desktopStatusForInstall(install, ""); !st.Ready {
					return nil, errors.New(st.Error)
				}
			}
			if err := s.confirmDesktopRoute(routeCtx, sb, ports, launch.routeKey); err != nil {
				return nil, s.desktopRouteError(err)
			}
			return s.reuseSignedDesktop(sb, ev, existing, s.restoreDesktopWindow, log)
		}
		if err := s.checkDesktopHostFolders(); err != nil {
			return nil, err
		}
		probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		dp := s.verifyBrowserSOCKSDataPlane(probeCtx, sb, ports)
		if dp.ErrorClass == "origin_rejected" {
			return nil, fmt.Errorf("sbx: origin_rejected: %s。此次未打开 Claude Desktop，请稍后重试", dp.Detail)
		}
		if !dp.OK() {
			return nil, fmt.Errorf("sbx: proxy_unavailable: Claude Desktop 未启动，沙箱代理检查失败（%s）。请检查此沙箱线路。", dp.Detail)
		}
		if log != nil && (dp.Attempts > 1 || dp.InteractiveChallenge) {
			log(dp.launchNotice(s.Prefs().Language))
		}
	}
	stageRoot := filepath.Join(s.Paths.Local, claudeinject.StageDirName)
	status := desktopStatusForInstall(install, stageRoot)
	if !status.Ready {
		return nil, errors.New(status.Error)
	}

	if err := claudeinject.VerifyOriginal(install); err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" && !s.sameDesktopRoute(routeCtx, sb, ports, launch.routeKey) {
		return nil, s.desktopRouteError(errDesktopRouteChanged)
	}
	if restart != nil {
		if err := s.applyDesktopRestart(ctx, sb, ports, install, launch, *restart, log); err != nil {
			return nil, err
		}
	}

	sandboxRoot := s.Paths.BrowserDir(sb.ID)
	managedDir := claudeinject.DefaultManagedDir(sandboxRoot)
	install.StageRoot = stageRoot

	// Reserve the lifecycle slot before expensive staging/profile work. A
	// concurrent Open for the same sandbox then joins the first launch.
	session := s.reserveDesktopSettings(id, launch)
	if session == nil {
		if runtime.GOOS == "windows" {
			// Never report a concurrently reserved slot as a restored window.
			return nil, errors.New("此沙箱的 Claude Desktop 正在启动或退出，请稍后重试")
		}
		if existing := s.activeDesktop(id); existing != nil {
			if err := s.checkDesktopSettings(existing, sb, ports); err != nil {
				return nil, err
			}
			return existing.wait, nil
		}
		return nil, errors.New("无法注册 Claude Desktop 生命周期状态")
	}
	fail := func(err error) (func() error, error) {
		s.finishDesktopStartFailure(id, err)
		return nil, err
	}

	if runtime.GOOS == "windows" {
		profile := filepath.Join(managedDir, "user-data")
		lang, _ := browserLanguage(sb.Locale)
		posix, languages := desktopPOSIXLocale(sb.Locale)
		release, err := install.HoldOfficialFiles()
		if err != nil {
			return fail(err)
		}
		defer release()
		cmd, err := claudeinject.SignedDesktopCommand(install, profile, ports.BrowserSocks, lang, claudeinject.DesktopLocaleSettings{TZ: sb.Timezone, Lang: posix, LCAll: posix, Language: languages})
		if err != nil {
			return fail(err)
		}
		// Signature checks and network probes can take several seconds. Refuse
		// to open a window with a route or settings that changed meanwhile.
		if e := s.confirmDesktopRoute(routeCtx, sb, ports, launch.routeKey); e != nil {
			return fail(s.desktopRouteError(e))
		}
		stdin, e := cmd.StdinPipe()
		if e != nil {
			return fail(e)
		}
		s.desktopMu.Lock()
		if session.State != DesktopStateStarting {
			s.desktopMu.Unlock()
			_ = stdin.Close()
			return fail(errors.New("Desktop launch cancelled"))
		}
		e = startManagedClient(cmd, profile)
		if e == nil {
			session.LaunchID = claudeinject.NewLaunchID()
			session.Profile = profile
			session.cmd = cmd
			session.stdin = stdin
			session.PID = cmd.Process.Pid
			session.StartedAt = time.Now().UTC()
			session.StartedMS = processCreationMS(cmd.Process.Pid)
			session.State = DesktopStateRunning
		}
		s.desktopMu.Unlock()
		if e != nil {
			_ = stdin.Close()
			return fail(e)
		}
		go s.waitDesktop(id, session, cmd, stdin)
		s.beginDesktopLaunchSample(*sb, session)
		select {
		case <-session.done:
			if s.Prefs().Language == "en-US" {
				return nil, errors.New("Claude Desktop quit immediately after launch. Check for another instance or sign-in window.")
			}
			return nil, errors.New("Claude Desktop 启动后立即退出，请检查是否有其他实例或登录窗口")
		case <-time.After(1400 * time.Millisecond):
		}
		recordErr := s.rememberDesktopStart(id, session.launchSettings, session.PID, session.StartedMS)
		if log != nil {
			log(session.launchSettings.startMessage(s.Prefs().Language, status.Version, sb.Name, recordErr == nil))
		}
		return session.wait, nil
	}
	stage, err := claudeinject.StageInstall(install, stageRoot)
	if err != nil {
		return fail(fmt.Errorf("stage Claude Desktop: %w", err))
	}
	install = stage.Install
	session.StagedPath = stage.StageDir

	launchID := claudeinject.NewLaunchID()
	session.LaunchID = launchID
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	split := claudeinject.NewSplitConfig(
		"claude", // the Claude Code CLI the Desktop spawns for Code tools
		[]string{self, "worker", "--sandbox", sb.ID},
		nil,
		launchID,
		DesktopVersion,
		filepath.Join(managedDir, "usage"),
	)
	profile, err := claudeinject.NewProfile(sandboxRoot, fmt.Sprintf("socks5://127.0.0.1:%d", ports.BrowserSocks), launchID, split)
	if err != nil {
		return fail(fmt.Errorf("生成 Claude 配置失败：%w", err))
	}
	profile.UserDataDir = filepath.Join(managedDir, "user-data")
	profile.Timezone = sb.Timezone
	// R7-P2-03: follow the sandbox locale. zh -> zh-CN / zh-CN,zh;
	// en -> en-US / en-US,en. Languages is the ordered split of
	// AcceptLanguages instead of a hard-coded English second entry. The JS
	// language guard is policy-driven and blocks Chinese only under an
	// explicit en-only policy (desktop-permissions.cjs).
	profile.Language, profile.AcceptLanguages = browserLanguage(sb.Locale)
	profile.Languages = desktopProfileLanguages(profile.Language, profile.AcceptLanguages)

	session.Profile = profile.UserDataDir

	// The Desktop hands its environment to the worker it spawns. Keep the
	// grant in the child environment so concurrent sandbox launches never
	// overwrite each other's worker token in the host process. Locale and
	// optional HTTP CONNECT entries are merged by the launcher after the
	// host proxy/locale scrub.
	extraEnv := desktopLaunchExtraEnv(sb, ports, split.WorkerGrant)
	cmd, err := claudeinject.LaunchWithEnv(install, managedDir, profile,
		extraEnv,
		"--user-data-dir="+profile.UserDataDir)
	if err != nil {
		return fail(fmt.Errorf("启动 Claude Desktop 失败：%w", err))
	}

	// The Desktop's standard input is its owner channel: the injection takes
	// its end as the owner going away and then refuses every session. The
	// launcher keeps the pipe open until the Desktop exits.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fail(fmt.Errorf("启动 Claude Desktop 失败：%w", err))
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return fail(fmt.Errorf("启动 Claude Desktop 失败：%w", err))
	}

	now := time.Now().UTC()
	s.desktopMu.Lock()
	session.cmd = cmd
	session.stdin = stdin
	session.PID = cmd.Process.Pid
	session.StartedAt = now
	session.StartedMS = processCreationMS(cmd.Process.Pid)
	session.State = DesktopStateRunning
	session.LastError = ""
	s.desktopMu.Unlock()

	if log != nil {
		log(fmt.Sprintf("Claude Desktop %s 已为沙箱「%s」打开（私有副本：%s）", DesktopVersion, sb.Name, stage.StageDir))
	}

	go s.waitDesktop(id, session, cmd, stdin)
	return session.wait, nil
}

// A command line proves the requested Chromium language, not the current
// Desktop UI preference. Never rewrite a running profile or launch a second
// instance to resolve a mismatch. Only report success after window recovery.
func (s *Service) reuseSignedDesktop(sb *Sandbox, ev desktopRouteEvidence, existing *DesktopSession, restore func(*Sandbox, desktopRouteEvidence) bool, log func(string)) (func() error, error) {
	english := s.Prefs().Language == "en-US"
	message := func(zh, en string) string {
		if english {
			return en
		}
		return zh
	}
	if !ev.Running || ev.MainPID <= 0 || ev.MainStarted <= 0 {
		return nil, errors.New(message("未能确认 Claude 客户端进程状态，请稍后重试", "Could not verify the running Claude Desktop process. Try again shortly."))
	}
	if existing != nil {
		s.desktopMu.Lock()
		current := existing.State == DesktopStateRunning && existing.SandboxID == sb.ID && existing.PID == ev.MainPID && existing.StartedMS == ev.MainStarted
		if existing.Profile != "" {
			want := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
			current = current && sameBrowserProfilePath(existing.Profile, want)
		}
		changed := existing.launchSettings != nil && existing.launchSettings.routeKey != "" && existing.launchSettings.routeKey != ev.observedRoute
		s.desktopMu.Unlock()
		if !current {
			return nil, errors.New(message("Claude Desktop 进程状态已变化，请稍后重试", "The Claude Desktop process changed. Try again shortly."))
		}
		if changed {
			return nil, s.desktopRouteError(errDesktopPriorRoute)
		}
	}
	if err := desktopLaunchCheck(ev, sb); err != nil {
		if err == errDesktopPriorRoute {
			return nil, s.desktopRouteError(err)
		}
		if english {
			if err == errDesktopLegacyWebRTC {
				return nil, errors.New("This Claude Desktop instance lacks the WebRTC restriction on non-proxied UDP. Save your work, quit this instance completely and reopen it from the sandbox.")
			}
			if ev.Unavailable {
				return nil, errors.New("Could not verify the Claude Desktop process and proxy. Try again shortly.")
			}
			return nil, errors.New("The running Claude Desktop language, time zone or proxy may differ from this sandbox. Save your work, quit this instance and reopen it.")
		}
		return nil, err
	}
	if !desktopProfileSafe(s.Paths, sb.ID) {
		return nil, s.desktopRouteError(errDesktopProfile)
	}
	matches, err := claudeinject.SignedDesktopLocaleMatches(s.Paths.BrowserDir(sb.ID), ev.Locale)
	unknownLocale := os.IsNotExist(err)
	switch {
	case err != nil && !unknownLocale:
		return nil, errors.New(message("无法读取此沙箱的 Claude Desktop 语言配置。请稍后重试或检查 config.json。", "Could not read the Claude Desktop language setting in this sandbox. Retry or check config.json."))
	case !unknownLocale && !matches:
		return nil, errors.New(message("Claude Desktop 保存的界面语言与沙箱不同。请保存工作，完全退出此沙箱的客户端后重新打开。", "The saved Claude Desktop language differs from this sandbox. Save your work, quit this instance completely, then reopen it."))
	}
	if ev.observedRoute != "" && !s.sameDesktopRoute(context.Background(), sb, ev.observedPorts, ev.observedRoute) {
		return nil, s.desktopRouteError(errDesktopRouteChanged)
	}
	if !restore(sb, ev) {
		if ev.WindowState == "none" {
			return nil, errors.New(message("Claude Desktop 仍在后台运行，未找到可恢复的主窗口。请从系统托盘打开，或保存工作并完全退出此客户端后再试。", "Claude Desktop is running in the background without a main window to restore. Open it from the system tray or save your work, quit this instance and try again."))
		}
		if ev.WindowState == "multiple" {
			return nil, errors.New(message("此沙箱有多个 Claude Desktop 窗口，请在任务栏选择要使用的窗口。", "This sandbox has multiple Claude Desktop windows. Select the one you need from the taskbar."))
		}
		return nil, errors.New(message("此沙箱的 Claude Desktop 进程仍在运行，但未能显示原窗口。请稍后重试或从系统托盘打开。", "Claude Desktop is running in this sandbox, but its window could not be restored. Try again or open it from the system tray."))
	}
	if log != nil {
		// The GUI displays the last progress line. Keep legacy warnings on it.
		msg := message("已显示此沙箱的 Claude Desktop 原窗口。", "Restored the Claude Desktop window for this sandbox.")
		if unknownLocale {
			msg += message("旧窗口未记录界面语言，当前语言未核实。", " The window has no saved language. Its display language is unverified.")
		}
		if ev.StartTimezone == "" {
			msg += message("旧窗口的启动时区未记录。", " Its launch time zone is unknown.")
		}
		if unknownLocale || ev.StartTimezone == "" {
			msg += message("如需应用当前设置，请保存工作，完全退出该客户端后重新打开。", " To apply current settings, save your work, quit this client and reopen it.")
		}
		log(msg)
	}
	if existing != nil {
		return existing.wait, nil
	}
	return func() error { return nil }, nil
}

func (s *Service) waitDesktop(id string, session *DesktopSession, cmd *exec.Cmd, stdin io.Closer) {
	waitErr := cmd.Wait()
	_ = stdin.Close()

	now := time.Now().UTC()
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	if session.StoppedAt == nil {
		session.StoppedAt = &now
	}
	session.waitErr = waitErr
	if session.stopSampling != nil {
		session.stopSampling()
	}
	session.launchSample = nil
	switch session.State {
	case DesktopStateStopping, DesktopStateStopped:
		// StopClaudeDesktop requested the exit. Once the process has actually
		// exited and done is about to close, the terminal state is stopped so
		// the session no longer blocks a new launch for this sandbox.
		session.State = DesktopStateStopped
		if session.StoppedAt == nil {
			session.StoppedAt = &now
		}
	default:
		if waitErr != nil {
			session.State = DesktopStateFailed
			session.LastError = waitErr.Error()
		} else {
			session.State = DesktopStateExited
		}
	}
	close(session.done)
}

// markDesktopStoppedAfterDone closes the stopping -> stopped transition for a
// session whose done channel was already closed. It is only called after
// observing done, so the process tree is gone or its waiter has finished.
func (s *Service) markDesktopStoppedAfterDone(id string, done chan struct{}) {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	sess := s.desktops[id]
	if sess == nil || sess.done != done || sess.State != DesktopStateStopping {
		return
	}
	now := time.Now().UTC()
	sess.State = DesktopStateStopped
	if sess.StoppedAt == nil {
		sess.StoppedAt = &now
	}
}

type desktopLaunchSettings struct {
	lang, timezone string
	socks          int
	routeKey       string
	launchID       string
}

func settingsForDesktop(sb *Sandbox, ports Ports) *desktopLaunchSettings {
	lang, _ := browserLanguage(sb.Locale)
	return &desktopLaunchSettings{lang: lang, timezone: sb.Timezone, socks: ports.BrowserSocks}
}

// Only the final toast stays visible. A process that survived startup
// does not establish that its window or sign-in page loaded.
func (launch desktopLaunchSettings) startMessage(uiLanguage, version, sandbox string, recorded bool) string {
	if uiLanguage == "en-US" {
		msg := fmt.Sprintf("Signed Claude Desktop %s process started. Sign-in page unverified. Sandbox %s · Launch language %s · %s · Local proxy %d.", version, sandbox, launch.lang, launch.timezone, launch.socks)
		if !recorded {
			msg += " Could not save the launch time zone. Check the settings next time."
		}
		return msg
	}
	msg := fmt.Sprintf("签名版 Claude Desktop %s 进程已启动，登录页未验证。沙箱 %s · 启动语言 %s · %s · 本机代理 %d。", version, sandbox, launch.lang, launch.timezone, launch.socks)
	if !recorded {
		msg += "未能保存启动时区记录，下次打开时请核对设置。"
	}
	return msg
}

// launchSettings is immutable after reservation. Validate before returning a
// waiter, even while another UI request is starting the same signed client.
func (s *Service) checkDesktopSettings(sess *DesktopSession, sb *Sandbox, ports Ports) error {
	want := settingsForDesktop(sb, ports)
	if old := sess.launchSettings; old != nil && (old.lang != want.lang || old.timezone != want.timezone || old.socks != want.socks) {
		if s.Prefs().Language == "en-US" {
			return errors.New("The sandbox language, time zone or proxy port has changed. Save your work, quit this Claude Desktop instance and reopen it.")
		}
		return errors.New("沙箱的语言、时区或代理端口已更改，请保存工作并关闭此沙箱的 Claude Desktop 后重新打开")
	}
	return nil
}
func (s *Service) reserveDesktop(id, _ string) *DesktopSession {
	return s.reserveDesktopSettings(id, nil)
}

func (s *Service) reserveDesktopSettings(id string, settings *desktopLaunchSettings) *DesktopSession {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	if s.desktops == nil {
		s.desktops = map[string]*DesktopSession{}
	}
	if existing := s.desktops[id]; existing != nil && desktopStateActive(existing.State) {
		return nil
	}
	session := &DesktopSession{
		SandboxID:      id,
		launchSettings: settings,
		State:          DesktopStateStarting,
		StartedAt:      time.Now().UTC(),
		done:           make(chan struct{}),
	}
	s.desktops[id] = session
	return session
}

func (s *Service) finishDesktopStartFailure(id string, err error) {
	now := time.Now().UTC()
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	if sess := s.desktops[id]; sess != nil {
		sess.State = DesktopStateFailed
		sess.LastError = err.Error()
		sess.StoppedAt = &now
		select {
		case <-sess.done:
		default:
			close(sess.done)
		}
	}
}

func (s *Service) activeDesktop(id string) *DesktopSession {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	sess := s.desktops[id]
	if sess == nil || !desktopStateActive(sess.State) {
		return nil
	}
	if sess.State == DesktopStateStopping {
		// A done channel closed before the waiter's final state transition is
		// still terminal: never let it block a fresh launch.
		select {
		case <-sess.done:
			now := time.Now().UTC()
			sess.State = DesktopStateStopped
			if sess.StoppedAt == nil {
				sess.StoppedAt = &now
			}
			return nil
		default:
		}
	}
	if sess.State == DesktopStateRunning && !s.desktopProcessOwnsLocked(sess) {
		return nil
	}
	return sess
}

func desktopStateActive(state string) bool {
	return state == DesktopStateStarting || state == DesktopStateRunning || state == DesktopStateStopping
}

func (s *Service) desktopProcessOwnsLocked(sess *DesktopSession) bool {
	if sess == nil || sess.PID <= 0 {
		return false
	}
	if !processAlive(sess.PID) {
		return false
	}
	if sess.StartedMS > 0 && processCreationMS(sess.PID) != sess.StartedMS {
		return false
	}
	if sess.Profile != "" && (sess.cmd == nil || !ownsDesktopProcess(sess.PID, sess.StartedMS, sess.Profile, sess.processImage())) {
		return false
	}
	return true
}

func (sess *DesktopSession) processImage() string {
	if sess.image != "" {
		return sess.image
	}
	if sess.cmd == nil {
		return ""
	}
	return sess.cmd.Path
}

// StopClaudeDesktop gracefully closes the sandbox's recorded Desktop and
// then force-recycles its exact process tree if it does not exit. The PID,
// creation time, and user-data profile are checked before any kill so a
// reused PID or another sandbox's process cannot be targeted.
func (s *Service) StopClaudeDesktop(id string) error {
	if runtime.GOOS == "darwin" {
		return s.closeMacDesktop(context.Background(), id, nil, workbenchExitProgress{})
	}
	s.desktopMu.Lock()
	sess := s.desktops[id]
	if sess == nil || !desktopStateActive(sess.State) {
		s.desktopMu.Unlock()
		return nil
	}
	sess.State = DesktopStateStopping
	stdin := sess.stdin
	pid := sess.PID
	profile := sess.Profile
	image := ""
	if sess.cmd != nil {
		image = sess.cmd.Path
	}
	startedMS := sess.StartedMS
	done := sess.done
	s.desktopMu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}

	owns := func() bool {
		if pid <= 0 || !processAlive(pid) {
			return false
		}
		if startedMS > 0 && processCreationMS(pid) != startedMS {
			return false
		}
		if profile != "" && !ownsDesktopProcess(pid, startedMS, profile, image) {
			return false
		}
		return true
	}

	if owns() {
		_ = gracefulDesktopTree(pid)
	}
	select {
	case <-done:
		s.markDesktopStoppedAfterDone(id, done)
		return nil
	case <-time.After(5 * time.Second):
	}

	if owns() {
		if err := forceKillDesktopTree(pid); err != nil {
			return fmt.Errorf("强制结束 Claude Desktop 进程树失败：%w", err)
		}
	}
	select {
	case <-done:
		s.markDesktopStoppedAfterDone(id, done)
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("Claude Desktop 已请求退出，但进程仍未结束")
	}
}

// DesktopInstanceStatusFor returns the registered lifecycle record for one
// sandbox. The boolean is false when no launch has been registered.
func (s *Service) DesktopInstanceStatusFor(id string) (DesktopInstanceStatus, bool) {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	sess := s.desktops[id]
	if sess == nil {
		return DesktopInstanceStatus{}, false
	}
	return sess.status(), true
}

// DesktopInstanceStatuses returns all in-process Desktop registrations.
func (s *Service) DesktopInstanceStatuses() []DesktopInstanceStatus {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	out := make([]DesktopInstanceStatus, 0, len(s.desktops))
	for _, sess := range s.desktops {
		out = append(out, sess.status())
	}
	return out
}

// LaunchClaudeDesktop opens the sandbox's isolated Claude Desktop and returns
// once it is running. waitDesktop owns the session lifetime. Never use an
// HTTP progress writer after the request has returned. This is the native client
// (requires the matching official Claude Desktop on the host); OpenClaude is
// the always-available Claude Code client inside the sandbox.
func (s *Service) LaunchClaudeDesktop(ctx context.Context, id string, log func(string)) error {
	_, err := s.openClaudeDesktop(ctx, id, nil, log)
	return err
}

// OpenClaude opens the sandbox's Claude Code client (the CLI prebaked in the
// guest) in a host terminal window attached to the running sandbox, the same
// way Code Sandbox's "打开 Claude" action does. It works without Claude
// Desktop installed; Claude Desktop is launched separately by
// LaunchClaudeDesktop.
func (s *Service) OpenClaude(ctx context.Context, id string, log func(string)) error {
	return s.OpenClaudeCodeTerminal(ctx, id, log)
}

// RevertClaudeDesktop is the compatibility wrapper for the explicit legacy
// repair. It never runs automatically; callers must invoke the CLI repair
// command or this function after reviewing the audit.
func RevertClaudeDesktop() error {
	receipt, err := claudeinject.RepairLegacyInstall(claudeinject.DefaultLegacyBackupRoot())
	if err != nil {
		return err
	}
	if receipt != nil && receipt.Error != "" {
		return errors.New(receipt.Error)
	}
	return nil
}
