package sbx

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// OpenTerminal launches a visible host terminal attached to the sandbox at the
// given project directory (as the workspace user).
func (s *Service) OpenTerminal(ctx context.Context, id, cwd string) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return fmt.Errorf("未能确认 WSL 运行状态：%w", err)
	}
	if !up {
		return fmt.Errorf("%w: 沙箱未运行，无法打开终端", ErrInvalid)
	}
	if sb.Status != StatusRunning {
		return fmt.Errorf("%w: 请先启动沙箱", ErrInvalid)
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "open-terminal", "")
	if err != nil {
		return err
	}
	defer unlock()
	sb, err = s.Store.GetSandbox(sb.ID)
	if err != nil {
		return err
	}
	if sb.webOnly() {
		return errFullSandboxRequired
	}
	if sb.Status != StatusRunning || !s.runtime.Running(sb) {
		return fmt.Errorf("%w: 请先启动沙箱", ErrInvalid)
	}
	owner, err := s.runtime.registeredPlacement(sb)
	if err != nil {
		return err
	}
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd = ClaudeWorkDir
	}
	if err := s.requireWorkspaceDirectory(ctx, sb, cwd); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" && !usesLima {
		return fmt.Errorf("当前平台不支持从服务端打开终端窗口")
	}
	ready := s.refreshLocalTerminalProxy(ctx, sb, owner)
	if err := s.confirmRunningWorkspace(ctx, sb, owner); err != nil {
		return err
	}
	args, err := s.localTerminalArgs(ctx, sb, cwd)
	if err != nil {
		return err
	}
	if !ready {
		args = slices.Insert(args, 9, "LEE_PROXY_UNVERIFIED=1")
	}
	return s.launchTerminal(sb, "", "wsl.exe", args)
}

// The local terminal is independent of sshd and host SSH settings.
// Only enter the verified guest as workspace, using its own login profile.
func (s *Service) localTerminalArgs(ctx context.Context, sb *Sandbox, cwd string) ([]string, error) {
	if err := validateGuestCwd(cwd); err != nil {
		return nil, err
	}
	check, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	shell, err := s.runtime.RootExecContext(check, sb, "getent passwd workspace | cut -d: -f7")
	if err != nil {
		return nil, fmt.Errorf("无法读取 workspace 登录 Shell")
	}
	shell = strings.TrimSpace(shell)
	switch shell {
	case "/bin/bash", "/usr/bin/bash", "/bin/zsh", "/usr/bin/zsh":
	default:
		return nil, fmt.Errorf("%w: workspace 登录 Shell 不受支持，请在沙箱中检查 Bash 或 Zsh", ErrInvalid)
	}
	if err := s.runtime.ensureTerminalPrompt(check, sb); err != nil {
		return nil, err
	}
	if _, err := s.runtime.registeredPlacement(sb); err != nil {
		return nil, err
	}
	if !s.runtime.Running(sb) {
		return nil, fmt.Errorf("沙箱已停止，请重新启动")
	}
	return []string{"-d", sb.DistroName(), "-u", WorkspaceUser, "--cd", cwd, "--exec", "/usr/bin/env", "LEE_LOCAL_TERMINAL=1", shell, "-il"}, nil
}

// OpenClaudeCodeTerminal opens a visible host terminal attached to the running
// sandbox and starts the prebaked Claude Code CLI in /workspace. This is the
// primary "Claude" action: it needs no host Claude Desktop installation and
// runs through the sandbox proxy and the sandbox's settings.json.
//
// Before opening the terminal it runs the same AIComponentStatus detection as
// the AI component page (binary, version and required dependencies), and makes
// sure the sandbox's proxy profile is installed, so a refused or missing
// dependency is reported instead of opening a terminal that cannot connect.
func (s *Service) OpenClaudeCodeTerminal(ctx context.Context, id string, log func(string)) error {
	return s.OpenClaudeCodeTerminalAt(ctx, id, "", log)
}

// OpenClaudeCodeTerminalAt is OpenClaudeCodeTerminal for a specific project
// directory inside the sandbox workspace. An empty cwd defaults to /workspace.
// Every attempt is recorded (launch requested, CLI readiness, proxy probe,
// login state, whether the terminal actually opened) so failures are
// distinguishable: proxy absent, proxy auth failed, DNS failed, upstream
// unreachable, CLI missing, login required, or terminal launch failed.
func (s *Service) OpenClaudeCodeTerminalAt(ctx context.Context, id, cwd string, log func(string)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sb, err := s.lookupSandbox(id)
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" && sb.Status == StatusRunning && !s.launchDisabled &&
		s.runtime != nil && s.runtime.startFn == nil && s.runtime.wslStore != nil && !s.Store.writeBlocked.Load() {
		// A verified repair needs this same operation lock. Wait outside
		// the lock, then give the launch checks their normal time budget.
		wait, stop := context.WithTimeout(ctx, cliServiceWaitBudget)
		err = cliWaitForService(wait, cliNetworkStatus(), func() *cliCheck {
			return s.scheduleCLI(wait, sb, false)
		}, func() {
			if log != nil {
				log(s.restartMessage("正在等待 WSL 代理检查完成。", "Waiting for the WSL proxy check to finish."))
			}
		})
		stop()
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, aiStatusBudget)
	defer cancel()
	if runtime.GOOS == "windows" || usesLima {
		// Serialize setup and handoff, not the interactive CLI session.
		release, lockErr := s.acquireSandboxOpLock(sb.ID, "open-claude-code", "")
		if lockErr != nil {
			if writer, ok := s.cliWriting.Load(sb.ID); ok {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-writer.(chan struct{}):
					release, lockErr = s.acquireSandboxOpLock(sb.ID, "open-claude-code", "")
				}
			}
		}
		if lockErr != nil {
			return lockErr
		}
		defer release()
		ctx = context.WithValue(ctx, cliLaunchLockHeld{}, true)
		cur, err := s.Store.GetSandbox(sb.ID)
		if err != nil || cur.CreatedAt != sb.CreatedAt {
			return ErrLineRevisionConflict
		}
		sb = cur
	}
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd = ClaudeWorkDir
	}
	if sb.webOnly() {
		return errFullSandboxRequired
	}
	rec := ClaudeLaunchRecord{Time: now(), ProjectCwd: cwd, LaunchRequested: true}
	saveRec := func() { s.SaveClaudeLaunchRecord(sb.ID, rec) }
	fail := func(recErr error) error {
		rec.State = "failed"
		rec.Error = recErr.Error()
		saveRec()
		return recErr
	}
	saveRec()
	owner, err := s.runningWorkspace(ctx, sb)
	if err != nil {
		return fail(err)
	}
	if err := s.requireWorkspaceDirectory(ctx, sb, cwd); err != nil {
		return fail(err)
	}
	if err := s.confirmWorkspace(ctx, sb, owner); err != nil {
		return fail(err)
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return fail(fmt.Errorf("%w: 读取沙箱端口失败：%v", ErrInvalid, err))
	}
	var route claudeTerminalRoute
	if runtime.GOOS == "windows" || usesLima {
		route, err = s.readClaudeTerminalRoute(ctx, sb, ports)
		if err != nil {
			rec.ProxyState = "proxy_unverified"
			return fail(err)
		}
	} else if !ProxyRunning(ports) {
		rec.ProxyState = "proxy_absent"
		return fail(fmt.Errorf("%w: 沙箱「%s」的宿主代理未运行（控制端口无响应），请重启沙箱后再打开 Claude", ErrInvalid, sb.Name))
	}
	if runtime.GOOS == "windows" && s.runtime.startFn == nil {
		if added, e := s.runtime.ensureGuestSelfName(ctx, sb); e != nil {
			if log != nil {
				log(e.Error())
			}
		} else if added && log != nil {
			log("已补全 WSL 自动生成的本机名映射。")
		}
	}
	// Re-apply the proxy profile before every launch: it is idempotent, and it
	// guarantees the CLI inherits this sandbox's own egress even for sandboxes
	// created before the profile existed or whose port record was rebuilt.
	// The URL/protocol/credentials come from the single GuestProxySpec.
	host, err := s.runtime.GuestHostAddressContext(ctx, sb)
	if err != nil {
		return fail(fmt.Errorf("%w: 读取沙箱代理地址失败：%w", ErrInvalid, err))
	}
	spec, err := s.guestProxySpecForHost(sb, s.kernel(sb), host)
	if err != nil {
		return fail(fmt.Errorf("%w: 读取沙箱代理端口失败：%v", ErrInvalid, err))
	}
	var pin *claudeGuestPin
	if runtime.GOOS == "windows" || usesLima {
		if err := s.confirmClaudeTerminalRoute(ctx, sb, ports, route); err != nil {
			rec.ProxyState = "proxy_unverified"
			return fail(err)
		}
		pin = &claudeGuestPin{spec, route.live.Proxy.Process}
		if err := pin.verify(spec); err != nil {
			rec.ProxyState = "guest_proxy_unverified"
			return fail(err)
		}
	}
	if err := s.confirmRunningWorkspace(ctx, sb, owner); err != nil {
		return fail(err)
	}
	if err := s.installGuestProxyEnv(ctx, sb, spec); err != nil {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		return fail(fmt.Errorf("%w: 配置 Claude 代理环境失败：%s", ErrInvalid, spec.SanitizeText(err.Error())))
	}
	if log != nil {
		log(s.restartMessage("正在检查 Claude Code 版本、依赖、代理认证和 API 连通性。遇到临时网络故障会自动重试。", "Checking Claude Code, dependencies, proxy authentication and API connectivity. Temporary network failures will be retried."))
	}
	status, err := s.aiComponentStatusForRoute(ctx, sb.ID, false, pin)
	if err != nil {
		return fail(err)
	}
	if status.Probe != nil {
		rec.ProxyState = status.Probe.State
		rec.LoginState = status.Probe.LoginState
	}
	if status.State != "ready" || !status.Installed {
		return fail(claudeTerminalComponentError(status))
	}
	// Check the real guest network path before opening anything: these states
	// are deliberately distinct so the user knows whether the proxy is down,
	// rejecting credentials, failing DNS or the node upstream is unreachable.
	if status.Probe != nil && status.Probe.State != "proxy_ok" {
		saveRec()
		class := status.Probe.ErrorClass
		classSuffix := ""
		if class != "" {
			classSuffix = "（错误分类：" + class + "）"
		}
		if status.Probe.State == "guest_proxy_unreachable" && status.Probe.ErrorClass == ErrClassTimeout {
			return fail(&cliTCPTimeout{fmt.Errorf("%w: Claude 网络预检失败%s：%s", ErrInvalid, classSuffix, status.Probe.summary())})
		}
		switch status.Probe.State {
		case "proxy_auth_failed":
			return fail(fmt.Errorf("%w: Claude 代理认证失败%s：%s", ErrInvalid, classSuffix, status.Probe.summary()))
		case "proxy_auth_required":
			return fail(fmt.Errorf("%w: Claude 代理可达但需要认证，沙箱凭据未生效%s：%s", ErrInvalid, classSuffix, status.Probe.summary()))
		case "proxy_auth_open":
			return fail(fmt.Errorf("%w: Claude 代理未强制认证（匿名/错误凭据可访问），请检查代理认证配置%s：%s", ErrInvalid, classSuffix, status.Probe.summary()))
		case "response_mismatch":
			return fail(fmt.Errorf("%w: Claude 代理受控应答校验失败%s：%s", ErrInvalid, classSuffix, status.Probe.summary()))
		case "dns_failed":
			return fail(fmt.Errorf("%w: Claude 网络预检失败%s：%s", ErrInvalid, classSuffix, status.Probe.summary()))
		case "tls_failed":
			return fail(fmt.Errorf("%w: Claude 网络预检 TLS 失败%s：%s", ErrInvalid, classSuffix, status.Probe.summary()))
		case "protocol_error":
			return fail(fmt.Errorf("%w: Claude 代理协议不匹配%s：%s", ErrInvalid, classSuffix, status.Probe.summary()))
		case "upstream_unreachable":
			return fail(fmt.Errorf("%w: Claude 网络预检失败%s：%s（请检查当前线路节点或稍后重试）", ErrInvalid, classSuffix, status.Probe.summary()))
		default:
			return fail(fmt.Errorf("%w: Claude 网络预检失败%s：%s", ErrInvalid, classSuffix, status.Probe.summary()))
		}
	}
	if status.Probe == nil || !status.Probe.ProxyAuthOK || !status.Probe.ProxyAuthRequired ||
		status.Probe.APIHTTPStatus < 100 || status.Probe.APIHTTPStatus >= 500 || status.Probe.originRejected() {
		return fail(fmt.Errorf("%w: 无法确认 Claude Code CLI 的代理认证或 API 应答，请检查当前线路后重试", ErrInvalid))
	}
	// AIComponentStatus can fall back to another claude found on PATH; the
	// terminal launcher always starts the official prebaked path, so require it.
	// The network check can take several seconds. Confirm the same live
	// installation again before the final guest check and handoff.
	if err := s.confirmRunningWorkspace(ctx, sb, owner); err != nil {
		return fail(err)
	}
	if err := s.requireClaudeTerminalBinary(ctx, sb); err != nil {
		return fail(err)
	}
	rec.CLIReady = true
	saveRec()
	if runtime.GOOS != "windows" && !usesLima {
		return fail(fmt.Errorf("当前平台不支持从服务端打开 Claude 终端窗口"))
	}
	// Check for a gateway change during the API probe, then repeat the
	// workspace and controller checks immediately before handing off.
	current, err := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
	if err != nil {
		rec.ProxyState = "guest_proxy_unverified"
		return fail(fmt.Errorf("%w: 无法复核 WSL 主机代理地址，请重试", ErrInvalid))
	}
	if err := pin.verify(current); err != nil {
		rec.ProxyState = "guest_proxy_unverified"
		return fail(err)
	}
	if err := s.confirmClaudeTerminalRoute(ctx, sb, ports, route); err != nil {
		rec.ProxyState = "proxy_unverified"
		return fail(err)
	}
	if err := s.confirmRunningWorkspace(ctx, sb, owner); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	launchExe, launchArgs := claudeTerminalLaunch(sb, cwd)
	bridge, err := s.prepareLocalMCP(ctx, sb, launchArgs)
	if err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		if bridge != nil {
			bridge.stop()
		}
		return fail(err)
	}
	if err := s.launchTerminal(sb, "Claude Code", launchExe, launchArgs); err != nil {
		if bridge != nil {
			bridge.stop()
		}
		return fail(fmt.Errorf("打开 Claude 终端失败：%w", err))
	}
	rec.TerminalOpened = true
	if rec.LoginState == "login_required" {
		rec.State = "login_required"
	} else {
		rec.State = "launched"
	}
	saveRec()
	if log != nil {
		version := strings.TrimSpace(status.Version)
		if version == "" {
			version = "（版本未知）"
		}
		log(fmt.Sprintf("已请求在沙箱「%s」的终端中启动 Claude Code %s（项目 %s，代理 %s:%d）", sb.Name, version, cwd, spec.Host, spec.Port))
		if status.Probe != nil {
			log(status.Probe.summary())
		}
		if rec.LoginState == "login_required" {
			log("检测到 Claude 尚未登录：请在终端内按提示完成登录")
		}
	}
	return nil
}

// The cwd is an argv entry, never shell text. WSL directly starts a login
// Bash. Reload the protected managed environment after user startup files,
// without putting credentials in the command line or falling back to direct.
const claudeLoginExec = "set +x && . " + guestProxyEnvFile + " && exec "

func claudeTerminalLaunch(sb *Sandbox, cwd string) (string, []string) {
	args := []string{"-d", sb.DistroName(), "-u", WorkspaceUser, "--cd", cwd, "--exec"}
	guest := guestExecEnvArgs(sb, []string{"/bin/bash", "-lc", isolatedClaudeCommand()})
	guest[0] = "/usr/bin/env"
	return "wsl.exe", append(args, guest...)
}

func claudeTerminalComponentError(status AIComponentStatus) error {
	reason := strings.TrimSpace(status.Error)
	if status.State != "missing" && status.State != "broken" {
		if reason == "" {
			reason = "未能确认 Claude Code CLI 版本与依赖，请稍后重试"
		}
		return fmt.Errorf("%w: %s", ErrInvalid, reason)
	}
	var missing []string
	for _, dep := range status.Dependencies {
		if dep.Required && !dep.Installed {
			missing = append(missing, dep.Name)
		}
	}
	if len(missing) > 0 {
		reason = strings.TrimSpace(reason + " 缺少必需依赖：" + strings.Join(missing, ", "))
	}
	if reason == "" {
		reason = "沙箱内未找到可用的 Claude Code CLI"
	}
	return fmt.Errorf("%w: Claude Code 检测未通过：%s（请到「AI 与管理 → Claude Code CLI 组件」安装或修复）", ErrInvalid, reason)
}

// A failed WSL query is not evidence of a missing binary. Only an explicit
// negative answer from the workspace account warrants a repair suggestion.
func (s *Service) requireClaudeTerminalBinary(ctx context.Context, sb *Sandbox) error {
	check, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	result, err := s.runtime.ScriptContext(check, sb, "bin="+shQuote(ClaudeBinary)+"\n"+
		"if test -f \"$bin\" && test -x \"$bin\"; then echo CLI_READY; else echo CLI_UNAVAILABLE; fi")
	if e := check.Err(); e != nil {
		return fmt.Errorf("无法确认 Claude Code CLI 可执行文件：%w", e)
	}
	if err == nil {
		switch strings.TrimSpace(result) {
		case "CLI_READY":
			return nil
		case "CLI_UNAVAILABLE":
			return fmt.Errorf("%w: 沙箱内 Claude Code CLI 缺失或不可执行（%s），请在「AI 与管理 → Claude Code CLI 组件」安装或修复", ErrInvalid, ClaudeBinary)
		}
	}
	return fmt.Errorf("%w: 未能确认 Claude Code CLI 可执行文件，请检查沙箱状态后重试", ErrInvalid)
}

// Keep both the configuration and the exact host processes pinned across
// the guest preflight. The VLESS relay can change without a controller restart.
type claudeTerminalRoute struct {
	selection [32]byte
	live      liveExitRoute
	relay     trafficInstance
}

func (s *Service) readClaudeTerminalRoute(ctx context.Context, sb *Sandbox, ports Ports) (claudeTerminalRoute, error) {
	var zero claudeTerminalRoute
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	key, err := s.networkSelection(ctx, sb, ports)
	if err != nil {
		return zero, err
	}
	cur, err := s.Store.GetSandbox(sb.ID)
	if err != nil || cur.Locale != sb.Locale || cur.Timezone != sb.Timezone || cur.ClaudeConfigJSON != sb.ClaudeConfigJSON {
		return zero, ErrLineRevisionConflict
	}
	live, ok := s.liveRoute(ctx, sb)
	if !ok || live.Status != StatusRunning || live.Revision < 0 || ports.VMSocks <= 0 || ports.BrowserSocks <= 0 || ports.ClashAPI <= 0 ||
		live.Proxy.Socks != ports.BrowserSocks || live.Proxy.Process.PID <= 0 || live.Proxy.Process.StartedMS <= 0 {
		return zero, ErrProxyIdentityUnknown
	}
	node, err := s.Store.GetEgress(sb.CustomEgressID)
	if err != nil || node == nil {
		return zero, ErrLineRevisionConflict
	}
	relay, ok := s.desktopRelayInstance(sb, live.Proxy.ActualKernel, node)
	if !ok {
		return zero, ErrProxyIdentityUnknown
	}
	return claudeTerminalRoute{key, live, relay}, ctx.Err()
}

func (s *Service) confirmClaudeTerminalRoute(ctx context.Context, sb *Sandbox, ports Ports, want claudeTerminalRoute) error {
	check := func() error {
		got, err := s.readClaudeTerminalRoute(ctx, sb, ports)
		if err != nil {
			return err
		}
		if got != want {
			return ErrLineRevisionConflict
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	if err := s.verifyLaunchRoute(sb, ports); err != nil {
		return err
	}
	return check()
}

// HostPathFor converts a guest path under /workspace to a Windows path that
// host editors can open via the WSL UNC share.
func (s *Service) HostPathFor(ctx context.Context, id, guestPath string) (string, error) {
	return s.hostPathFor(ctx, id, guestPath, false)
}

func validateEditorPath(guestPath string) error {
	if err := validateGuestCwd(guestPath); err != nil {
		return err
	}
	invalid := func() error {
		return fmt.Errorf("%w: 该路径无法无损转换为 Windows 编辑器路径", ErrInvalid)
	}
	if strings.ContainsAny(guestPath, `\:*?"<>|`) || strings.IndexFunc(guestPath, func(r rune) bool { return r < 32 }) >= 0 {
		return invalid()
	}
	for _, part := range strings.Split(guestPath, "/") {
		if part == "" {
			continue
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return invalid()
		}
		name, _, _ := strings.Cut(strings.ToUpper(part), ".")
		name = strings.TrimRight(name, " ")
		switch name {
		case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
			return invalid()
		}
		// Windows also recognizes superscript digits in DOS device names.
		if strings.HasPrefix(name, "LPT") || strings.HasPrefix(name, "COM") {
			switch name[3:] {
			case "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
				return invalid()
			}
		}
	}
	return nil
}

func (s *Service) hostPathFor(ctx context.Context, id, guestPath string, opening bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sb, err := s.get(id)
	if err != nil {
		return "", err
	}
	if guestPath == "" {
		guestPath = ClaudeWorkDir
	}
	if err := validateEditorPath(guestPath); err != nil {
		return "", err
	}
	guestPath = path.Clean(guestPath)
	if sb.Status == StatusRunning || opening {
		owner, err := s.runningWorkspace(ctx, sb)
		if err != nil {
			return "", err
		}
		if err := s.checkGuestPathContext(ctx, sb, guestPath, opening); err != nil {
			return "", err
		}
		if err := s.confirmWorkspace(ctx, sb, owner); err != nil {
			return "", err
		}
	} else if s.runtime != nil && s.runtime.wslStore != nil {
		// Copying an offline UNC path must not start WSL. A new reservation
		// has no installation yet, but a bound path must still be its own.
		p, bound, err := s.runtime.storedWSLPlacement(sb.ID)
		if err != nil {
			return "", err
		}
		if bound && (p.RegistrationID != "" || p.DirectoryID != "") {
			if _, err := s.workspacePlacement(ctx, sb); err != nil {
				return "", err
			}
		}
	}
	if runtime.GOOS != "windows" {
		return guestPath, nil
	}
	return `\\wsl.localhost\` + sb.DistroName() + strings.ReplaceAll(guestPath, "/", `\`), nil
}

// Windows puts bin/code.cmd on PATH. Resolve its installed GUI instead of
// passing a guest-controlled project path through a batch interpreter.
func hostEditorBinary() (string, error) {
	if wrapper, err := exec.LookPath("code.cmd"); err == nil && strings.EqualFold(filepath.Base(filepath.Dir(wrapper)), "bin") {
		exe := filepath.Join(filepath.Dir(filepath.Dir(wrapper)), "Code.exe")
		if fi, err := os.Stat(exe); err == nil && fi.Mode().IsRegular() {
			return exe, nil
		}
	}
	return exec.LookPath("Code.exe")
}

// OpenHostEditor opens a guest project folder in VS Code on the host when the
// `code` command is installed.
func (s *Service) OpenHostEditor(ctx context.Context, id, guestPath string) (string, error) {
	winPath, err := s.hostPathFor(ctx, id, guestPath, true)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		return winPath, fmt.Errorf("当前平台不支持调用宿主编辑器")
	}
	codeExe, err := hostEditorBinary()
	if err != nil {
		return winPath, fmt.Errorf("%w: 未检测到 VS Code（code 命令），可复制路径后手动打开：%s", ErrNotFound, winPath)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sb, err := s.get(id)
	if err != nil {
		return "", err
	}
	if err := s.requireProjectRunning(ctx, sb); err != nil {
		return "", err
	}
	cmd := exec.Command(codeExe, "--new-window", winPath)
	if err := cmd.Start(); err != nil {
		return winPath, fmt.Errorf("打开 VS Code 失败：%w", err)
	}
	go func() { _ = cmd.Wait() }()
	return winPath, nil
}

// GuestFile is one entry in the simple project file browser.
type GuestFile struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	IsDir bool   `json:"is_dir"`
	Bytes int64  `json:"bytes"`
}

// ListGuestFiles lists files under a project directory without descending into
// .claude/.git or leaving /workspace.
func (s *Service) ListGuestFiles(ctx context.Context, id, dir string) ([]GuestFile, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	owner, err := s.runningWorkspace(ctx, sb)
	if err != nil {
		return nil, err
	}
	if dir == "" {
		dir = ClaudeWorkDir
	}
	if err := validateGuestCwd(dir); err != nil {
		return nil, err
	}
	dir = path.Clean(dir)
	// Use one guest command for validation and enumeration. NUL records
	// cannot split a Linux filename into fictitious rows. Only ignore
	// find's SIGPIPE if head closed the pipe at the display limit.
	script := "dir=" + shQuote(dir) + "\n" + `set -u
cd -P -e -- "$dir" || exit 1
case "$PWD/" in */.claude/*|*/.git/*|*/node_modules/*) exit 1 ;; /workspace/*) ;; *) exit 1 ;; esac
find . -mindepth 1 -maxdepth 4 \( -name .claude -o -name .git -o -name node_modules \) -prune -o \( -type d -o -type f \) -printf '%y\t%s\t%P\0' | head -z -n 400
codes=("${PIPESTATUS[@]}")
[ "${codes[1]}" = 0 ] && { [ "${codes[0]}" = 0 ] || [ "${codes[0]}" = 141 ]; }`
	read, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	out, err := s.runtime.ScriptContext(read, sb, script)
	if err != nil {
		return nil, fmt.Errorf("读取目录失败，目录可能已移动或无访问权限：%w", err)
	}
	if err := s.confirmWorkspace(ctx, sb, owner); err != nil {
		return nil, err
	}
	return parseGuestFileList(dir, out)
}

func parseGuestFileList(dir, out string) ([]GuestFile, error) {
	files := []GuestFile{}
	invalid := fmt.Errorf("%w: 目录数据不完整，请重新读取", ErrInvalid)
	for out != "" {
		line, rest, ok := strings.Cut(out, "\x00")
		if !ok || len(files) >= 400 {
			return nil, invalid
		}
		out = rest
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) != 3 || fields[0] != "f" && fields[0] != "d" {
			return nil, invalid
		}
		size, err := strconv.ParseInt(fields[1], 10, 64)
		rel := fields[2]
		p := dir + "/" + rel
		if err != nil || size < 0 || !utf8.ValidString(rel) || path.Clean(p) != p || validateGuestCwd(p) != nil {
			return nil, invalid
		}
		files = append(files, GuestFile{Path: p, Name: path.Base(rel), Bytes: size, IsDir: fields[0] == "d"})
	}
	return files, nil
}

// ReadGuestFile returns the text content of a file under /workspace (max 512 KiB).
func (s *Service) ReadGuestFile(ctx context.Context, id, guestPath string) (string, error) {
	if err := validateGuestCwd(guestPath); err != nil {
		return "", err
	}
	sb, err := s.get(id)
	if err != nil {
		return "", err
	}
	owner, err := s.runningWorkspace(ctx, sb)
	if err != nil {
		return "", err
	}
	lower := strings.ToLower(guestPath)
	if strings.Contains(lower, "/.claude/") && (strings.Contains(lower, "credential") || strings.Contains(lower, ".jsonl")) {
		return "", fmt.Errorf("%w: 会话记录与凭据不支持文件预览", ErrInvalid)
	}
	// The descriptor binds validation and the read to the same regular
	// file, even if a link is replaced. A framed response distinguishes
	// file contents from status markers and detects short reads.
	script := "file=" + shQuote(guestPath) + "\n" + `set -eu
if [ ! -f "$file" ]; then echo missing; exit 0; fi
exec 3<"$file"
[ -f /proc/self/fd/3 ] || exit 1
real=$(realpath -e -- /proc/self/fd/3)
case "$real" in /workspace/*) ;; *) echo denied; exit 0 ;; esac
case "${real,,}" in */.claude/*credential*|*/.claude/*.jsonl*) echo denied; exit 0 ;; esac
size=$(stat -Lc %s /proc/self/fd/3)
if [ "$size" -gt 524288 ]; then echo large; exit 0; fi
printf 'file %s\n' "$size"
head -c 524289 <&3`
	read, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	out, err := s.runtime.ScriptContext(read, sb, script)
	if err != nil {
		return "", fmt.Errorf("读取文件失败：%w", err)
	}
	if err := s.confirmWorkspace(ctx, sb, owner); err != nil {
		return "", err
	}
	return guestFileContent(out)
}

func guestFileContent(out string) (string, error) {
	header, data, ok := strings.Cut(out, "\n")
	if ok && data == "" {
		switch header {
		case "missing":
			return "", ErrNotFound
		case "denied":
			return "", fmt.Errorf("%w: 路径越界或文件不支持预览", ErrInvalid)
		case "large":
			return "", fmt.Errorf("%w: 文件超过 512 KiB，请使用编辑器打开", ErrInvalid)
		}
	}
	size, err := strconv.Atoi(strings.TrimPrefix(header, "file "))
	if !ok || !strings.HasPrefix(header, "file ") || err != nil || size != len(data) || size > 524288 {
		return "", fmt.Errorf("%w: 文件读取不完整或已发生变化，请重试", ErrInvalid)
	}
	if !utf8.ValidString(data) || strings.ContainsRune(data, '\x00') {
		return "", fmt.Errorf("%w: 只支持预览 UTF-8 文本文件", ErrInvalid)
	}
	return data, nil
}

func pathExists(path string) bool { _, err := os.Stat(path); return err == nil }
func basename(path string) string { return filepath.Base(path) }

type cliTCPTimeout struct{ error }

func (e *cliTCPTimeout) Unwrap() error { return e.error }
