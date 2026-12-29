package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// The detail panel waits 80s. Leave room for reaping wsl.exe and
	// serializing a response even when both network stages run to deadline.
	aiVersionBudget = 6 * time.Second
	aiStatusBudget  = aiVersionBudget + claudeRouteBudget + guestIPBudget + 2*time.Second
)

// A failed or cancelled command can return partial output including an
// apparently complete version line. Never use it as installation evidence.
func readAIVersions(ctx context.Context, run func(context.Context) (string, error)) (string, error) {
	check, cancel := context.WithTimeout(ctx, aiVersionBudget)
	defer cancel()
	if err := check.Err(); err != nil {
		return "", err
	}
	out, err := run(check)
	if check.Err() != nil {
		return "", check.Err()
	}
	if err != nil {
		return "", err
	}
	return out, nil
}

// AIComponentDependency is one runtime dependency check for the official CLI.
type AIComponentDependency struct {
	Name      string `json:"name"`
	Required  bool   `json:"required"`
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// AIComponentStatus describes the official Claude Code CLI inside one sandbox.
type AIComponentStatus struct {
	SandboxID       string                  `json:"sandbox_id"`
	CheckedAt       string                  `json:"checked_at"`
	Installed       bool                    `json:"installed"`
	Version         string                  `json:"version,omitempty"`
	LatestVersion   string                  `json:"latest_version,omitempty"`
	BinaryPath      string                  `json:"binary_path"`
	State           string                  `json:"state"` // ready | missing | broken | outdated | unknown
	Dependencies    []AIComponentDependency `json:"dependencies"`
	Backups         []AIComponentBackup     `json:"backups"`
	BackupAvailable bool                    `json:"backup_available"`
	Error           string                  `json:"error,omitempty"`
	Channel         string                  `json:"channel"`
	CanInstall      bool                    `json:"can_install"`
	CanUpgrade      bool                    `json:"can_upgrade"`
	ProxyState      string                  `json:"proxy_state,omitempty"`
	LoginState      string                  `json:"login_state,omitempty"`
	Probe           *ClaudeNetworkProbe     `json:"probe,omitempty"`
}

// AIComponentBackup is one saved CLI binary that can be restored.
type AIComponentBackup struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Version   string `json:"version,omitempty"`
	CreatedAt string `json:"created_at"`
	Bytes     int64  `json:"bytes"`
}

func (s *Service) aiCLIBackupDir(sandboxID string) string {
	return filepath.Join(s.Paths.BackupsDir(sandboxID), "ai-cli")
}

// AIComponentBackups lists saved CLI binaries newest first.
func (s *Service) AIComponentBackups(sandboxID string) []AIComponentBackup {
	dir := s.aiCLIBackupDir(sandboxID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []AIComponentBackup{}
	}
	out := []AIComponentBackup{}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "claude-") || strings.HasSuffix(e.Name(), ".version") || !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		item := AIComponentBackup{Name: e.Name(), Path: filepath.Join(dir, e.Name()), CreatedAt: fi.ModTime().UTC().Format("2006-01-02T15:04:05Z"), Bytes: fi.Size()}
		if raw, err := os.ReadFile(filepath.Join(dir, e.Name()+".version")); err == nil {
			item.Version = strings.TrimSpace(string(raw))
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out
}

// AIComponentStatus checks the CLI version and dependencies inside the
// running sandbox. It never changes anything.
func (s *Service) AIComponentStatus(ctx context.Context, id string) (AIComponentStatus, error) {
	return s.aiComponentStatus(ctx, id, true)
}

func (s *Service) aiComponentStatus(caller context.Context, id string, queryIP bool) (AIComponentStatus, error) {
	return s.aiComponentStatusForRoute(caller, id, queryIP, nil)
}

func (s *Service) aiComponentStatusForRoute(caller context.Context, id string, queryIP bool, pin *claudeGuestPin) (AIComponentStatus, error) {
	return s.readAIComponent(caller, id, queryIP, pin, false)
}

func (s *Service) readAIComponent(caller context.Context, id string, queryIP bool, pin *claudeGuestPin, localOnly bool) (AIComponentStatus, error) {
	if caller == nil {
		caller = context.Background()
	}
	ctx, cancel := context.WithTimeout(caller, aiStatusBudget)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return AIComponentStatus{}, err
	}
	sb, err := s.get(id)
	if err != nil {
		return AIComponentStatus{}, err
	}
	st := AIComponentStatus{
		SandboxID: sb.ID, CheckedAt: now(), BinaryPath: ClaudeBinary, Channel: "官方安装脚本（claude.ai/install.sh）",
		Dependencies: []AIComponentDependency{},
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		st.State = "unknown"
		st.Error = "未能确认 WSL 运行状态：" + err.Error()
		return st, caller.Err()
	}
	if !up {
		st.State = "unknown"
		st.Error = "沙箱未运行，启动后再检测 AI 组件"
		st.Backups = s.AIComponentBackups(sb.ID)
		st.BackupAvailable = len(st.Backups) > 0
		return st, nil
	}
	script := aiVersionScript(queryIP)
	out, err := readAIVersions(ctx, func(check context.Context) (string, error) {
		if s.runtime.rootExecFn != nil { // Runtime's in-memory test double only.
			return s.runtime.RootExec(sb, script)
		}
		return s.rootExecGuest(check, sb, script)
	})
	if err != nil {
		if ctx.Err() != nil {
			return AIComponentStatus{}, ctx.Err()
		}
		st.State = "broken"
		st.Error = err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			st.State = "unknown"
			st.Error = "Claude Code CLI 版本与依赖检查超时，请稍后重试"
		}
		st.Backups = s.AIComponentBackups(sb.ID)
		st.BackupAvailable = len(st.Backups) > 0
		return st, nil
	}
	sections := parseSectionOutput(out)
	ver := strings.TrimSpace(sections["CLAUDE"])
	if ver == "UNVERIFIED" || ver == "" {
		st.State = "unknown"
		st.Error = "未取得 Claude Code CLI 的有效版本，请稍后重试"
		return st, nil
	}
	if ver == "" || strings.Contains(strings.ToUpper(ver), "MISSING") || strings.Contains(strings.ToLower(ver), "command not found") || strings.Contains(strings.ToLower(ver), "no such file") {
		st.Installed = false
		st.State = "missing"
	} else {
		st.Installed = true
		st.Version = extractVersion(ver)
		st.State = "ready"
	}
	for _, dep := range []struct {
		name     string
		required bool
	}{{"curl", true}, {"tar", true}, {"git", true}, {"node", false}, {"npm", false}} {
		line := strings.TrimSpace(sections["DEP:"+dep.name])
		ok := line != "" && !strings.Contains(strings.ToUpper(line), "MISSING")
		d := AIComponentDependency{Name: dep.name, Required: dep.required, Installed: ok}
		if ok && line == "PRESENT" {
			d.Detail = "已找到可执行文件"
		} else if ok {
			d.Version = extractVersion(line)
		} else {
			d.Detail = "未安装"
			if dep.required && st.Installed {
				st.State = "broken"
			}
		}
		st.Dependencies = append(st.Dependencies, d)
	}
	st.Backups = s.AIComponentBackups(sb.ID)
	st.BackupAvailable = len(st.Backups) > 0
	st.CanInstall = st.State == "missing"
	st.CanUpgrade = st.Installed
	if localOnly {
		st.LoginState = s.cliLocalLogin(ctx, sb)
		return st, caller.Err()
	}
	// Real end-to-end network path of THIS sandbox, probed from inside the
	// guest as workspace through the same proxy endpoint the CLI uses. This is
	// independent from the CLI version so a reachable proxy with bad auth,
	// dead upstream or missing login is reported separately.
	if err := ctx.Err(); err != nil {
		return AIComponentStatus{}, err
	}
	// checkClaudeRoute checks the running state again before using the
	// guest. Do not run an extra WSL status command between these stages.
	var probe ClaudeNetworkProbe
	var joined bool
	if !queryIP && pin != nil {
		probe, joined = s.joinCLI(ctx, sb, pin)
	}
	if !joined {
		probe = s.checkClaudeRoutePinned(ctx, sb, queryIP, pin)
	}
	st.Probe = &probe
	st.ProxyState = probe.State
	st.LoginState = probe.LoginState
	// A cancelled request cannot authorize a subsequent maintenance action.
	// A network-stage timeout alone does not invalidate the local version.
	return st, caller.Err()
}

// Keep version banners out of the terminal launch path. In one running
// guest even curl -q --version took 11s. Its actual authenticated request
// is checked separately. Use one unprivileged shell and test executability
// for each required dependency, even if version metadata isn't available.
func aiVersionScript(includeVersions bool) string {
	details := "0"
	if includeVersions {
		details = "1"
	}
	return `runuser -u workspace -- env HOME=/workspace PATH=/workspace/.local/bin:/usr/local/bin:/usr/bin:/bin /bin/bash -ls -- ` + details + ` <<'LEE_CLI_VERSIONS'
echo "@@CLAUDE@@"
cli=/workspace/.local/bin/claude
if [ ! -x "$cli" ]; then cli=$(type -P claude || true); fi
if [ -z "$cli" ]; then
  echo MISSING
elif version=$("$cli" --version </dev/null 2>/dev/null) && [ -n "$version" ]; then
  printf '%s\n' "${version%%$'\n'*}"
else
  echo UNVERIFIED
fi
for tool in curl tar git node npm; do
  echo "@@DEP:$tool@@"
  location=$(type -P "$tool" || true)
  if [ -z "$location" ] || [ ! -x "$location" ]; then echo MISSING; continue; fi
  if [ "$1" != 1 ]; then echo PRESENT; continue; fi
  if [ "$tool" = curl ]; then
    if [ "$location" = /usr/bin/curl ] && version=$(timeout 0.6 dpkg-query -W -f='${Version}' curl 2>/dev/null) && [ -n "$version" ]; then
      printf 'curl %s\n' "$version"
    else
      echo PRESENT
    fi
  elif version=$(timeout 0.6 "$location" --version </dev/null 2>/dev/null) && [ -n "$version" ]; then
    printf '%s\n' "${version%%$'\n'*}"
  else
    echo PRESENT
  fi
done
LEE_CLI_VERSIONS
`
}

func parseSectionOutput(out string) map[string]string {
	res := map[string]string{}
	current := ""
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "@@") && strings.HasSuffix(line, "@@") && len(line) > 4 {
			current = strings.Trim(line, "@")
			continue
		}
		if current != "" && line != "" && res[current] == "" {
			res[current] = line
		}
	}
	return res
}

func extractVersion(line string) string {
	line = strings.TrimSpace(line)
	if len(line) > 120 {
		line = line[:120]
	}
	return line
}

// backupAICLI copies the current CLI binary into the roaming backup dir and
// records its version. Returns the backup base path (empty if no binary).
func (s *Service) backupAICLI(sb *Sandbox, currentVersion string) (string, error) {
	out, err := s.runtime.RootExec(sb, "if [ -x "+ClaudeBinary+" ]; then echo yes; else echo no; fi")
	if err != nil {
		return "", err
	}
	if !strings.Contains(out, "yes") {
		return "", nil
	}
	dir := s.aiCLIBackupDir(sb.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := "claude-" + nowCompact()
	hostPath := filepath.Join(dir, name)
	if usesLima && s.runtime.limaService != nil {
		return s.runtime.limaSaveCLI(sb, hostPath, currentVersion)
	}
	wslPathBackup, err := wslPath(hostPath)
	if err != nil {
		return "", err
	}
	if out, err := s.runtime.RootExec(sb, "mkdir -p "+shQuote(mustWSLDir(dir))+" && cp -f -- "+ClaudeBinary+" "+shQuote(wslPathBackup)+" && test -s "+shQuote(wslPathBackup)); err != nil {
		return "", fmt.Errorf("备份当前 CLI 失败：%s", strings.TrimSpace(out+" "+err.Error()))
	}
	_ = os.WriteFile(hostPath+".version", []byte(currentVersion), 0o600)
	return hostPath, nil
}

func (s *Service) restoreAICLIFrom(sb *Sandbox, hostPath string) error {
	if usesLima && s.runtime.limaService != nil {
		return s.runtime.limaRestoreCLI(sb, hostPath)
	}
	if _, err := os.Stat(hostPath); err != nil {
		return fmt.Errorf("备份文件不存在：%s", hostPath)
	}
	wslBackup, err := wslPath(hostPath)
	if err != nil {
		return err
	}
	script := "set -e\ninstall -d -m 0755 -o workspace -g workspace /workspace/.local/bin\ninstall -m 0755 -o workspace -g workspace " + shQuote(wslBackup) + " " + ClaudeBinary + "\n"
	if out, err := s.runtime.RootExec(sb, script); err != nil {
		return fmt.Errorf("恢复 CLI 失败：%s", strings.TrimSpace(out+" "+err.Error()))
	}
	return nil
}

// InstallOrUpgradeAICLI installs (or upgrades) the official Claude Code CLI
// from the official install script as the workspace user. Upgrades back up
// the previous binary first and roll back automatically if verification fails.
func (s *Service) InstallOrUpgradeAICLI(ctx context.Context, id string, action string) (AIComponentStatus, error) {
	sb, err := s.get(id)
	if err != nil {
		return AIComponentStatus{}, err
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return AIComponentStatus{}, fmt.Errorf("未能确认 WSL 运行状态：%w", err)
	}
	if !up {
		return AIComponentStatus{}, fmt.Errorf("%w: 沙箱未运行，无法安装或升级 AI 组件", ErrInvalid)
	}
	if action != "install" && action != "upgrade" {
		return AIComponentStatus{}, fmt.Errorf("%w: 操作无效（%s）", ErrInvalid, action)
	}
	if action == "install" {
		if out, err := s.runtime.RootExec(sb, "test -x "+ClaudeBinary+" && echo exists || echo missing"); err == nil && strings.Contains(out, "exists") {
			return AIComponentStatus{}, fmt.Errorf("%w: Claude Code CLI 已安装，请使用升级", ErrInvalid)
		}
	} else {
		if out, err := s.runtime.RootExec(sb, "test -x "+ClaudeBinary+" && echo exists || echo missing"); err != nil || !strings.Contains(out, "exists") {
			return AIComponentStatus{}, fmt.Errorf("%w: 尚未安装 Claude Code CLI，请先安装", ErrInvalid)
		}
	}
	before, err := s.AIComponentStatus(ctx, sb.ID)
	if err != nil {
		return before, err
	}
	if !before.Installed && (action == "upgrade" || before.State != "missing") {
		return before, fmt.Errorf("%w: 无法确认当前 CLI 版本，未执行安装或升级。%s", ErrInvalid, before.Error)
	}
	backupPath := ""
	if before.Installed {
		backupPath, err = s.backupAICLI(sb, before.Version)
		if err != nil {
			return AIComponentStatus{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	script := "set -o pipefail\nrunuser -u workspace -- env HOME=/workspace PATH=/workspace/.local/bin:/usr/local/bin:/usr/bin:/bin bash -lc 'curl -fsSL https://claude.ai/install.sh | bash' 2>&1"
	if usesLima && s.runtime.limaService != nil {
		script, err = s.limaCLIInstaller(ctx, sb)
		if err != nil {
			return before, err
		}
	}
	op := s.BeginOp("ai-cli-"+action, sb.ID, map[string]string{"install": "安装官方 Claude Code CLI", "upgrade": "升级官方 Claude Code CLI"}[action])
	var out string
	var runErr error
	if usesLima && s.runtime.limaService != nil {
		out, runErr = s.runtime.RootExecContext(ctx, sb, script)
	} else {
		out, runErr = s.runtime.RootExec(sb, script)
	}
	status, _ := s.AIComponentStatus(ctx, sb.ID)
	verifyOK := status.Installed && status.State == "ready"
	if runErr != nil || !verifyOK {
		reason := strings.TrimSpace(redactCredentials(out))
		if len(reason) > 800 {
			reason = reason[len(reason)-800:]
		}
		if runErr != nil {
			reason = runErr.Error() + " " + reason
		}
		if backupPath != "" {
			if rbErr := s.restoreAICLIFrom(sb, backupPath); rbErr != nil {
				reason += "；回滚也失败：" + rbErr.Error()
			} else {
				reason += "；已自动回滚到升级前的版本"
			}
		}
		err := fmt.Errorf("AI 组件%s失败：%s", map[string]string{"install": "安装", "upgrade": "升级"}[action], strings.TrimSpace(reason))
		s.FinishOp(op, err, "")
		s.AddNotice("error", "AI 组件"+map[string]string{"install": "安装", "upgrade": "升级"}[action]+"失败", truncateRunes(err.Error(), 300), sb.ID)
		return status, err
	}
	msg := "版本 " + status.Version
	if backupPath != "" {
		msg += "；旧版本已备份"
	}
	s.FinishOp(op, nil, msg)
	s.AddNotice("info", "AI 组件"+map[string]string{"install": "安装", "upgrade": "升级"}[action]+"完成", "Claude Code CLI "+status.Version, sb.ID)
	return status, nil
}

// UninstallAICLI backs up and removes the CLI binary and its version store;
// user settings and login state under ~/.claude are left untouched.
func (s *Service) UninstallAICLI(ctx context.Context, id string) (AIComponentStatus, error) {
	sb, err := s.get(id)
	if err != nil {
		return AIComponentStatus{}, err
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return AIComponentStatus{}, fmt.Errorf("未能确认 WSL 运行状态：%w", err)
	}
	if !up {
		return AIComponentStatus{}, fmt.Errorf("%w: 沙箱未运行，无法卸载 AI 组件", ErrInvalid)
	}
	before, err := s.AIComponentStatus(ctx, sb.ID)
	if err != nil {
		return before, err
	}
	if !before.Installed && before.State == "missing" {
		return before, fmt.Errorf("%w: Claude Code CLI 尚未安装", ErrInvalid)
	}
	if !before.Installed {
		return before, fmt.Errorf("%w: 无法确认当前 CLI 版本，未执行卸载。%s", ErrInvalid, before.Error)
	}
	op := s.BeginOp("ai-cli-uninstall", sb.ID, "卸载官方 Claude Code CLI")
	backupPath := ""
	if p, berr := s.backupAICLI(sb, before.Version); berr == nil {
		backupPath = p
	} else if usesLima && s.runtime.limaService != nil {
		s.FinishOp(op, berr, "")
		return before, berr
	}
	script := "set -e\nrm -f -- " + ClaudeBinary + "\nrm -rf -- /workspace/.local/share/claude\n"
	if out, err := s.runtime.RootExec(sb, script); err != nil {
		s.FinishOp(op, err, "")
		return before, fmt.Errorf("卸载 CLI 失败：%s", strings.TrimSpace(out+" "+err.Error()))
	}
	status, _ := s.AIComponentStatus(ctx, sb.ID)
	msg := "已卸载（~/.claude 配置与登录状态保留）"
	if backupPath != "" {
		msg += "；卸载前已备份"
	}
	s.FinishOp(op, nil, msg)
	return status, nil
}

// RollbackAICLI restores the most recent backed-up CLI binary (or a named one).
func (s *Service) RollbackAICLI(ctx context.Context, id, backupName string) (AIComponentStatus, error) {
	sb, err := s.get(id)
	if err != nil {
		return AIComponentStatus{}, err
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return AIComponentStatus{}, fmt.Errorf("未能确认 WSL 运行状态：%w", err)
	}
	if !up {
		return AIComponentStatus{}, fmt.Errorf("%w: 沙箱未运行，无法回滚 AI 组件", ErrInvalid)
	}
	backups := s.AIComponentBackups(sb.ID)
	if len(backups) == 0 {
		return AIComponentStatus{}, fmt.Errorf("%w: 没有可回滚的 CLI 备份", ErrNotFound)
	}
	pick := backups[0]
	if backupName != "" {
		for _, b := range backups {
			if b.Name == backupName {
				pick = b
				break
			}
		}
		if pick.Name != backupName {
			return AIComponentStatus{}, fmt.Errorf("%w: 找不到备份 %s", ErrNotFound, backupName)
		}
	}
	op := s.BeginOp("ai-cli-rollback", sb.ID, "回滚 Claude Code CLI 到 "+pick.Name)
	if err := s.restoreAICLIFrom(sb, pick.Path); err != nil {
		s.FinishOp(op, err, "")
		return AIComponentStatus{}, err
	}
	status, _ := s.AIComponentStatus(ctx, sb.ID)
	if !status.Installed {
		err := fmt.Errorf("回滚后的 CLI 未能通过版本校验")
		s.FinishOp(op, err, "")
		return status, err
	}
	_ = os.WriteFile(filepath.Join(s.aiCLIBackupDir(sb.ID), pick.Name+".version"), []byte(status.Version), 0o600)
	s.FinishOp(op, nil, "已恢复版本 "+status.Version)
	return status, nil
}

func (s *Service) cliLocalLogin(ctx context.Context, sb *Sandbox) string {
	cfg, e := sb.ClaudeConfig()
	if e != nil || len(cfg.Diagnostics()) != 0 {
		return "unknown"
	}
	dir, e := cfg.ConfigDir()
	if e != nil {
		return "unknown"
	}
	up, e := s.runtime.preflightRunning(ctx, sb)
	if e != nil || !up {
		return "unknown"
	}
	child, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	raw, e := s.runtime.guestAgentRead(child, sb, cliLoginScript(dir))
	if e != nil {
		return "unknown"
	}
	return cliLoginState(parseSectionOutput(raw)["LOGIN"])
}
