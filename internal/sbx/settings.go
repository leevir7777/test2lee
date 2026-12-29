package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// BypassRule is one entry of the egress split rules: a domain that leaves
// directly instead of through the proxy. Code Sandbox calls the feature
// "分流规则" and stores only the domains.
type BypassRule struct {
	ID      string `json:"id"`
	Value   string `json:"value"`
	Enabled bool   `json:"enabled"`
}

// SettingsPatch is what the workbench sends to change a sandbox's settings.
// A field that is absent stays as it is.
type SettingsPatch struct {
	Locale          *string         `json:"locale,omitempty"`
	Timezone        *string         `json:"timezone,omitempty"`
	IntegrationMode *string         `json:"integration_mode,omitempty"`
	BypassMode      *string         `json:"bypass_mode,omitempty"`
	BypassRules     []BypassRule    `json:"bypass_rules,omitempty"`
	TelemetryRules  []TelemetryRule `json:"telemetry_rules,omitempty"`
	ClaudeItems     map[string]any  `json:"claude_items,omitempty"`
}

// SandboxSettings is everything the settings pages of the workbench show
// for one sandbox.
type SandboxSettings struct {
	Locale             string          `json:"locale"`
	Timezone           string          `json:"timezone"`
	LocaleApplication  string          `json:"locale_application,omitempty"` // POST result only
	IntegrationMode    string          `json:"integration_mode"`
	BypassMode         string          `json:"bypass_mode"`
	BypassRules        []BypassRule    `json:"bypass_rules"`
	TelemetryRules     []TelemetryRule `json:"telemetry_rules"`
	ClaudeItems        map[string]any  `json:"claude_items"`
	ClaudeSettings     map[string]any  `json:"claude_settings"`
	ClaudeSettingsJSON string          `json:"claude_settings_json"`
	Browser            json.RawMessage `json:"browser"`
	Running            bool            `json:"running"`
}

// LockedProxyDomains are Claude's service domains. They always leave through
// the proxy and cannot be added as direct rules: direct traffic or a local DNS
// lookup would reveal the real network location.
var LockedProxyDomains = []string{"anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"}

// ClaudeForbiddenItems carry credentials or move the API endpoint; the
// workbench refuses to write them into settings.json. The full list lives in
// the catalog (0.4.14 + 0.4.22 credential guard); this slice is kept for the
// sandbox's advertised summary.
var ClaudeForbiddenItems = []string{"env.ANTHROPIC_API_KEY", "env.ANTHROPIC_AUTH_TOKEN", "env.ANTHROPIC_BASE_URL"}

// ClaudeArrayItems lists the classic list settings; the full list of arrays
// comes from the catalog (claudeArrayPath).
var ClaudeArrayItems = []string{
	"permissions.allow", "permissions.ask", "permissions.deny", "permissions.additionalDirectories", "availableModels",
}

// errUnsafeDefaultMode is Code Sandbox's reason for refusing a default mode.
var errUnsafeDefaultMode = errors.New("该模式会把所有命令都发到 Claude 服务器进行命令审核，对于沙箱模式不安全，所以不支持启用该模式")

var domainRe = regexp.MustCompile(`^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$`)

// NormalizeDomain cleans a domain the way the workbench's rule editor does:
// lower case, without a leading "*." or "." and without a trailing dot.
func NormalizeDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	return strings.TrimSuffix(d, ".")
}

// IsLockedProxyDomain reports whether a domain is one of Claude's services or
// lies under one of them.
func IsLockedProxyDomain(domain string) bool {
	d := NormalizeDomain(domain)
	for _, locked := range LockedProxyDomains {
		if d == locked || strings.HasSuffix(d, "."+locked) {
			return true
		}
	}
	return false
}

// SandboxSettingsOf reads the settings of a sandbox as the workbench shows
// them. A sandbox records bypass rules as the domains that leave directly.
func SandboxSettingsOf(sb *Sandbox, running bool) SandboxSettings {
	view := SandboxSettings{
		Locale: sb.Locale, Timezone: sb.Timezone, IntegrationMode: sb.ClaudeIntegrationMode,
		BypassMode: sb.BypassMode, BypassRules: []BypassRule{}, TelemetryRules: []TelemetryRule{},
		ClaudeItems: map[string]any{}, Running: running,
	}
	var domains []string
	json.Unmarshal([]byte(sb.BypassRulesJSON), &domains)
	for _, d := range domains {
		view.BypassRules = append(view.BypassRules, BypassRule{ID: "rule_" + SafeName(d), Value: d, Enabled: true})
	}
	if sb.TelemetryBlockRulesJSON != "" {
		json.Unmarshal([]byte(sb.TelemetryBlockRulesJSON), &view.TelemetryRules)
	}
	if len(view.TelemetryRules) == 0 {
		view.TelemetryRules = append(view.TelemetryRules, BuiltinTelemetryRules...)
	}
	if cfg, err := sb.ClaudeConfig(); err == nil {
		text, terr := cfg.SettingsText()
		if terr == nil {
			view.ClaudeSettingsJSON = text
			root := map[string]any{}
			if json.Unmarshal([]byte(text), &root) == nil {
				view.ClaudeSettings = root
				view.ClaudeItems = flattenSettings(root)
			}
		}
	}
	if view.ClaudeSettings == nil {
		view.ClaudeSettings = map[string]any{}
		view.ClaudeItems = map[string]any{}
	}
	if sb.BrowserProfileJSON != "" {
		view.Browser = json.RawMessage(sb.BrowserProfileJSON)
	}
	return view
}

// UpdateSettings applies a patch to a sandbox and saves it. Rules for the
// proxy and the fingerprint take effect the next time the sandbox starts;
// Claude Code settings are written as soon as the sandbox runs again.
func (s *Service) UpdateSettings(id string, patch SettingsPatch, log func(string)) (SandboxSettings, error) {
	sb, release, err := s.lockNetworkEdit(id, "update-settings")
	if err != nil {
		return SandboxSettings{}, err
	}
	priorZone, priorLocale := sb.Timezone, sb.Locale
	// Release before Stop/Start, which acquire their own lifecycle locks.
	restart, err := func() (bool, error) {
		defer release()
		restart, err := applySettingsPatch(sb, patch)
		if err != nil {
			return false, err
		}
		return restart, s.Store.SaveSandbox(sb)
	}()
	if err != nil {
		return SandboxSettings{}, err
	}
	if priorZone != sb.Timezone || priorLocale != sb.Locale {
		if err := s.Store.SetSetting(desktopChangedKey(sb.ID), strconv.FormatInt(time.Now().UnixMilli(), 10)); err != nil {
			return SandboxSettingsOf(sb, sb.Status == StatusRunning), fmt.Errorf("已保存设置，未能记录客户端设置更改时间：%w", err)
		}
		if log != nil {
			log("Claude Desktop 在启动时读取语言与时区。若窗口已打开，请保存工作并完全退出该客户端后重开。")
		}
	}
	running := sb.Status == StatusRunning
	if restart && running {
		// "保存并等待启动": the running Claude Code must load the new file.
		if err := s.Stop(context.Background(), sb.ID, log); err != nil {
			return SandboxSettings{}, err
		}
		if err := s.Start(context.Background(), sb.ID, log); err != nil {
			return SandboxSettings{}, err
		}
		running = sb.Status == StatusRunning
	}
	localeApplication := ""
	if patch.Locale != nil || patch.Timezone != nil {
		localeApplication = "deferred"
	}
	if localeApplication != "" && running && s.runtime != nil {
		if err := s.applySandboxLocaleLive(sb, log); err != nil {
			return SandboxSettingsOf(sb, running), err
		}
		localeApplication = s.refreshBrowserLocale(sb, log)
	}
	if patch.ClaudeItems != nil {
		s.applyClaudeSettingsLive(sb, running, log)
	}
	if log != nil {
		if localeApplication == "deferred" {
			log("设置已保存：语言和时区在下次启动沙箱时生效")
		} else if localeApplication == "" {
			log("设置已保存：分流、遥测拦截在下次启动沙箱时生效")
		}
	}
	view := SandboxSettingsOf(sb, running)
	view.LocaleApplication = localeApplication
	return view, nil
}

// applyClaudeSettingsLive writes the sandbox's settings.json straight into
// the running guest, so a Claude Code session started afterwards reads the
// new file without a sandbox restart. If the write fails the saved config is
// kept and the next start writes it again.
func (s *Service) applyClaudeSettingsLive(sb *Sandbox, running bool, log func(string)) error {
	if !running || s.runtime == nil {
		return nil
	}
	if err := s.runtime.InstallClaudeSettings(sb); err != nil {
		if log != nil {
			log("Claude 设置写入运行中的沙箱失败（下次启动会重试）：" + err.Error())
		}
		return err
	}
	if log != nil {
		log("Claude 设置已写入沙箱：~/.claude/settings.json 与 /workspace/.claude/settings.json")
	}
	return nil
}

// applySettingsPatch changes a sandbox in memory and reports whether a
// running sandbox must be started again for the change to apply.
func applySettingsPatch(sb *Sandbox, patch SettingsPatch) (bool, error) {
	if patch.Locale != nil {
		normalized, ok := normalizeLocale(*patch.Locale)
		if !ok {
			return false, fmt.Errorf("%w: 语言「%s」格式应为 en-US、en_US.UTF-8、zh_CN.utf8 或 C.UTF-8", ErrInvalid, *patch.Locale)
		}
		sb.Locale = normalized
	}
	if patch.Timezone != nil {
		normalized, err := NormalizeTimezone(*patch.Timezone)
		if err != nil {
			return false, err
		}
		sb.Timezone = normalized
	}
	if patch.IntegrationMode != nil {
		switch *patch.IntegrationMode {
		case ClaudeModeIsolated:
			sb.ClaudeIntegrationMode = *patch.IntegrationMode
		default:
			return false, fmt.Errorf("%w: 工作边界「%s」不支持", ErrInvalid, *patch.IntegrationMode)
		}
	}
	if patch.BypassMode != nil {
		switch *patch.BypassMode {
		case BypassModeInherit, BypassModeCustom:
			sb.BypassMode = *patch.BypassMode
		default:
			return false, fmt.Errorf("%w: 分流规则模式「%s」不支持", ErrInvalid, *patch.BypassMode)
		}
	}
	if patch.BypassRules != nil {
		var domains []string
		for _, rule := range patch.BypassRules {
			d := NormalizeDomain(rule.Value)
			if d == "" {
				continue
			}
			if IsLockedProxyDomain(d) {
				return false, fmt.Errorf("%w: %s 属于 Claude 服务域名，已锁定为代理出口", ErrInvalid, d)
			}
			if !domainRe.MatchString(d) && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(rule.Value)), "*.") {
				return false, fmt.Errorf("%w: 域名「%s」格式不正确", ErrInvalid, rule.Value)
			}
			if rule.Enabled && !containsFold(domains, d) {
				domains = append(domains, d)
			}
		}
		sb.BypassRulesJSON = jsonText(domains)
		if err := validateBypassRulesJSON(sb.BypassRulesJSON); err != nil {
			return false, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	if patch.TelemetryRules != nil {
		rules, err := normalizeTelemetryRules(patch.TelemetryRules)
		if err != nil {
			return false, err
		}
		sb.TelemetryBlockRulesJSON = jsonText(rules)
	}
	restart := false
	if patch.ClaudeItems != nil {
		cfg, err := sb.ClaudeConfig()
		if err != nil {
			return false, err
		}
		root := map[string]any{}
		if strings.TrimSpace(cfg.SettingsJSON) != "" {
			if err := json.Unmarshal([]byte(cfg.SettingsJSON), &root); err != nil {
				return false, fmt.Errorf("%w: settings.json 不是合法 JSON：%v", ErrInvalid, err)
			}
		}
		for key, value := range patch.ClaudeItems {
			v, err := claudeItemValue(key, value)
			if err != nil {
				return false, err
			}
			setPathValue(root, strings.Split(key, "."), v)
		}
		if err := validateClaudePolicy(root); err != nil {
			return false, err
		}
		EnforceClaudePolicy(root)
		text, err := json.MarshalIndent(root, "", "  ")
		if err != nil {
			return false, err
		}
		cfg.SettingsJSON = string(text)
		cfg.Items = nil
		sb.SetClaudeConfig(cfg)
	}
	return restart, nil
}

func normalizeTelemetryRules(in []TelemetryRule) ([]TelemetryRule, error) {
	out := []TelemetryRule{}
	seen := map[string]bool{}
	for _, r := range in {
		d := NormalizeDomain(r.Domain)
		if d == "" {
			continue
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, TelemetryRule{ID: r.ID, Domain: d, BuiltIn: r.BuiltIn, Enabled: r.Enabled})
	}
	for _, b := range BuiltinTelemetryRules {
		if !seen[b.Domain] {
			out = append(out, b)
		}
	}
	return out, nil
}

// claudeManagedOnlyPaths are enterprise/managed-policy settings. They only
// take effect from /etc/claude-code/managed-settings.json (written by Lee with
// the forced telemetry policy), so accepting them in a user settings.json
// would create a false impression that the policy was enforced.
var claudeManagedOnlyPaths = map[string]bool{
	"allowManagedHooksOnly":                        true,
	"allowManagedMcpServersOnly":                   true,
	"allowManagedPermissionRulesOnly":              true,
	"managedMcpServers":                            true,
	"sandbox.filesystem.allowManagedReadPathsOnly": true,
	"sandbox.network.allowManagedDomainsOnly":      true,
}

func isManagedOnlyClaudePath(key string) bool {
	return claudeManagedOnlyPaths[key]
}

// validateClaudePathValue checks one dotted settings path that a user wants
// to write: credential / endpoint / forced env fields are refused.
func validateClaudePathValue(key string, value any) error {
	if isProtectedClaudePath(key) {
		return fmt.Errorf("%w: %s 禁止写入 settings.json", ErrInvalid, key)
	}
	if isManagedOnlyClaudePath(key) {
		return fmt.Errorf("%w: %s 是企业托管策略项，只能由受控的 managed-settings.json 下发，不能写进用户 settings.json", ErrInvalid, key)
	}
	if key == "permissions.defaultMode" {
		if mode, _ := value.(string); mode == "auto" {
			return errUnsafeDefaultMode
		}
	}
	if forced, ok := forcedClaudeEnv(key); ok {
		if got, isStr := value.(string); !isStr || got != forced {
			return fmt.Errorf("%w: %s 受保护，固定值为 %q，不能修改", ErrInvalid, key, forced)
		}
	}
	return nil
}

// validateClaudePolicy walks a settings.json object and refuses anything the
// 0.4.14 / 0.4.22 rules forbid, including values the catalog does not list.
func validateClaudePolicy(root map[string]any) error {
	for key, value := range flattenSettings(root) {
		if err := validateClaudePathValue(key, value); err != nil {
			return err
		}
	}
	return nil
}

// claudeItemValue checks one settings item against the catalog's rules and
// gives it the shape settings.json takes. List settings accept a JSON array
// or one entry per line; env values are stored as strings.
func claudeItemValue(key string, value any) (any, error) {
	if err := validateClaudePathValue(key, value); err != nil {
		return nil, err
	}
	if claudeArrayPath(key) {
		return claudeStringList(value)
	}
	if name, ok := strings.CutPrefix(key, "env."); ok && !strings.Contains(name, ".") {
		switch v := value.(type) {
		case nil:
			return "", nil
		case string:
			return v, nil
		case bool:
			return strconv.FormatBool(v), nil
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64), nil
		}
	}
	return value, nil
}

func claudeStringList(value any) ([]any, error) {
	switch v := value.(type) {
	case nil:
		return []any{}, nil
	case []any:
		// Most list settings are string rules, but a few (MCP servers, hooks)
		// hold objects; both shapes are kept as sent so the catalog's full
		// tree can be edited from the page.
		return v, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if strings.HasPrefix(trimmed, "[") {
			var arr []any
			if json.Unmarshal([]byte(trimmed), &arr) == nil {
				return arr, nil
			}
		}
		out := []any{}
		for _, line := range strings.Split(v, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				out = append(out, line)
			}
		}
		return out, nil
	}
	return nil, errors.New("sbx: list setting takes an array of strings")
}

func containsFold(list []string, s string) bool {
	for _, item := range list {
		if strings.EqualFold(item, s) {
			return true
		}
	}
	return false
}
