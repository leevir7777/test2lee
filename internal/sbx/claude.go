package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"regexp"
	"strings"
	"text/template"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// ClaudeBinary is the Claude Code CLI prebaked in the guest image. The image
// has it under the workspace account's ~/.local/bin, which is also where the
// provisioned account's PATH looks first.
const ClaudeBinary = "/workspace/.local/bin/claude"

// ClaudeWorkDir is the directory Claude Code is started in inside the guest.
const ClaudeWorkDir = "/workspace"

// ClaudeProxyProfile is the profile.d file the proxy environment for the CLI
// is written to. Login shells source it; the launcher starts one.
const ClaudeProxyProfile = "/etc/profile.d/lee-sandbox-claude.sh"

// ClaudeSettings is the content of settings_json: the Claude Code
// settings.json of a sandbox, key for key as Code Sandbox stores it.
type ClaudeSettings struct {
	Schema                string            `json:"$schema"`
	Attribution           ClaudeAttribution `json:"attribution"`
	AutoMemoryEnabled     bool              `json:"autoMemoryEnabled"`
	DisableAutoMode       string            `json:"disableAutoMode"`
	Env                   map[string]string `json:"env"`
	IncludeCoAuthoredBy   bool              `json:"includeCoAuthoredBy"`
	Permissions           ClaudePermissions `json:"permissions"`
	SkipWebFetchPreflight bool              `json:"skipWebFetchPreflight"`
}

// ClaudeAttribution turns off Claude's co-author attribution in commits and
// pull requests.
type ClaudeAttribution struct {
	Commit string `json:"commit"`
	PR     string `json:"pr"`
}

// ClaudePermissions is the permissions block of settings.json.
type ClaudePermissions struct {
	Allow       []string `json:"allow"`
	DefaultMode string   `json:"defaultMode"`
	Deny        []string `json:"deny"`
}

// ClaudeEnvVar is one entry of env_vars: an environment variable injected
// into the Claude Code session beside the env block of settings.json.
type ClaudeEnvVar struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// ClaudeConfig mirrors claude_config_json. SettingsJSON holds the settings.json
// text; the other members record how the CLI is run in the sandbox.
type ClaudeConfig struct {
	SettingsJSON     string         `json:"settings_json"`
	EnvVars          []ClaudeEnvVar `json:"env_vars"`
	ProxyCommands    []string       `json:"proxy_commands"`
	HotSyncMaxFileMB int            `json:"hot_sync_max_file_mb"`
	DisablePromotion bool           `json:"disable_promotion"`
	// Items are the settings chosen in the workbench, by key
	// (permissions.defaultMode, env.DISABLE_TELEMETRY, ...). SettingsText
	// writes them over the recorded settings.json; a key that is absent is
	// not written.
	Items map[string]any `json:"items,omitempty"`
}

var (
	claudeEnvKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	claudeDirRE    = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
)

const (
	claudeDefaultConfigDir = "/workspace/.claude"
	claudeMaxEnvVars       = 128
	claudeMaxEnvValueBytes = 16 << 10
)

func claudeConfigDirValid(dir string) bool {
	dir = strings.TrimSpace(dir)
	if !claudeDirRE.MatchString(dir) || strings.Contains(dir, "..") {
		return false
	}
	clean := path.Clean(dir)
	return strings.HasPrefix(clean, "/workspace/") && clean != "/workspace/"
}

// ConfigDir is the Claude Code config directory. A per-sandbox env_vars entry
// named CLAUDE_CONFIG_DIR selects a custom directory; otherwise the standard
// /workspace/.claude is used. Claude Code resolves this variable before it
// reads settings.json, so the settings writer and launcher must agree on it.
//
// An explicitly configured but unsafe value is an error: silently falling back
// to the default directory would make the GUI/launcher and guest writer disagree
// and hide a historical invalid configuration.
func (c *ClaudeConfig) ConfigDir() (string, error) {
	if c == nil {
		return claudeDefaultConfigDir, nil
	}
	for _, ev := range c.EnvVars {
		if strings.TrimSpace(ev.Key) != "CLAUDE_CONFIG_DIR" {
			continue
		}
		dir := strings.TrimSpace(ev.Value)
		if !claudeConfigDirValid(dir) {
			return "", fmt.Errorf("%w: CLAUDE_CONFIG_DIR 必须是 /workspace 下的绝对路径，且不能包含 .. 或符号链接逃逸", ErrInvalid)
		}
		return path.Clean(dir), nil
	}
	return claudeDefaultConfigDir, nil
}

// ValidatedEnvVars returns the sanitized env_vars list or an error. Keys are
// POSIX names, values cannot contain NUL and the list is bounded so a settings
// save cannot build an unbounded shell line or profile.
func (c *ClaudeConfig) ValidatedEnvVars() ([]ClaudeEnvVar, error) {
	if c == nil {
		return nil, nil
	}
	if len(c.EnvVars) > claudeMaxEnvVars {
		return nil, fmt.Errorf("%w: 环境变量过多（最多 %d 个）", ErrInvalid, claudeMaxEnvVars)
	}
	seen := map[string]bool{}
	out := make([]ClaudeEnvVar, 0, len(c.EnvVars))
	for _, ev := range c.EnvVars {
		key := strings.TrimSpace(ev.Key)
		if !claudeEnvKeyRE.MatchString(key) {
			return nil, fmt.Errorf("%w: 环境变量名无效 %q", ErrInvalid, ev.Key)
		}
		if seen[key] {
			return nil, fmt.Errorf("%w: 环境变量重复 %s", ErrInvalid, key)
		}
		if len(ev.Value) > claudeMaxEnvValueBytes || strings.ContainsRune(ev.Value, 0) {
			return nil, fmt.Errorf("%w: 环境变量 %s 的值过长或包含非法字符", ErrInvalid, key)
		}
		if key == "CLAUDE_CONFIG_DIR" {
			dir := strings.TrimSpace(ev.Value)
			if !claudeConfigDirValid(dir) {
				return nil, fmt.Errorf("%w: CLAUDE_CONFIG_DIR 必须是 /workspace 下的绝对路径", ErrInvalid)
			}
			ev.Value = path.Clean(dir)
		}
		seen[key] = true
		ev.Key = key
		out = append(out, ev)
	}
	return out, nil
}

// EnvExports renders env_vars as POSIX exports for the Claude launcher and
// the guest profile snippet. Values are single-quoted by ShellQuote. Invalid
// historical configuration is returned as an error instead of producing a
// partial export list that makes the UI appear to apply it.
func (c *ClaudeConfig) EnvExports() ([]string, error) {
	if c == nil {
		return nil, nil
	}
	envs, err := c.ValidatedEnvVars()
	if err != nil {
		return nil, err
	}
	configDir, err := c.ConfigDir()
	if err != nil {
		return nil, err
	}
	hasConfigDir := false
	for _, ev := range envs {
		if ev.Key == "CLAUDE_CONFIG_DIR" {
			hasConfigDir = true
		}
	}
	lines := make([]string, 0, len(envs)+1)
	if !hasConfigDir && configDir != claudeDefaultConfigDir {
		lines = append(lines, "export CLAUDE_CONFIG_DIR="+wsl2.ShellQuote(configDir))
	}
	for _, ev := range envs {
		lines = append(lines, "export "+ev.Key+"="+wsl2.ShellQuote(ev.Value))
	}
	return lines, nil
}

// Diagnostics returns all non-fatal configuration problems that must be shown
// in the status/preflight surface. A nil config has no diagnostic.
func (c *ClaudeConfig) Diagnostics() []string {
	if c == nil {
		return nil
	}
	var out []string
	if _, err := c.ConfigDir(); err != nil {
		out = append(out, err.Error())
	}
	if _, err := c.ValidatedEnvVars(); err != nil {
		out = append(out, err.Error())
	}
	if _, err := c.SettingsText(); err != nil {
		out = append(out, fmt.Sprintf("Claude settings.json 无法解析或应用策略：%v", err))
	}
	return out
}

// SettingsText is the settings.json the sandbox gets: the recorded text with
// the chosen items written over it. Keys of the form section.name[.name...]
// go into that nested object (permissions, sandbox, env); every other key is
// top-level. The 0.4.22 forced environment policy is applied last, so a
// settings file can never turn telemetry, updater or crash reporting back on.
func (c *ClaudeConfig) SettingsText() (string, error) {
	root := map[string]any{}
	base := strings.TrimSpace(c.SettingsJSON)
	if base != "" {
		if err := json.Unmarshal([]byte(base), &root); err != nil {
			return "", fmt.Errorf("sbx: parse settings_json: %w", err)
		}
	}
	for key, value := range c.Items {
		setPathValue(root, strings.Split(key, "."), value)
	}
	EnforceClaudePolicy(root)
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// EnforceClaudePolicy pins the 0.4.22 forced environment variables in a
// settings.json object. They are applied after every edit (including raw JSON
// saves), the same way Code Sandbox 0.4.22's host-env-policy does.
func EnforceClaudePolicy(root map[string]any) {
	if root == nil {
		return
	}
	env, _ := root["env"].(map[string]any)
	if env == nil {
		env = map[string]any{}
		root["env"] = env
	}
	for name, value := range claudeCat.ForcedEnv {
		env[name] = value
	}
}

// setPathValue writes value at the dotted path, creating intermediate objects
// as needed.
func setPathValue(root map[string]any, path []string, value any) {
	if len(path) == 0 || root == nil {
		return
	}
	cur := root
	for _, seg := range path[:len(path)-1] {
		if seg == "" {
			return
		}
		next, _ := cur[seg].(map[string]any)
		if next == nil {
			next = map[string]any{}
			cur[seg] = next
		}
		cur = next
	}
	if last := path[len(path)-1]; last != "" {
		cur[last] = value
	}
}

// deletePathValue removes the leaf at the dotted path and prunes sections
// that become empty, so resetting env.X does not leave an empty env object
// behind in a file that had no env block before.
func deletePathValue(root map[string]any, path []string) bool {
	if len(path) == 0 || root == nil {
		return false
	}
	return deletePathRec(root, path)
}

func deletePathRec(cur map[string]any, path []string) bool {
	if len(path) == 1 {
		if _, ok := cur[path[0]]; !ok {
			return false
		}
		delete(cur, path[0])
		return true
	}
	child, _ := cur[path[0]].(map[string]any)
	if child == nil {
		return false
	}
	if !deletePathRec(child, path[1:]) {
		return false
	}
	if len(child) == 0 {
		delete(cur, path[0])
	}
	return true
}

// lookupPathValue follows a dotted path through nested objects.
func lookupPathValue(root map[string]any, path []string) (any, bool) {
	var cur any = root
	for _, seg := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// flattenSettings turns a settings.json object into dotted leaf paths.
// Lists and scalars are leaves; nested objects are walked.
func flattenSettings(root map[string]any) map[string]any {
	out := map[string]any{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		if m, ok := v.(map[string]any); ok && len(m) > 0 {
			for k, child := range m {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, child)
			}
			return
		}
		if prefix != "" {
			out[prefix] = v
		}
	}
	for k, v := range root {
		walk(k, v)
	}
	return out
}

// DefaultClaudeSettings is Code Sandbox's settings.json for a sandbox. The env
// block is its telemetry and update block: Claude's telemetry, error
// reporting, autoupdater, GrowthBook experiments and Statsig are switched
// off, the OTEL exporters are set to none and the SDK disabled, and
// non-essential traffic plus the attribution header are suppressed.
// DefaultClaudeSettings is Code Sandbox 0.4.14's default settings.json.
// Code Sandbox 0.4.22's forced environment variables are applied on top by
// EnforceClaudePolicy whenever the file is rendered for the sandbox, so the
// stored default keeps matching 0.4.14 while every write carries the 0.4.22
// telemetry / updater / crash-reporting guards.
func DefaultClaudeSettings() ClaudeSettings {
	env := map[string]string{
		"CLAUDE_CODE_ATTRIBUTION_HEADER":           "0",
		"CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS":   "1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"CLAUDE_CODE_ENHANCED_TELEMETRY_BETA":      "",
		"CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS":     "1",
		"DISABLE_AUTOUPDATER":                      "1",
		"DISABLE_ERROR_REPORTING":                  "1",
		"DISABLE_GROWTHBOOK":                       "1",
		"DISABLE_TELEMETRY":                        "1",
		"DO_NOT_TRACK":                             "1",
		"ENABLE_TOOL_SEARCH":                       "true",
		"OTEL_LOGS_EXPORTER":                       "none",
		"OTEL_METRICS_EXPORTER":                    "none",
		"OTEL_SDK_DISABLED":                        "true",
		"OTEL_TRACES_EXPORTER":                     "none",
		"SENTRY_DSN":                               "",
		"TELEMETRY_DISABLED":                       "1",
	}
	return ClaudeSettings{
		Schema: "https://json.schemastore.org/claude-code-settings.json",
		Attribution: ClaudeAttribution{
			Commit: "",
			PR:     "",
		},
		AutoMemoryEnabled:   false,
		DisableAutoMode:     "disable",
		Env:                 env,
		IncludeCoAuthoredBy: false,
		Permissions: ClaudePermissions{
			Allow:       []string{},
			DefaultMode: "acceptEdits",
			Deny:        []string{},
		},
		SkipWebFetchPreflight: true,
	}
}

// NewClaudeConfig is Code Sandbox's claude_config_json: its default
// settings.json, no session env vars, git as the only proxied command, a 50 MiB
// hot-sync limit and promotion enabled.
func NewClaudeConfig() *ClaudeConfig {
	settings, _ := json.MarshalIndent(DefaultClaudeSettings(), "", "  ")
	return &ClaudeConfig{
		SettingsJSON:     string(settings),
		EnvVars:          []ClaudeEnvVar{},
		ProxyCommands:    []string{"git"},
		HotSyncMaxFileMB: 50,
		DisablePromotion: false,
	}
}

// JSON renders the config as claude_config_json stores it.
func (c *ClaudeConfig) JSON() string { return jsonText(c) }

// ParseClaudeConfig reads claude_config_json.
func ParseClaudeConfig(text string) (*ClaudeConfig, error) {
	if strings.TrimSpace(text) == "" {
		return nil, errors.New("sbx: claude_config_json is empty")
	}
	var c ClaudeConfig
	if err := json.Unmarshal([]byte(text), &c); err != nil {
		return nil, fmt.Errorf("sbx: parse claude_config_json: %w", err)
	}
	if strings.TrimSpace(c.SettingsJSON) == "" {
		return nil, errors.New("sbx: claude_config_json has no settings_json")
	}
	return &c, nil
}

// ClaudeConfig returns the sandbox's Claude configuration, or Code Sandbox's
// default when the sandbox has none recorded.
func (s *Sandbox) ClaudeConfig() (*ClaudeConfig, error) {
	if strings.TrimSpace(s.ClaudeConfigJSON) == "" {
		return NewClaudeConfig(), nil
	}
	return ParseClaudeConfig(s.ClaudeConfigJSON)
}

// SetClaudeConfig stores a configuration on the sandbox.
func (s *Sandbox) SetClaudeConfig(c *ClaudeConfig) { s.ClaudeConfigJSON = c.JSON() }

// Settings returns the settings.json of a configuration, as text.
func (c *ClaudeConfig) Settings() (ClaudeSettings, error) {
	var st ClaudeSettings
	if err := json.Unmarshal([]byte(c.SettingsJSON), &st); err != nil {
		return st, fmt.Errorf("sbx: parse settings_json: %w", err)
	}
	return st, nil
}

// claudeSettingsTemplate is the root script that writes settings.json for the
// workspace account. The settings text is one line of JSON inside a quoted
// heredoc, so nothing in it is expanded; the directory is the account's own
// with mode 0700 and the file its own with mode 0600, which is what Claude
// Code expects of its private configuration.
const claudeSettingsTemplate = `set -euo pipefail
user={{.User}}
home="$(getent passwd "$user" | cut -d: -f6)"
[ -n "$home" ] || home=/home/$user
target={{.ConfigDirShell}}
if [ -z "$target" ]; then target="$home/.claude"; fi

lee_validate_guest_path() {
  local p=$1 resolved=""
  case "$p" in
    /workspace/*) ;;
    *) echo "拒绝写入 /workspace 之外的 Claude 配置路径: $p" >&2; return 1 ;;
  esac
  case "$p" in
    *..*) echo "拒绝包含 .. 的 Claude 配置路径: $p" >&2; return 1 ;;
  esac
  if command -v realpath >/dev/null 2>&1; then
    resolved="$(realpath -m -- "$p" 2>/dev/null || true)"
  elif command -v readlink >/dev/null 2>&1; then
    resolved="$(readlink -m -- "$p" 2>/dev/null || true)"
  fi
  if [ -n "$resolved" ]; then
    case "$resolved" in
      /workspace/*) ;;
      *) echo "拒绝符号链接逃逸的 Claude 配置路径: $p -> $resolved" >&2; return 1 ;;
    esac
  fi
}

lee_validate_existing_regular_file() {
  local p=$1
  if [ -e "$p" ] || [ -L "$p" ]; then
    if [ -L "$p" ]; then
      echo "拒绝写入符号链接文件: $p" >&2
      return 1
    fi
    if [ ! -f "$p" ]; then
      echo "目标不是普通文件: $p" >&2
      return 1
    fi
  fi
}

lee_validate_json_file() {
  local p=$1
  if command -v node >/dev/null 2>&1; then
    node -e 'const fs=require("fs"); JSON.parse(fs.readFileSync(process.argv[1],"utf8"));' "$p"
  elif command -v jq >/dev/null 2>&1; then
    jq empty "$p"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$p" >/dev/null
  else
    echo "缺少 node/jq/python3，无法校验 Claude settings JSON: $p" >&2
    return 1
  fi
}

lee_install_settings_file() {
  local dir=$1 settings_tmp
  lee_validate_guest_path "$dir"
  if [ -e "$dir" ] || [ -L "$dir" ]; then
    if [ -L "$dir" ] || [ ! -d "$dir" ]; then
      echo "Claude 配置目录不是普通目录或为符号链接: $dir" >&2
      return 1
    fi
  fi
  lee_validate_existing_regular_file "$dir/settings.json"
  install -d -m 0700 -o "$user" -g "$user" "$dir"
  settings_tmp="$(mktemp "$dir/.settings.json.XXXXXX")"
  trap 'rm -f -- "$settings_tmp"' RETURN
  cat >"$settings_tmp" <<'LEE_SANDBOX_CLAUDE_SETTINGS'
{{.SettingsJSON}}
LEE_SANDBOX_CLAUDE_SETTINGS
  lee_validate_json_file "$settings_tmp"
  mv -f -- "$settings_tmp" "$dir/settings.json"
  chown "$user:$user" "$dir/settings.json"
  chmod 0600 "$dir/settings.json"
}

lee_install_settings_file "$target"
{{- if .IsDefault}}
if [ "$home" != "/workspace" ]; then
  lee_install_settings_file /workspace/.claude
fi
{{- end}}
install -d -m 0755 /etc/claude-code
cat >/etc/claude-code/managed-settings.json <<'LEE_SANDBOX_CLAUDE_MANAGED'
{{.ManagedJSON}}
LEE_SANDBOX_CLAUDE_MANAGED
chmod 0644 /etc/claude-code/managed-settings.json

LEE_HOOK_BEGIN='# LEE_SANDBOX_CLAUDE_MANAGED_HOOK_BEGIN'
LEE_HOOK_END='# LEE_SANDBOX_CLAUDE_MANAGED_HOOK_END'
LEE_HOOK_VERSION='# LEE_SANDBOX_CLAUDE_HOOK_VERSION=2'
profile=/etc/profile.d/lee-sandbox-claude-env.sh
old_hook=""
old_env_files=""
if [ -f "$profile" ]; then
  old_env_files="$(awk '/^# LEE_SANDBOX_CLAUDE_ENV_FILE=/{sub(/^# LEE_SANDBOX_CLAUDE_ENV_FILE=/,""); print}' "$profile" 2>/dev/null || true)"
  if grep -qF "$LEE_HOOK_VERSION" "$profile" 2>/dev/null; then
    old_hook="$(awk -v marker="$LEE_HOOK_VERSION" '
      $0==marker { found=1; next }
      found && $0 ~ /^# LEE_SANDBOX_CLAUDE_ENV_FILE=/ { next }
      found && $0 !~ /^[[:space:]]*$/ { print; exit }
    ' "$profile")"
  elif [ "$(head -n 1 "$profile")" = '# Lee Sandbox Claude env' ]; then
    old_hook="$(sed -n '2p' "$profile")"
  fi
fi

lee_remove_managed_hook_block() {
  local rc=$1 tmp
  [ -f "$rc" ] || return 0
  if grep -qF "$LEE_HOOK_BEGIN" "$rc" && grep -qF "$LEE_HOOK_END" "$rc"; then
    tmp="$(mktemp)"
    awk -v begin="$LEE_HOOK_BEGIN" -v end="$LEE_HOOK_END" '
      $0 == begin { skip=1; next }
      $0 == end { skip=0; next }
      skip { next }
      { print }
    ' "$rc" >"$tmp" && cat "$tmp" >"$rc"
    rm -f -- "$tmp"
  fi
}

for rc in /etc/zsh/zshenv /etc/bash.bashrc; do
  [ -f "$rc" ] || continue
  lee_remove_managed_hook_block "$rc"
  if [ -n "$old_hook" ] && grep -qxF "$old_hook" "$rc"; then
    tmp="$(mktemp)"
    grep -vxF "$old_hook" "$rc" >"$tmp" && cat "$tmp" >"$rc"
    rm -f -- "$tmp"
  fi
done

for old_file in $old_env_files; do
  lee_validate_guest_path "$old_file" || continue
  if [ -L "$old_file" ] || [ -f "$old_file" ]; then
    rm -f -- "$old_file"
  fi
done
if [ -n "$old_hook" ]; then
  legacy_file="$(printf '%s\n' "$old_hook" | sed -nE 's|^.*\] \&\& \. (/workspace/[a-zA-Z0-9_./-]+/lee-env\.sh)$|\1|p')"
  if [ -n "$legacy_file" ]; then
    if ! lee_validate_guest_path "$legacy_file"; then
      echo "跳过不安全的旧 Claude env 路径: $legacy_file" >&2
    elif [ "$(basename -- "$legacy_file")" != "lee-env.sh" ]; then
      echo "跳过非 lee-env.sh 的旧 Claude env 路径: $legacy_file" >&2
    elif [ -L "$legacy_file" ] || [ -f "$legacy_file" ]; then
      runuser -u "$user" -- rm -f -- "$legacy_file"
    fi
  fi
fi
rm -f -- "$profile"

{{- if .EnvBody}}
lee_validate_guest_path "$target"
lee_validate_existing_regular_file {{.EnvFileQ}}
install -d -m 0700 -o "$user" -g "$user" "$target"
env_tmp="$(mktemp "$target/.lee-env.sh.XXXXXX")"
trap 'rm -f -- "$env_tmp"' RETURN
cat >"$env_tmp" <<'LEE_SANDBOX_CLAUDE_ENV'
{{.EnvBody}}
LEE_SANDBOX_CLAUDE_ENV
if command -v bash >/dev/null 2>&1; then
  bash -n "$env_tmp"
fi
mv -f -- "$env_tmp" {{.EnvFileQ}}
chown "$user:$user" {{.EnvFileQ}}
chmod 0600 {{.EnvFileQ}}
{{- if .IsDefault}}
if [ "$home" != "/workspace" ]; then
  lee_validate_guest_path /workspace/.claude
  lee_validate_existing_regular_file /workspace/.claude/lee-env.sh
  install -d -m 0700 -o "$user" -g "$user" /workspace/.claude
  cp {{.EnvFileQ}} /workspace/.claude/lee-env.sh
  chown "$user:$user" /workspace/.claude/lee-env.sh
  chmod 0600 /workspace/.claude/lee-env.sh
fi
{{- end}}
hook={{.EnvHookQ}}
install -d -m 0755 /etc/profile.d
{
  printf '%s\n' '# Lee Sandbox Claude env'
  printf '%s\n' "$LEE_HOOK_VERSION"
  printf '# LEE_SANDBOX_CLAUDE_ENV_FILE=%s\n' '{{.EnvFileRaw}}'
  printf '%s\n' "$hook"
} >/etc/profile.d/lee-sandbox-claude-env.sh
chmod 0644 /etc/profile.d/lee-sandbox-claude-env.sh
for rc in /etc/zsh/zshenv /etc/bash.bashrc; do
  touch "$rc"; chmod 0644 "$rc"
  if ! grep -qF "$LEE_HOOK_BEGIN" "$rc"; then
    printf '%s\n' "$LEE_HOOK_BEGIN" "$hook" "$LEE_HOOK_END" >>"$rc"
  fi
done
{{- end}}
`

const claudeSettingsDelimiter = "LEE_SANDBOX_CLAUDE_SETTINGS"

// ClaudeManagedSettingsJSON is the root-owned enterprise/managed settings file
// that Claude Code reads at /etc/claude-code/managed-settings.json. It pins
// the forced telemetry/updater environment above ordinary user settings, so a
// raw settings.json edit or a project-local override cannot turn them back on.
func ClaudeManagedSettingsJSON() string {
	root := map[string]any{}
	EnforceClaudePolicy(root)
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return `{"env":{}}`
	}
	return string(data)
}

// RenderClaudeSettingsScript is the root script that writes settings.json
// into the workspace account's ~/.claude and the managed policy file.
func RenderClaudeSettingsScript(settingsJSON string) (string, error) {
	return renderClaudeSettingsScript(settingsJSON, "", "", "")
}

// RenderClaudeSettingsScriptFor writes settings to a custom Claude config
// directory and optionally injects per-sandbox env_vars into the guest.
func RenderClaudeSettingsScriptFor(c *ClaudeConfig) (string, error) {
	text, err := c.SettingsText()
	if err != nil {
		return "", err
	}
	configDir, err := c.ConfigDir()
	if err != nil {
		return "", err
	}
	exports, err := c.EnvExports()
	if err != nil {
		return "", err
	}
	renderDir := ""
	if configDir != claudeDefaultConfigDir {
		renderDir = configDir
	}
	envBody := strings.Join(exports, "\n")
	return renderClaudeSettingsScript(text, renderDir, envBody, "")
}

func renderClaudeSettingsScript(settingsJSON, configDir, envBody, targetOverride string) (string, error) {
	if strings.TrimSpace(settingsJSON) == "" {
		return "", errors.New("sbx: settings_json is empty")
	}
	if strings.Contains(settingsJSON, claudeSettingsDelimiter) {
		return "", errors.New("sbx: settings_json collides with the heredoc delimiter")
	}
	if strings.Contains(envBody, "LEE_SANDBOX_CLAUDE_ENV") {
		return "", errors.New("sbx: env_vars value collides with the heredoc delimiter")
	}
	configDirShell := "''"
	envFile := claudeDefaultConfigDir + "/lee-env.sh"
	if configDir != "" {
		if !claudeConfigDirValid(configDir) {
			return "", fmt.Errorf("%w: CLAUDE_CONFIG_DIR 路径无效", ErrInvalid)
		}
		configDirShell = wsl2.ShellQuote(configDir)
		envFile = path.Join(configDir, "lee-env.sh")
	}
	if targetOverride != "" {
		if !claudeConfigDirValid(targetOverride) {
			return "", fmt.Errorf("%w: Claude 配置目录无效", ErrInvalid)
		}
		envFile = path.Join(targetOverride, "lee-env.sh")
	}
	envFileQ := wsl2.ShellQuote(envFile)
	hook := "[ \"$(id -un)\" = workspace ] && [ -r " + envFileQ + " ] && . " + envFileQ
	isDefault := ""
	if configDir == "" && targetOverride == "" {
		isDefault = "1"
	}
	t := template.Must(template.New("claude-settings").Parse(claudeSettingsTemplate))
	var b strings.Builder
	if err := t.Execute(&b, map[string]string{
		"User":           WorkspaceUser,
		"SettingsJSON":   strings.TrimRight(settingsJSON, "\n"),
		"ManagedJSON":    strings.TrimRight(ClaudeManagedSettingsJSON(), "\n"),
		"IsDefault":      isDefault,
		"ConfigDirShell": configDirShell,
		"EnvFileQ":       envFileQ,
		"EnvFileRaw":     envFile,
		"EnvHookQ":       wsl2.ShellQuote(hook),
		"EnvBody":        strings.TrimRight(envBody, "\n"),
	}); err != nil {
		return "", err
	}
	return b.String(), nil
}

// InstallClaudeSettings writes the sandbox's settings.json into the guest as
// the workspace user: ~/.claude/settings.json (or CLAUDE_CONFIG_DIR), owned by
// the account, mode 0600, plus managed policy and env_vars profile. The
// distribution must be running.
func (r *Runtime) InstallClaudeSettings(sb *Sandbox) error {
	config, err := sb.ClaudeConfig()
	if err != nil {
		return err
	}
	script, err := RenderClaudeSettingsScriptFor(config)
	if err != nil {
		return err
	}
	if out, err := wsl2.RunAsRoot(sb.DistroName(), script); err != nil {
		return fmt.Errorf("sbx: install claude settings: %v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// ClaudeProxyProfileScript renders the profile.d file that points the Claude
// Code CLI at the sandbox proxy. Claude Code and Node honour HTTP(S)_PROXY and
// NO_PROXY only; the guest entry is a mixed authenticated listener (HTTP
// CONNECT + SOCKS5), so the HTTP URL is used for HTTP(S)_PROXY and ALL_PROXY.
// An empty proxyURL renders nothing: the guest then reaches the network
// transparently, as Code Sandbox's guest does through its tun interface, and
// no proxy variables are set.
//
// ALL_PROXY is generated from the same contract as HTTP(S)_PROXY: the mixed
// entry accepts HTTP CONNECT, so the http URL is correct. Callers that need a
// SOCKS5-only ALL_PROXY use ClaudeProxyProfileScriptForSpec with
// GuestProxySpec.ALLURL set to the socks5h URL.
func ClaudeProxyProfileScript(proxyURL string) string {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return ""
	}
	return ClaudeProxyProfileScriptForSpec(GuestProxySpec{HTTPURL: proxyURL, ALLURL: proxyURL})
}

// ClaudeProxyProfileScriptForSpec renders the profile from the single
// GuestProxySpec contract. HTTP(S)_PROXY use the authenticated HTTP CONNECT
// URL, ALL_PROXY/all_proxy use spec.ALLURL (http by default, socks5h when the
// caller chooses), and NO_PROXY keeps local addresses direct.
func ClaudeProxyProfileScriptForSpec(spec GuestProxySpec) string {
	httpURL := strings.TrimSpace(spec.HTTPURL)
	if httpURL == "" {
		return ""
	}
	allURL := strings.TrimSpace(spec.ALLURL)
	if allURL == "" {
		allURL = httpURL
	}
	q := wsl2.ShellQuote(httpURL)
	aq := wsl2.ShellQuote(allURL)
	noProxy := "localhost,127.0.0.1,::1"
	var b strings.Builder
	fmt.Fprintf(&b, "# Lee Sandbox: network path of the Claude Code CLI.\n")
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		fmt.Fprintf(&b, "export %s=%s\n", name, q)
	}
	for _, name := range []string{"ALL_PROXY", "all_proxy"} {
		fmt.Fprintf(&b, "export %s=%s\n", name, aq)
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		fmt.Fprintf(&b, "export %s=%s\n", name, noProxy)
	}
	return b.String()
}

// InstallClaudeProxyEnv writes the proxy profile into the guest and makes the
// workspace account's login shell source it, so the CLI reaches the network
// through the sandbox proxy. It does nothing when proxyURL is empty.
//
// New code should use InstallClaudeProxyEnvSpec so ALL_PROXY and the protocol
// match the kernel entry; this method remains for the exported URL-based API.
func (r *Runtime) InstallClaudeProxyEnv(sb *Sandbox, proxyURL string) error {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return nil
	}
	return r.InstallClaudeProxyEnvSpec(sb, guestProxySpecFromURL(proxyURL))
}

// InstallClaudeProxyEnvSpec writes the guest-wide proxy configuration from a
// single GuestProxySpec. It is idempotent: rewriting the same file on every
// start/kernel rollback is safe.
//
// R7-P1-12/R7-P2-01: the authenticated URL is installed into a 0600
// /etc/lee-sandbox/proxy.env owned by workspace; /etc/profile.d and zsh only
// source it (no plaintext secret in a 0644 file). apt/git/npm/systemd and the
// non-secret /etc/environment+BASH_ENV bootstrap are written as well. Any
// failure is returned (wrapped) so the Start path can surface degraded proxy
// setup instead of logging success.
func (r *Runtime) InstallClaudeProxyEnvSpec(sb *Sandbox, spec GuestProxySpec) error {
	return r.installClaudeProxyEnvContext(context.Background(), sb, spec)
}

func (r *Runtime) installClaudeProxyEnvContext(parent context.Context, sb *Sandbox, spec GuestProxySpec) error {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, guestQueryBudget)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	body := ClaudeProxyProfileScriptForSpec(spec)
	if strings.TrimSpace(body) == "" {
		return nil
	}
	script, err := renderGuestGlobalProxyScript(spec, body)
	if err != nil {
		return fmt.Errorf("sbx: render global proxy env: %w", err)
	}
	if strings.TrimSpace(script) == "" {
		return nil
	}
	var out string
	if runClaudeProxyRootScript != nil {
		out, err = runClaudeProxyRootScript(sb.DistroName(), script)
	} else {
		out, err = r.RootExecContext(ctx, sb, script)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("sbx: install claude proxy env: %w: %s", err, spec.SanitizeText(strings.TrimSpace(out)))
	}
	return nil
}

// runClaudeProxyRootScript is an injectable seam for the proxy install so
// tests can simulate a root-write failure without a real WSL guest.
var runClaudeProxyRootScript func(distro, script string) (string, error)

// Claude returns the command that starts Claude Code interactively inside the
// distribution, in /workspace, with the caller's terminal. The CLI runs in a
// login shell so that the account's profile (and the proxy profile, when one
// is installed) applies to it. Extra arguments go to the CLI.
func (r *Runtime) Claude(sb *Sandbox, args ...string) *exec.Cmd {
	return r.claudeCommand(sb, ClaudeBinary, args)
}

// ClaudeLogin returns the command that opens Claude Code's interactive login
// inside the distribution. Code Sandbox has no login or doctor flow of its
// own; its isolated mode injects credentials and never shows the login. This
// is the CLI's own `claude auth login`, run the same way as Claude.
func (r *Runtime) ClaudeLogin(sb *Sandbox) *exec.Cmd {
	return r.Claude(sb, "auth", "login")
}

// ClaudeDoctor returns the command that runs the CLI's own `claude doctor`
// inside the distribution, for diagnosing an installation.
func (r *Runtime) ClaudeDoctor(sb *Sandbox) *exec.Cmd {
	return r.Claude(sb, "doctor")
}

// claudeCommand builds the wsl.exe process. Every word of the shell line is
// quoted for POSIX: wsl.exe hands the tail of its command line to a Linux
// shell, which reads it once more before bash -lc does.
func (r *Runtime) claudeCommand(sb *Sandbox, binary string, args []string) *exec.Cmd {
	line := "if [ -f " + wsl2.ShellQuote(ClaudeProxyProfile) + " ]; then . " + wsl2.ShellQuote(ClaudeProxyProfile) + "; fi; "
	var configWarnings []string
	if cfg, err := sb.ClaudeConfig(); err != nil {
		configWarnings = append(configWarnings, "无法读取 Claude 配置："+err.Error())
	} else {
		exports, err := cfg.EnvExports()
		if err != nil {
			configWarnings = append(configWarnings, err.Error())
			// Do not inherit a stale host/parent CLAUDE_CONFIG_DIR while the
			// persisted value is invalid; the warning below is explicit.
			line += "unset CLAUDE_CONFIG_DIR; "
		} else if len(exports) > 0 {
			line += strings.Join(exports, "; ") + "; "
		}
		if _, err := cfg.SettingsText(); err != nil {
			configWarnings = append(configWarnings, fmt.Sprintf("settings.json 无法解析或应用安全策略：%v", err))
		}
	}
	for _, warning := range configWarnings {
		line += "printf '%s\\n' " + wsl2.ShellQuote("Lee Sandbox Claude 配置警告："+warning) + " >&2; "
	}
	line += "exec " + wsl2.ShellQuote(binary)
	for _, a := range args {
		line += " " + wsl2.ShellQuote(a)
	}
	cmd, _ := wsl2.StdioCommand("-d", sb.DistroName(), "--cd", ClaudeWorkDir, "--", "bash", "-lc", line)
	return cmd
}
