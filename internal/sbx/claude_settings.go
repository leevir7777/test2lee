package sbx

// claude_settings.go is the full-settings API behind the 「Claude」 page of a
// sandbox. The sandbox's settings.json is the single source of truth (the old
// flat Items map is kept only as a compatibility input): every item in the
// 0.4.14 catalog tree edits one leaf of the same JSON document, and the
// 0.4.22 forced environment / credential rules are re-applied after every
// edit. A successful edit is written into a running sandbox right away.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ClaudeView is what GET /api/sandboxes/{id}/claude returns and every action
// returns after saving.
type ClaudeView struct {
	Settings     map[string]any `json:"settings"`
	SettingsJSON string         `json:"settings_json"`
	Items        map[string]any `json:"items"`
	EnvVars      []ClaudeEnvVar `json:"env_vars"`
	ConfigDir    string         `json:"config_dir"`
	Path         string         `json:"path"`
	ManagedPath  string         `json:"managed_path"`
	Running      bool           `json:"running"`
	Message      string         `json:"message,omitempty"`
	// ConfigError is a non-fatal-but-blocking historical configuration error.
	// The GET endpoint still returns the raw JSON/env so the UI can repair it;
	// callers must not treat an empty ConfigDir/Path as the default directory.
	ConfigError string   `json:"config_error,omitempty"`
	Diagnostics []string `json:"diagnostics,omitempty"`
}

// ClaudeAction is the POST body of /api/sandboxes/{id}/claude.
type ClaudeAction struct {
	Action   string          `json:"action"`
	Path     string          `json:"path,omitempty"`
	Value    any             `json:"value,omitempty"`
	Settings map[string]any  `json:"settings,omitempty"`
	EnvVars  *[]ClaudeEnvVar `json:"env_vars,omitempty"`
}

const claudeSettingsPath = "/workspace/.claude/settings.json"

// ClaudeSettingsView reads a sandbox's settings.json.
func (s *Service) ClaudeSettingsView(id string) (ClaudeView, error) {
	sb, err := s.get(id)
	if err != nil {
		return ClaudeView{}, err
	}
	return claudeViewOf(sb, sb.Status == StatusRunning, ""), nil
}

func claudeViewOf(sb *Sandbox, running bool, message string) ClaudeView {
	view := ClaudeView{Settings: map[string]any{}, Items: map[string]any{}, Path: claudeSettingsPath, ManagedPath: "/etc/claude-code/managed-settings.json", Running: running, Message: message}
	cfg, err := sb.ClaudeConfig()
	if err != nil {
		view.SettingsJSON = sb.ClaudeConfigJSON
		view.ConfigError = "Claude 配置无法解析：" + err.Error()
		view.Diagnostics = []string{view.ConfigError}
		if message != "" {
			view.Message = message + "；" + view.ConfigError
		} else {
			view.Message = view.ConfigError
		}
		return view
	}
	view.SettingsJSON = cfg.SettingsJSON
	view.EnvVars = append([]ClaudeEnvVar{}, cfg.EnvVars...)
	if configDir, derr := cfg.ConfigDir(); derr == nil {
		view.ConfigDir = configDir
		if configDir != claudeDefaultConfigDir {
			view.Path = configDir + "/settings.json"
		}
	} else {
		view.ConfigDir = ""
		view.Path = ""
	}
	text, err := cfg.SettingsText()
	if err == nil {
		view.SettingsJSON = text
		root := map[string]any{}
		if json.Unmarshal([]byte(text), &root) == nil {
			view.Settings = root
			view.Items = flattenSettings(root)
		}
	}
	diagnostics := cfg.Diagnostics()
	if len(diagnostics) > 0 {
		view.Diagnostics = diagnostics
		view.ConfigError = strings.Join(diagnostics, "；")
		if message != "" {
			view.Message = message + "；" + view.ConfigError
		} else {
			view.Message = view.ConfigError
		}
	}
	return view
}

// ClaudeAction applies one edit to the settings document:
//
//	set    write Value at Path (dotted leaf)
//	delete remove Path (per-item 重置)
//	save   replace the whole document with Settings (raw JSON editor)
//	reset  restore the default document, or delete Path when Path is given
func (s *Service) ClaudeAction(id string, act ClaudeAction) (ClaudeView, error) {
	sb, err := s.get(id)
	if err != nil {
		return ClaudeView{}, err
	}
	cfg, err := sb.ClaudeConfig()
	if err != nil {
		return ClaudeView{}, err
	}
	root := map[string]any{}
	base := strings.TrimSpace(cfg.SettingsJSON)
	if base != "" {
		if err := json.Unmarshal([]byte(base), &root); err != nil {
			return ClaudeView{}, fmt.Errorf("%w: settings.json 不是合法 JSON：%v", ErrInvalid, err)
		}
	}
	action := strings.ToLower(strings.TrimSpace(act.Action))
	path := strings.TrimSpace(act.Path)
	message := ""
	if action == "env_vars" {
		if act.EnvVars == nil {
			return ClaudeView{}, fmt.Errorf("%w: 缺少 env_vars 列表", ErrInvalid)
		}
		cfg.EnvVars = append([]ClaudeEnvVar{}, (*act.EnvVars)...)
		envs, verr := cfg.ValidatedEnvVars()
		if verr != nil {
			return ClaudeView{}, verr
		}
		cfg.EnvVars = envs
		sb.SetClaudeConfig(cfg)
		if err := s.Store.SaveSandbox(sb); err != nil {
			return ClaudeView{}, err
		}
		running := sb.Status == StatusRunning
		message = fmt.Sprintf("已保存 %d 个沙箱环境变量", len(envs))
		if running {
			if werr := s.applyClaudeSettingsLive(sb, true, nil); werr != nil {
				message += "（已保存；写入运行中的沙箱失败，下次启动生效：" + werr.Error() + "）"
			} else {
				message += "，已写入沙箱"
			}
		} else {
			message += "，下次启动沙箱时写入"
		}
		return claudeViewOf(sb, running, message), nil
	}
	switch action {
	case "set":
		if path == "" || strings.Contains(path, "..") {
			return ClaudeView{}, fmt.Errorf("%w: 缺少设置项路径", ErrInvalid)
		}
		value, verr := claudeItemValue(path, act.Value)
		if verr != nil {
			return ClaudeView{}, verr
		}
		setPathValue(root, strings.Split(path, "."), value)
		message = "已保存 " + path
	case "delete", "reset":
		if path != "" {
			if isProtectedClaudePath(path) {
				return ClaudeView{}, fmt.Errorf("%w: %s 禁止写入 settings.json", ErrInvalid, path)
			}
			if fv, forcedPinned := forcedClaudeEnv(path); forcedPinned {
				return ClaudeView{}, fmt.Errorf("%w: %s 受保护，固定值为 %q，不能重置", ErrInvalid, path, fv)
			}
			if err := validateClaudePathValue(path, ""); err != nil {
				return ClaudeView{}, err
			}
			deletePathValue(root, strings.Split(path, "."))
			message = "已重置 " + path
		} else if action == "reset" {
			root = map[string]any{}
			if data, merr := json.Marshal(DefaultClaudeSettings()); merr == nil {
				_ = json.Unmarshal(data, &root)
			}
			message = "已恢复默认设置"
		} else {
			return ClaudeView{}, fmt.Errorf("%w: 缺少设置项路径", ErrInvalid)
		}
	case "save":
		if act.Settings == nil {
			// Allow the raw editor to send an empty object as {}.
			if act.Value != nil {
				if m, ok := act.Value.(map[string]any); ok {
					act.Settings = m
				}
			}
		}
		if act.Settings == nil {
			return ClaudeView{}, fmt.Errorf("%w: 缺少 settings 对象", ErrInvalid)
		}
		for key, value := range flattenSettings(act.Settings) {
			if err := validateClaudePathValue(key, value); err != nil {
				return ClaudeView{}, err
			}
			if err := validateRawShape(key, value); err != nil {
				return ClaudeView{}, err
			}
		}
		root = deepCopyMap(act.Settings)
		message = "已保存 settings.json"
	default:
		return ClaudeView{}, fmt.Errorf("%w: 未知操作 %q", ErrInvalid, action)
	}

	EnforceClaudePolicy(root)
	if err := validateClaudePolicy(root); err != nil {
		return ClaudeView{}, err
	}
	text, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return ClaudeView{}, err
	}
	cfg.SettingsJSON = string(text)
	cfg.Items = nil
	sb.SetClaudeConfig(cfg)
	if err := s.Store.SaveSandbox(sb); err != nil {
		return ClaudeView{}, err
	}
	running := sb.Status == StatusRunning
	if running {
		if werr := s.applyClaudeSettingsLive(sb, true, nil); werr != nil {
			message += "（已保存；写入运行中的沙箱失败，下次启动生效：" + werr.Error() + "）"
		} else {
			message += "，已写入沙箱"
		}
	} else {
		message += "，下次启动沙箱时写入"
	}
	return claudeViewOf(sb, running, message), nil
}

// validateRawShape makes sure a raw JSON save does not smuggle a non-string
// into a list setting or a non-string into env.
func validateRawShape(key string, value any) error {
	if name, ok := strings.CutPrefix(key, "env."); ok && !strings.Contains(name, ".") {
		switch value.(type) {
		case string, bool, float64, nil:
			return nil
		default:
			return fmt.Errorf("%w: env.%s 的值必须是字符串", ErrInvalid, name)
		}
	}
	return nil
}

func deepCopyMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	data, err := json.Marshal(in)
	if err != nil {
		return map[string]any{}
	}
	out := map[string]any{}
	_ = json.Unmarshal(data, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

var errClaudeMissing = errors.New("sbx: claude settings backend unavailable")
