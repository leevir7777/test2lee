package sbx

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Prefs are application-wide preferences (separate from per-sandbox settings).
type Prefs struct {
	// The HTTP handler sets this only for an explicit checkbox value.
	// Changing an unrelated setting must not repair or remove a startup entry.
	syncLaunchAtLogin bool
	CloseBehavior     string `json:"close_behavior"` // ask | tray | exit
	// Older builds saved this field without honoring it in the Go workbench.
	// Never apply a stale "exit" to live sessions on the first close.
	CloseChoiceConfirmed bool   `json:"close_choice_confirmed,omitempty"`
	LaunchAtLogin        bool   `json:"launch_at_login"`
	Language             string `json:"language"` // zh-CN | en-US
	Theme                string `json:"theme"`    // light | dark | auto
	DefaultTimezone      string `json:"default_timezone,omitempty"`
	DefaultLocale        string `json:"default_locale,omitempty"`
	DefaultEngineVersion string `json:"default_engine_version,omitempty"`
	ConfirmDestructive   bool   `json:"confirm_destructive"`
	UpdatedAt            string `json:"updated_at,omitempty"`
}

const prefsKey = "app_prefs"

// DefaultPrefs is the safe default profile.
func DefaultPrefs() Prefs {
	return Prefs{
		CloseBehavior:      "ask",
		Language:           "zh-CN",
		Theme:              "light",
		ConfirmDestructive: true,
		DefaultLocale:      DefaultLocale,
		DefaultTimezone:    DefaultTimezone,
	}
}

// Prefs returns the persisted application preferences.
func (s *Service) Prefs() Prefs {
	p := DefaultPrefs()
	// Recovery mode intentionally runs with Store == nil. GET /api/prefs stays
	// on the recovery whitelist so the UI can render, so return defaults rather
	// than dereferencing the missing business store.
	if s == nil || s.Store == nil {
		return p
	}
	if raw, err := s.Store.Setting(prefsKey); err == nil && raw != "" {
		var loaded Prefs
		if json.Unmarshal([]byte(raw), &loaded) == nil {
			if loaded.CloseChoiceConfirmed && (loaded.CloseBehavior == "tray" || loaded.CloseBehavior == "exit") {
				p.CloseBehavior = loaded.CloseBehavior
				p.CloseChoiceConfirmed = true
			}
			if loaded.Language != "" {
				p.Language = loaded.Language
			}
			if loaded.Theme != "" {
				p.Theme = loaded.Theme
			}
			p.LaunchAtLogin = loaded.LaunchAtLogin
			p.DefaultTimezone = loaded.DefaultTimezone
			p.DefaultLocale = loaded.DefaultLocale
			p.DefaultEngineVersion = loaded.DefaultEngineVersion
			if loaded.UpdatedAt != "" {
				p.UpdatedAt = loaded.UpdatedAt
				// ConfirmDestructive was explicitly persisted.
				p.ConfirmDestructive = loaded.ConfirmDestructive
			}
		}
	}
	if strings.TrimSpace(p.DefaultLocale) == "" {
		p.DefaultLocale = DefaultLocale
	} else if normalized, ok := normalizeLocale(p.DefaultLocale); ok {
		p.DefaultLocale = normalized
	}
	if strings.TrimSpace(p.DefaultTimezone) == "" {
		p.DefaultTimezone = DefaultTimezone
	} else if normalized, err := NormalizeTimezone(p.DefaultTimezone); err == nil {
		p.DefaultTimezone = normalized
	}
	return p
}

// PrefsView adds read-only path information to the preferences page.
type PrefsView struct {
	Prefs
	LocalRoot           string `json:"local_root"`
	RoamingRoot         string `json:"roaming_root"`
	Executable          string `json:"executable"`
	LaunchAtLogin       bool   `json:"launch_at_login_effective"`
	AutostartConfigured bool   `json:"launch_at_login_configured"`
	AutostartMismatch   bool   `json:"autostart_mismatch"`
	AutostartValue      string `json:"autostart_value,omitempty"`
	// CloseBehaviorSupported indicates native ask/tray/exit support.
	CloseBehaviorSupported bool     `json:"close_behavior_supported"`
	TraySupported          bool     `json:"tray_supported"`
	AutoStartEntry         string   `json:"autostart_entry,omitempty"`
	Languages              []string `json:"languages"`
}

// desktopSettingsFile 是给原生桌面壳（C# WinForms）同步读取的偏好镜像。
// 桌面壳在窗口关闭时无法方便地走带 token 的 HTTP，因此把关闭行为等少量
// 字段原子写到数据目录；读取失败时壳回退到“最小化到托盘”的旧行为。
const desktopSettingsFile = "desktop-settings.json"

type desktopSettingsMirror struct {
	CloseBehavior string `json:"close_behavior"`
	Language      string `json:"language"`
	Theme         string `json:"theme"`
	LaunchAtLogin bool   `json:"launch_at_login"`
	UpdatedAt     string `json:"updated_at"`
}

// writeDesktopSettingsMirror best-effort 原子写镜像；失败不影响主偏好保存。
// 同时写到 Local/Roaming，兼容桌面壳不同的配置根（C# Backend.Root 可能指向
// ~/.lee-sandbox，而 Go 状态库在 %APPDATA%\lee-sandbox）。
func (s *Service) writeDesktopSettingsMirror(p Prefs) {
	if s == nil {
		return
	}
	m := desktopSettingsMirror{
		CloseBehavior: p.CloseBehavior, Language: p.Language, Theme: p.Theme,
		LaunchAtLogin: p.LaunchAtLogin, UpdatedAt: now(),
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	for _, dir := range []string{s.Paths.Local, s.Paths.Roaming} {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
			continue
		}
		path := filepath.Join(dir, desktopSettingsFile)
		tmp := path + ".tmp"
		if wErr := os.WriteFile(tmp, b, 0o600); wErr != nil {
			continue
		}
		_ = os.Rename(tmp, path)
	}
}

// PrefsWithInfo returns preferences plus data location details. The effective
// autostart state is read back from the Windows registry (not just the saved
// checkbox), and a mismatch is reported so the UI can show a real error.
func (s *Service) PrefsWithInfo() PrefsView {
	p := s.Prefs()
	exe, _ := os.Executable()
	effective, regValue := readAutostartEffective()
	if s.Store != nil {
		s.writeDesktopSettingsMirror(p)
	}
	return PrefsView{
		Prefs:                  p,
		LocalRoot:              s.Paths.Local,
		RoamingRoot:            s.Paths.Roaming,
		Executable:             exe,
		LaunchAtLogin:          effective,
		AutostartConfigured:    p.LaunchAtLogin,
		AutostartMismatch:      p.LaunchAtLogin != effective || (!effective && regValue != ""),
		AutostartValue:         regValue,
		CloseBehaviorSupported: closeBehaviorConsumedByShell(),
		TraySupported:          runtime.GOOS == "windows",
		AutoStartEntry:         `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LeeSandbox`,
		Languages:              []string{"zh-CN", "en-US"},
	}
}

// closeBehaviorConsumedByShell reports whether the native desktop shell
// honors close_behavior. The Go window reads Prefs at the point of closing.
func closeBehaviorConsumedByShell() bool { return true }

// UpdatePrefs validates and persists application preferences and applies the
// launch-at-login setting on Windows.
func (s *Service) UpdatePrefs(p Prefs) (PrefsView, error) {
	// Fail closed before touching the registry or mirror files: preferences are
	// persisted in the state DB, which is intentionally unavailable in recovery.
	if s == nil || s.Store == nil {
		return PrefsView{}, ErrStateDBRecoveryRequired
	}
	if p.CloseBehavior == "" {
		p.CloseBehavior = "ask"
	}
	if p.Language == "" {
		p.Language = "zh-CN"
	}
	if p.Theme == "" {
		p.Theme = "light"
	}
	if p.Theme == "system" {
		p.Theme = "auto"
	}
	if p.CloseBehavior != "ask" && p.CloseBehavior != "tray" && p.CloseBehavior != "exit" {
		return PrefsView{}, fmt.Errorf("%w: 关闭行为无效（%s）", ErrInvalid, p.CloseBehavior)
	}
	p.CloseChoiceConfirmed = p.CloseBehavior != "ask"
	if p.Language != "zh-CN" && p.Language != "en-US" {
		return PrefsView{}, fmt.Errorf("%w: 界面语言无效（%s）", ErrInvalid, p.Language)
	}
	if p.Theme != "light" && p.Theme != "dark" && p.Theme != "auto" {
		return PrefsView{}, fmt.Errorf("%w: 主题无效（%s）", ErrInvalid, p.Theme)
	}
	if p.DefaultTimezone != "" {
		normalized, err := NormalizeTimezone(p.DefaultTimezone)
		if err != nil {
			return PrefsView{}, err
		}
		p.DefaultTimezone = normalized
	}
	if p.DefaultLocale != "" {
		normalized, ok := normalizeLocale(p.DefaultLocale)
		if !ok {
			return PrefsView{}, validateLocale(p.DefaultLocale)
		}
		p.DefaultLocale = normalized
	}
	p.UpdatedAt = now()
	// Only synchronize this application's existing per-user startup preference.
	// A matching entry (including disabled and absent) needs no write.
	var prior string
	var changed bool
	if runtime.GOOS == "windows" && (p.syncLaunchAtLogin || p.LaunchAtLogin != s.Prefs().LaunchAtLogin) {
		var err error
		prior, err = startupEntry.read()
		if err != nil {
			return PrefsView{}, fmt.Errorf("读取开机自启动失败：%w", err)
		}
		desired, err := startupCommand(p.LaunchAtLogin, effectiveExecutable())
		if err != nil {
			return PrefsView{}, err
		}
		if desired != prior {
			if err := setStartupEntry(desired); err != nil {
				return PrefsView{}, fmt.Errorf("设置开机自启动失败：%w", err)
			}
			changed = true
		}
	}
	b, _ := json.Marshal(p)
	if err := s.Store.SetSetting(prefsKey, string(b)); err != nil {
		if changed {
			if restoreErr := setStartupEntry(prior); restoreErr != nil {
				return PrefsView{}, fmt.Errorf("保存偏好失败 (%v)，无法还原开机启动项：%w", err, restoreErr)
			}
		}
		return PrefsView{}, err
	}
	s.writeDesktopSettingsMirror(p)
	op := s.BeginOp("prefs", "", "更新全局偏好")
	s.FinishOp(op, nil, fmt.Sprintf("关闭行为=%s 语言=%s 自启=%v", p.CloseBehavior, p.Language, p.LaunchAtLogin))
	return s.PrefsWithInfo(), nil
}

const autostartRunKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const autostartValueName = "LeeSandbox"

// Empty is the absent state. Preserve the raw REG_SZ for rollback, including
// quotes, spaces and non-ASCII paths. Tests inject in-memory operations.
type startupAccess struct {
	read  func() (string, error)
	write func(string) error
}

var startupEntry = startupAccess{readStartupEntry, writeStartupEntry}

// effectiveExecutable prefers the LeeSandbox.exe next to the running binary
// (the installer/updater layout), falling back to os.Executable.
func effectiveExecutable() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	candidate := filepath.Join(filepath.Dir(exe), "LeeSandbox.exe")
	if _, statErr := os.Stat(candidate); statErr == nil {
		return candidate
	}
	return exe
}

func startupCommand(enabled bool, exe string) (string, error) {
	if !enabled {
		return "", nil
	}
	if exe == "" {
		return "", fmt.Errorf("无法确定当前可执行文件路径")
	}
	return `"` + exe + `"`, nil
}

func setStartupEntry(raw string) error {
	if err := startupEntry.write(raw); err != nil {
		return err
	}
	got, err := startupEntry.read()
	if err != nil {
		return err
	}
	if got != raw {
		return fmt.Errorf("开机启动项更改后校验失败")
	}
	return nil
}

func readAutostartEffective() (bool, string) {
	if runtime.GOOS != "windows" {
		return false, ""
	}
	raw, err := startupEntry.read()
	if err != nil || raw == "" {
		return false, ""
	}
	exe := effectiveExecutable()
	return exe != "" && autostartValueMatches(raw, exe), strings.Trim(strings.TrimSpace(raw), `"`)
}

// autostartValueMatches compares a registry value (possibly quoted, with
// different case/whitespace) against the expected executable path.
func autostartValueMatches(raw, exe string) bool {
	norm := func(p string) string {
		return strings.ToLower(strings.Trim(strings.TrimSpace(p), `"`))
	}
	return norm(raw) == norm(exe)
}

// launchAtLoginEnabled reports the effective registry state. Kept for
// compatibility with existing callers/tests.
func launchAtLoginEnabled() bool {
	effective, _ := readAutostartEffective()
	return effective
}

func validateTimezoneName(t string) error {
	if len(t) > 64 {
		return fmt.Errorf("%w: 时区格式无效（%s）", ErrInvalid, t)
	}
	if _, err := NormalizeTimezone(t); err != nil {
		return err
	}
	return nil
}

func validateLocale(l string) error {
	if _, _, _, ok := localeParts(l); !ok {
		return fmt.Errorf("%w: 语言区域格式无效（%s）", ErrInvalid, l)
	}
	return nil
}
