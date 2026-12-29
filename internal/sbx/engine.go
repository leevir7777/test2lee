package sbx

// engine.go 是 Code Sandbox 0.4.22 的内核切换：数据目录下 browser-engines 里装了
// 哪些内核（fingerprint-chromium、cloakbrowser 的各版本），沙箱用哪一个记在设置里，
// 打开浏览器时按它渲染启动参数。代理内核（host sing-box）一并报出版本，工作台把
// 两者放在同一页显示。

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// EngineChoice 是一个可用的浏览器内核。
type EngineChoice struct {
	ID           string `json:"id"`
	Provider     string `json:"provider"`
	Version      string `json:"version"`
	Brand        string `json:"brand"`
	BrandVersion string `json:"brand_version"`
	Source       string `json:"source"`
	Exe          string `json:"exe"`
	Selected     bool   `json:"selected"`
}

// ProxyKernel 是宿主侧代理内核的版本信息。
type ProxyKernel struct {
	GuestRestart    bool   `json:"guest_restart,omitempty"`
	PreviousSchema  bool   `json:"previous_schema,omitempty"`
	LegacyAccessLog bool   `json:"legacy_access_log,omitempty"`
	State           string `json:"state"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	Path            string `json:"path"`
}

// EngineReport 是"内核"分页显示的内容。
type EngineReport struct {
	Transport      *ProxyKernel   `json:"transport,omitempty"`
	SelectionError string         `json:"selection_error,omitempty"`
	SandboxID      string         `json:"sandbox_id,omitempty"`
	Provider       string         `json:"provider"`
	Version        string         `json:"version"`
	Engines        []EngineChoice `json:"engines"`
	ProxyKernel    ProxyKernel    `json:"proxy_kernel"`
}

// engineSource 是两种内核的上游项目名，与 Code Sandbox 写进指纹档案的一致。
func engineSource(provider string) string {
	switch provider {
	case "cloakbrowser":
		return "CloakHQ/CloakBrowser"
	case "fingerprint-chromium":
		return "adryfish/fingerprint-chromium"
	}
	return provider
}

func installedEngineSource(provider, path string) string {
	dir := strings.ToLower(filepath.Base(filepath.Dir(path)))
	if provider == "fingerprint-chromium" && (dir == "lee-chromium" || strings.HasPrefix(dir, "ungoogled-chromium_")) {
		return "ungoogled-software/ungoogled-chromium-windows"
	}
	return engineSource(provider)
}

// Early development installations could link browser-engines to another
// application's cache. Check each parent before reading, installing or launching.
func independentBrowserPath(path string) bool {
	if runtime.GOOS != "windows" {
		return true
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	var dirs []string
	for dir := abs; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if linked, err := isReparsePoint(dirs[i]); err != nil || linked {
			return false
		}
	}
	return true
}

// ListEngines 列出数据目录里已安装的内核。目录形如
// browser-engines/<provider>/<version>/<包名>/chrome.exe，按找得到的 chrome.exe
// 反推各自的身份，新的版本在前。旧版本把包目录直接放在第一层时也能认。
func ListEngines(p Paths) ([]EngineChoice, error) {
	if runtime.GOOS == "darwin" {
		return installedMacBrowsers()
	}
	root := p.BrowserEnginesDir()
	if !independentBrowserPath(root) {
		return nil, fmt.Errorf("%w: 请使用 Lee Sandbox 独立的浏览器目录，不能链接其他软件的缓存", ErrInvalid)
	}
	if _, err := os.Stat(root); err != nil {
		return nil, fmt.Errorf("sbx: 浏览器引擎尚未安装：%s", root)
	}
	out := []EngineChoice{}
	seen := map[string]bool{}
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && !independentBrowserPath(path) {
			return fs.SkipDir
		}
		if d.IsDir() || !strings.EqualFold(d.Name(), "chrome.exe") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || seen[path] {
			return nil
		}
		seen[path] = true
		path = browserBinary(path)
		if path == "" {
			return nil
		}
		provider, version := engineIdentity(strings.Split(rel, string(filepath.Separator)))
		if provider == "" || !looksVersion(version) || strings.Contains(provider, ":") {
			return nil
		}
		major, _, _ := strings.Cut(version, ".")
		out = append(out, EngineChoice{
			ID: "engine:" + provider + ":" + version, Provider: provider, Version: version, Brand: "Chrome",
			BrandVersion: major, Source: installedEngineSource(provider, path), Exe: path,
		})
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		if out[i].Version == out[j].Version {
			return out[i].Exe < out[j].Exe
		}
		return laterEngineVersion(out[i].Version, out[j].Version)
	})
	return out, nil
}

// engineIdentity 从 chrome.exe 的相对路径里认出内核名和版本。版本是像 148.0.7778.215
// 的那一段；内核名优先取路径里的第一段，缺了就从包名前缀（ungoogled-chromium_148…）
// 里取。
func engineIdentity(parts []string) (provider, version string) {
	if len(parts) > 0 {
		parts = parts[:len(parts)-1] // 去掉 chrome.exe
	}
	var pkg string
	for _, part := range parts {
		switch {
		case looksVersion(part):
			if version == "" {
				version = part
			}
		case strings.Contains(part, "_"):
			pkg = part
		default:
			if provider == "" {
				provider = part
			}
		}
	}
	if pkg != "" && strings.Contains(pkg, "_"+version) {
		if prefix, _, ok := strings.Cut(pkg, "_"+version); ok && prefix != "" {
			pkg = prefix
		}
	}
	if pkg != "" {
		if prefix, _, ok := strings.Cut(pkg, "_"); ok && prefix != "" {
			pkg = prefix
		}
	}
	if provider == "" || looksVersion(provider) {
		provider = pkg
	}
	if provider == "" {
		provider = "chromium"
	}
	return provider, version
}

// looksVersion 判断一段目录名是不是版本号（148.0.7778.215），不是内核或包名。
func looksVersion(name string) bool {
	pieces := strings.Split(name, ".")
	if len(pieces) < 2 {
		return false
	}
	for _, s := range pieces {
		if _, err := strconv.ParseUint(s, 10, 32); err != nil {
			return false
		}
	}
	return true
}

func laterEngineVersion(a, b string) bool {
	left, right := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(left) && i < len(right); i++ {
		x, _ := strconv.ParseUint(left[i], 10, 32)
		y, _ := strconv.ParseUint(right[i], 10, 32)
		if x != y {
			return x > y
		}
	}
	if len(left) != len(right) {
		return len(left) > len(right)
	}
	return a > b
}

func browserVersionMatches(selected, actual string) bool {
	return looksVersion(selected) && (actual == selected || strings.HasPrefix(actual, selected+"."))
}

func checkBrowserLaunchEngine(engine *Engine) error {
	if engine == nil || browserBinary(engine.Exe) == "" {
		return fmt.Errorf("%w: Lee Sandbox 无法使用该浏览器启动器，请在环境设置中安装独立 Chromium 内核", ErrInvalid)
	}
	if (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && !browserVersionMatches(engine.Version, nativeBrowserVersion(engine.Exe)) {
		return fmt.Errorf("%w: 无法确认 Chromium 程序与所选版本一致，请重新安装该版本", ErrInvalid)
	}
	return nil
}

func engineFromInventory(all []EngineChoice, provider, version string) (*Engine, error) {
	for i, choice := range all {
		if runtime.GOOS == "darwin" && i == 0 && provider == "fingerprint-chromium" && version == "" {
			provider = choice.Provider
		}
		if choice.Provider != provider || (version != "" && choice.Version != version) {
			continue
		}
		for _, other := range all[i+1:] {
			if other.Provider == choice.Provider && other.Version == choice.Version && !sameBrowserProfilePath(other.Exe, choice.Exe) {
				return nil, fmt.Errorf("%w: 内核 %s %s 存在多个程序，无法确认应使用哪一个，请重新安装该版本", ErrInvalid, provider, choice.Version)
			}
		}
		if actual := nativeBrowserVersion(choice.Exe); actual != "" && !browserVersionMatches(choice.Version, actual) {
			return nil, fmt.Errorf("%w: 浏览器目录版本 %s 与实际内核版本 %s 不一致", ErrInvalid, choice.Version, actual)
		}
		return &Engine{Name: choice.Provider, Version: choice.Version, Brand: choice.Brand, BrandVersion: choice.BrandVersion, Source: choice.Source, Exe: choice.Exe}, nil
	}
	return nil, fmt.Errorf("%w: 找不到已选浏览器内核 %s %s，请重新选择可用版本", ErrInvalid, provider, version)
}

func engineInventoryLock(p Paths) (func() error, error) {
	return acquireFileLock(filepath.Join(p.PortsDir(), "browser-engine-inventory.lock"), "browser-engine", "", "")
}

func engineKey(sandboxID string) string { return "browser_engine:" + sandboxID }

// selectedEngine 是沙箱要用的内核：设置里选过就用它，否则用默认的最新
// fingerprint-chromium（与之前的行为一致）。
func (s *Service) selectedEngine(sb *Sandbox) (*Engine, error) {
	all, err := ListEngines(s.Paths)
	if err != nil {
		return nil, err
	}
	return s.resolveBrowserEngine(sb, all)
}

// A saved executable path may be stale after a move. Always resolve the
// selected provider and version against this installation's inventory.
func (s *Service) resolveBrowserEngine(sb *Sandbox, all []EngineChoice) (*Engine, error) {
	value, err := s.Store.Setting(engineKey(sb.ID))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(value) == "" {
		return engineFromInventory(all, "fingerprint-chromium", strings.TrimSpace(s.Prefs().DefaultEngineVersion))
	}
	var choice EngineChoice
	if json.Unmarshal([]byte(value), &choice) != nil || choice.Provider == "" || !looksVersion(choice.Version) {
		return nil, fmt.Errorf("%w: 内核记录无效，请重新选用浏览器版本", ErrInvalid)
	}
	return engineFromInventory(all, choice.Provider, choice.Version)
}

// Engines 报出一个沙箱可用的内核与它当前选用的内核。
func (s *Service) Engines(id string) (EngineReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return EngineReport{}, err
	}
	primary, transport := s.sandboxProxyKernels(sb)
	report := EngineReport{SandboxID: sb.ID, ProxyKernel: primary, Transport: transport}
	choices, err := ListEngines(s.Paths)
	if err != nil {
		return report, err
	}
	selected, selErr := s.resolveBrowserEngine(sb, choices)
	if selErr != nil {
		report.SelectionError = selErr.Error()
	}
	report.Engines = choices
	for i := range report.Engines {
		if selErr == nil && report.Engines[i].Exe == selected.Exe {
			report.Engines[i].Selected = true
			report.Provider, report.Version = report.Engines[i].Provider, report.Engines[i].Version
		}
	}
	return report, nil
}

// SelectEngine 让一个沙箱改用另一个内核。换内核要在下次打开浏览器时生效，指纹档案
// 会按新内核的 platform 字段重写。
func (s *Service) SelectEngine(id, provider, version string) (EngineReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return EngineReport{}, err
	}
	unlock, err := engineInventoryLock(s.Paths)
	if err != nil {
		return EngineReport{}, err
	}
	defer unlock()
	unlockProfile, err := acquireBrowserProfileLock(s.Paths.BrowserDir(sb.ID), "engine-select", "")
	if err != nil {
		return EngineReport{}, err
	}
	defer unlockProfile()
	st, err := s.BrowserStatusFor(sb.ID)
	if err != nil {
		return EngineReport{}, err
	}
	if err = browserMutationBlocked(st); err != nil {
		return EngineReport{}, err
	}
	choices, err := ListEngines(s.Paths)
	if err != nil {
		return EngineReport{}, err
	}
	if _, err := engineFromInventory(choices, provider, version); err != nil {
		return EngineReport{}, err
	}
	for _, choice := range choices {
		if choice.Provider != provider {
			continue
		}
		if version != "" && choice.Version != version {
			continue
		}
		data, _ := json.Marshal(choice)
		if err := s.Store.SetSetting(engineKey(sb.ID), string(data)); err != nil {
			return EngineReport{}, err
		}
		return s.Engines(sb.ID)
	}
	return EngineReport{}, fmt.Errorf("%w: 没有这个内核（%s %s）", ErrInvalid, provider, version)
}
