package sbx

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

//go:embed all:extensions
var extensions embed.FS

// Engine is a fingerprint browser engine installed under browser-engines.
type Engine struct {
	Name         string // fingerprint-chromium
	Version      string // 148.0.7778.215
	Brand        string // Chrome
	BrandVersion string // 148
	Source       string // adryfish/fingerprint-chromium
	Exe          string // chrome.exe
}

// FindEngine locates the newest installed fingerprint-chromium engine.
func FindEngine(p Paths) (*Engine, error) {
	all, err := ListEngines(p)
	if err != nil || len(all) == 0 {
		return nil, errors.New("Lee Sandbox 未找到独立 Chromium，请在环境设置中安装浏览器内核")
	}
	return engineFromInventory(all, "fingerprint-chromium", "")
}

// IsIndependentBrowser applies the workbench's launcher checks to explicit
// Windows browser paths supplied by other Lee entry points.
func IsIndependentBrowser(path string) bool { return browserBinary(path) != "" }

// Refuse external launchers. Do not substitute or invoke their private engines.
func browserBinary(path string) string {
	if runtime.GOOS == "darwin" {
		return macBrowserPath(path)
	}
	if !strings.EqualFold(filepath.Base(path), "chrome.exe") || !independentBrowserPath(path) {
		return ""
	}
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() {
		return ""
	}
	// Some legacy imports contained only the launcher binary. Check the known
	// local build, even when its companion files have been separated.
	if fi.Size() == 51504640 {
		sum, _, e := hashFile(path)
		if e != nil || strings.EqualFold(sum, "B10D7FB36D1914BA147F3CB226F73673C96E13D8E35A704B17D247A513039D32") {
			return ""
		}
	}
	for _, marker := range []string{"chrome.exe.codesandbox-launcher.json", "code-sandbox-startup-health.json", "chrome.engine.exe"} {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(path), marker)); !os.IsNotExist(err) {
			return ""
		}
	}
	// Chromium's native Windows image is never a Go executable. Reject even
	// an unrecognized, standalone copy of a Go launcher with no sidecar files.
	if _, err := buildinfo.ReadFile(path); err == nil {
		return ""
	}
	return path
}

func findFile(dir, name string) string {
	var hit string
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if hit == "" && err == nil && !d.IsDir() && strings.EqualFold(d.Name(), name) && (!strings.EqualFold(name, "chrome.exe") || browserBinary(path) != "") {
			hit = path
		}
		return nil
	})
	return hit
}

// extensionStampFile records which build of the embedded extensions was last
// copied into a sandbox's browser directory.
const extensionStampFile = ".extensions.sha256"

// InstallExtensions copies the two sandbox extensions into the browser
// directory of a sandbox: the fingerprint guard and the Claude session login.
func InstallExtensions(dir string) error {
	return installBrowserExtensions(dir, nil)
}

// A running browser still has the previous build's scripts in memory.
// Do not overwrite its profile or reload any of its pages.
func browserExtensionsCurrent(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, extensionStampFile))
	if err != nil {
		return false
	}
	sum, err := processBrowserExtensions("")
	return err == nil && strings.TrimSpace(string(raw)) == sum
}

// An empty destination computes the same stamp without writing to the profile.
func processBrowserExtensions(dir string) (string, error) {
	stamp := sha256.New()
	for _, name := range []string{"fingerprint-guard-extension", "claude-session-login-extension"} {
		root := "extensions/" + name
		err := fs.WalkDir(extensions, root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			target := filepath.Join(dir, strings.TrimPrefix(filepath.FromSlash(path), "extensions"+string(filepath.Separator)))
			if d.IsDir() {
				if dir == "" {
					return nil
				}
				return os.MkdirAll(target, 0o755)
			}
			data, err := extensions.ReadFile(path)
			if err != nil {
				return err
			}
			stamp.Write([]byte(path))
			stamp.Write(data)
			if dir == "" {
				return nil
			}
			if d.Name() == "manifest.json" {
				data, err = versionExtensionWorker(root, filepath.Dir(target), data)
				if err != nil {
					return err
				}
			}
			return os.WriteFile(target, data, 0o644)
		})
		if err != nil {
			return "", err
		}
	}
	// 指纹防护扩展的 manifest 里声明了三个尺寸的图标，缺一个整条扩展都加载不了
	// （Chrome 会直接弹「Could not load icon 'icon-16.png'」并跳过扩展），
	// 所以图标不靠素材文件，装的时候按尺寸现画。
	if dir != "" {
		if err := WriteGuardIcons(dir); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%x", stamp.Sum(nil)), nil
}

// Change just the extension's worker URL when its embedded script changes.
// The profile's Service Worker directory also holds unrelated site data.
func versionExtensionWorker(root, target string, data []byte) ([]byte, error) {
	var manifest map[string]any
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	background, _ := manifest["background"].(map[string]any)
	script, _ := background["service_worker"].(string)
	if script == "" || filepath.Base(script) != script {
		return nil, errors.New("浏览器扩展后台脚本配置无效")
	}
	body, err := extensions.ReadFile(root + "/" + script)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	name := fmt.Sprintf("lee-worker-%x.js", sum[:12])
	if err := os.WriteFile(filepath.Join(target, name), body, 0644); err != nil {
		return nil, err
	}
	background["service_worker"] = name
	return json.MarshalIndent(manifest, "", "  ")
}

// guardIconSizes 是 manifest 的 action 里声明的图标文件与尺寸。
var guardIconSizes = []struct {
	name string
	size int
}{
	{"icon-16.png", 16},
	{"icon-32.png", 32},
	{"sandbox-browser.png", 128},
}

// WriteGuardIcons 在扩展目录下按 manifest 的声明补齐图标。
func WriteGuardIcons(dir string) error {
	root := filepath.Join(dir, "fingerprint-guard-extension")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	for _, icon := range guardIconSizes {
		f, err := os.Create(filepath.Join(root, icon.name))
		if err != nil {
			return err
		}
		if err := drawGuardIcon(f, icon.size); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}

// drawGuardIcon 画一枚圆角方块加白锁的图标。
func drawGuardIcon(w io.Writer, size int) error {
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	bg := color.RGBA{0x2b, 0x5c, 0xd6, 0xff}
	white := color.RGBA{0xff, 0xff, 0xff, 0xff}
	s := float64(size)
	r := s / 6
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if insideRounded(float64(x)+0.5, float64(y)+0.5, s, r) {
				img.Set(x, y, bg)
			}
		}
	}
	// 锁梁：上半圆环
	cx, cy := s/2, s*0.47
	outer, inner := s*0.17, s*0.11
	for y := 0; y < size/2; y++ {
		for x := 0; x < size; x++ {
			dx, dy := float64(x)+0.5-cx, float64(y)+0.5-cy
			d := math.Hypot(dx, dy)
			if dy <= 0 && outer >= d && d >= inner {
				img.Set(x, y, white)
			}
		}
	}
	// 锁体
	for y := int(s * 0.45); y < int(s*0.78); y++ {
		for x := int(s * 0.32); x < int(s*0.68); x++ {
			img.Set(x, y, white)
		}
	}
	return png.Encode(w, img)
}

// insideRounded 判断点是否落在圆角方块内。
func insideRounded(x, y, size, r float64) bool {
	switch {
	case x < r && y < r:
		return math.Hypot(r-x, r-y) <= r
	case x > size-r && y < r:
		return math.Hypot(x-(size-r), r-y) <= r
	case x < r && y > size-r:
		return math.Hypot(r-x, y-(size-r)) <= r
	case x > size-r && y > size-r:
		return math.Hypot(x-(size-r), y-(size-r)) <= r
	}
	return true
}

// fingerprintProfile is the "profile" object of fingerprint.json. It is the
// identity the browser presents: engine, egress, identity, device, network,
// permissions and the fingerprint surfaces.
type fingerprintProfile struct {
	SchemaVersion       int                `json:"schema_version"`
	Enabled             bool               `json:"enabled"`
	ProfileID           string             `json:"profile_id"`
	Engine              engineInfo         `json:"engine"`
	Egress              egressInfo         `json:"egress"`
	Identity            identityInfo       `json:"identity"`
	Device              deviceInfo         `json:"device"`
	Network             networkInfo        `json:"network"`
	Permissions         map[string]string  `json:"permissions"`
	Geolocation         geolocationInfo    `json:"geolocation"`
	FingerprintSurfaces map[string]string  `json:"fingerprint_surfaces"`
	Storage             storageInfo        `json:"storage"`
	Directories         directoriesInfo    `json:"directories"`
	UploadSanitization  uploadSanitization `json:"upload_sanitization"`
	UpdatedAt           string             `json:"updated_at"`
}

type engineInfo struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Brand           string `json:"brand"`
	BrandVersion    string `json:"brand_version"`
	Source          string `json:"source"`
	UserAgentPolicy string `json:"user_agent_policy"`
	TLSPolicy       string `json:"tls_policy"`
}

type egressInfo struct {
	ProxyConfigHash   string `json:"proxy_config_hash"`
	Country           string `json:"country"`
	CountryCode       string `json:"country_code"`
	Region            string `json:"region"`
	City              string `json:"city"`
	Timezone          string `json:"timezone"`
	RecommendedLocale string `json:"recommended_locale"`
	ASN               string `json:"asn"`
	Organization      string `json:"organization"`
	CheckedAt         string `json:"checked_at"`
}

type identityInfo struct {
	Platform        string   `json:"platform"`
	Locale          string   `json:"locale"`
	Language        string   `json:"language"`
	Languages       []string `json:"languages"`
	AcceptLanguages string   `json:"accept_languages"`
	Timezone        string   `json:"timezone"`
	FingerprintSeed string   `json:"fingerprint_seed"`
}

type deviceInfo struct {
	HardwareConcurrency int     `json:"hardware_concurrency"`
	DeviceMemoryGB      float64 `json:"device_memory_gb"`
	ScreenWidth         int     `json:"screen_width"`
	ScreenHeight        int     `json:"screen_height"`
	ViewportWidth       int     `json:"viewport_width"`
	ViewportHeight      int     `json:"viewport_height"`
	AvailWidth          int     `json:"avail_width"`
	AvailHeight         int     `json:"avail_height"`
	OuterWidth          int     `json:"outer_width"`
	OuterHeight         int     `json:"outer_height"`
	DeviceScaleFactor   float64 `json:"device_scale_factor"`
	ColorDepth          int     `json:"color_depth"`
	PixelDepth          int     `json:"pixel_depth"`
	TouchSupport        bool    `json:"touch_support"`
	GPUVendor           string  `json:"gpu_vendor"`
	GPURenderer         string  `json:"gpu_renderer"`
	PlatformVersion     string  `json:"platform_version"`
}

type networkInfo struct {
	ProxyMode              string `json:"proxy_mode"`
	ProxyURL               string `json:"proxy_url"`
	DisableWebRTCNonProxy  bool   `json:"disable_webrtc_non_proxy"`
	DisableQUIC            bool   `json:"disable_quic"`
	DisableLocalNetworkAPI bool   `json:"disable_local_network_api"`
	DNSPolicy              string `json:"dns_policy"`
	DoHMode                string `json:"doh_mode"`
	HostResolverRules      string `json:"host_resolver_rules"`
	// BrowserBypassList 是实际传给 Chromium --proxy-bypass-list 的显式列表。
	// R7-P2-04：不使用 <local> 隐式放通全部私网/LAN；<-loopback> 显式关闭
	// Chromium 对 loopback 的隐式代理绕过（loopback 目标经核心私网直连规则回流）。
	BrowserBypassList string `json:"browser_bypass_list,omitempty"`
}

type geolocationInfo struct {
	Mode      string `json:"mode"`
	AccuracyM int    `json:"accuracy_m"`
}

type storageInfo struct {
	ResetOnEgressChange bool   `json:"reset_on_egress_change"`
	ProfileDirectory    string `json:"profile_directory"`
	PromptForDownload   bool   `json:"prompt_for_download"`
	CookiesPolicy       string `json:"cookies_policy"`
}

type directoriesInfo struct {
	ProfileDir       string `json:"profile_dir"`
	DownloadDir      string `json:"download_dir"`
	UploadStagingDir string `json:"upload_staging_dir"`
}

type uploadSanitization struct {
	Enabled             bool     `json:"enabled"`
	StripImageEXIF      bool     `json:"strip_image_exif"`
	StripPDFMetadata    bool     `json:"strip_pdf_metadata"`
	StripOfficeMetadata bool     `json:"strip_office_metadata"`
	NormalizeFilenames  bool     `json:"normalize_filenames"`
	BlockedExtensions   []string `json:"blocked_extensions"`
	AllowedStagingOnly  bool     `json:"allowed_staging_only"`
}

// fingerprintFile is the shape of fingerprint.json.
type fingerprintFile struct {
	AcceptLanguages          string             `json:"accept_languages"`
	Args                     []string           `json:"args"`
	BrowserPath              string             `json:"browser_path"`
	DownloadsDir             string             `json:"downloads_dir"`
	ExtensionDir             string             `json:"extension_dir"`
	FingerprintPlatform      string             `json:"fingerprint_platform"`
	FingerprintSeed          string             `json:"fingerprint_seed"`
	Language                 string             `json:"language"`
	Locale                   string             `json:"locale"`
	Profile                  fingerprintProfile `json:"profile"`
	ProfileDir               string             `json:"profile_dir"`
	Proxy                    string             `json:"proxy"`
	SessionLoginExtensionDir string             `json:"session_login_extension_dir"`
	Timezone                 string             `json:"timezone"`
	UpdatedAt                string             `json:"updated_at"`
	UploadStagingDir         string             `json:"upload_staging_dir"`
	WebRTCPolicy             string             `json:"webrtc_policy"`
}

// LaunchURLs are the pages a sandbox's browser opens with. They show the egress
// address, so the user sees at once which exit the sandbox has.
var LaunchURLs = []string{"https://ip.me/", "https://ipcheck.ing/"}

// Window size of the sandbox browser, as Code Sandbox opens it.
const (
	windowWidth  = 1321
	windowHeight = 880
)

// buildFingerprintArgs builds the launch arguments for an isolated profile.
func buildFingerprintArgs(dir, profileDir string, _ int, proxyURL, seed string, engine *Engine, lang, accept, timezone string) []string {
	guard := filepath.Join(dir, "fingerprint-guard-extension")
	login := filepath.Join(dir, "claude-session-login-extension")
	device := fingerprintDeviceForSeed(seed)
	args := []string{
		"--fingerprint=" + seed,
		"--fingerprint-platform=windows",
		"--fingerprint-platform-version=" + device.PlatformVersion,
		"--fingerprint-brand=" + engine.Brand,
		"--fingerprint-brand-version=" + engine.BrandVersion,
		"--fingerprint-hardware-concurrency=" + strconv.Itoa(device.HardwareConcurrency),
		fmt.Sprintf("--fingerprint-device-memory=%g", device.DeviceMemoryGB),
		"--fingerprint-screen-width=" + strconv.Itoa(device.ScreenWidth),
		"--fingerprint-screen-height=" + strconv.Itoa(device.ScreenHeight),
		"--fingerprint-gpu-vendor=" + device.GPUVendor,
		"--fingerprint-gpu-renderer=" + device.GPURenderer,
	}
	// Let macOS choose the backing scale of each native screen. On Apple
	// Silicon a forced 1.25 scale produced a maximized window with no
	// visible surface. The stored profile and window size remain intact.
	if !limaARMGuest {
		args = append(args, "--force-device-scale-factor="+strconv.FormatFloat(device.DeviceScaleFactor, 'f', -1, 64))
	}
	args = append(args,
		"--user-data-dir="+profileDir,
		"--profile-directory=Default",
		"--new-window",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-mode",
		"--hide-crash-restore-bubble",
		"--disable-background-networking",
		"--disable-sync",
		"--metrics-recording-only",
		"--disable-component-update",
		"--install-autogenerated-theme=22,163,74",
		"--disable-extensions-except="+guard+","+login,
		"--load-extension="+guard+","+login,
		fmt.Sprintf("--window-size=%d,%d", device.OuterWidth, device.OuterHeight),
		"--proxy-server="+proxyURL,
		// R7-P2-04：显式 bypass 列表。不用 <local> 隐式放通全部私网/LAN；
		// <-loopback> 关闭 Chromium 对 loopback 的默认绕过，本地回环目标由核心
		// 私网直连规则处理。需要额外本地例外时在此显式追加并同步 fingerprint.json。
		"--proxy-bypass-list="+browserProxyBypassList,
		"--remote-debugging-pipe",
		"--disable-non-proxied-udp",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--disable-quic",
		"--disable-features=DirectSockets",
	)
	args = appendBrowserLocaleArgs(args, lang, accept, timezone)
	return append(args, LaunchURLs...)
}

// browserLanguage maps a guest locale such as en_US.UTF-8 to the language tag
// and Accept-Language the browser presents.
func browserLanguage(locale string) (lang, accept string) {
	lang = LocaleToLangTag(locale)
	base, _, regional := strings.Cut(lang, "-")
	if !regional {
		return lang, lang
	}
	return lang, lang + "," + base
}

// WriteFingerprint renders fingerprint.json for a sandbox and returns the
// browser command line it describes.
func WriteFingerprint(p Paths, sb *Sandbox, ports Ports, engine *Engine, egress *Egress) (args []string, err error) {
	// Rotation can run against a stopped sandbox. Its saved port may have
	// been reassigned. Leave the indicator neutral until a verified launch.
	return writeFingerprintWithGuard(p, sb, ports, engine, egress, nil)
}

func writeFingerprintWithGuard(p Paths, sb *Sandbox, ports Ports, engine *Engine, egress *Egress, measure func(guardRefresh), kernel ...string) (args []string, err error) {
	dir := p.BrowserDir(sb.ID)
	for _, d := range []string{dir, filepath.Join(dir, "fingerprint-profile"), filepath.Join(dir, "Downloads"), filepath.Join(dir, "Uploads"), filepath.Join(dir, "bypass")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	profileDir := browserProfileDir(p, sb.ID)
	want := expectedBrowserLaunch(sb, profileDir, ports)
	lang, accept, proxyURL := want.Lang, want.AcceptLang, want.ProxyURL
	downloadsDir := filepath.Join(dir, "Downloads")
	seed := want.Seed
	if seed == "" {
		seed = newFingerprintSeed()
	}
	device := fingerprintDeviceForSeed(seed)
	// Install the actual per-sandbox config in the same batch as the scripts.
	// A failed install must not reset the profile or its last guard baseline.
	cfg := guardRuntimeConfigFor(seed, sb.Locale, sb.Timezone, device)
	if err := installBrowserExtensions(dir, &cfg); err != nil {
		return nil, err
	}
	guard, err := beginGuardRefresh(p, sb, ports.BrowserSocks)
	if err != nil {
		return nil, err
	}
	if err := prepareBrowserPreferences(profileDir, downloadsDir, accept, true); err != nil {
		return nil, err
	}
	sb.FingerprintSeed = seed
	var hash string
	if egress != nil {
		sum := sha256.Sum256([]byte(egress.ProxyConfigJSON))
		hash = fmt.Sprintf("%x", sum)
	}
	ts := now()
	proxyMode, dnsPolicy := "sandbox-socks5", "proxy"
	if len(kernel) == 1 && (kernel[0] == KernelClash || kernel[0] == KernelSingbox) {
		proxyMode, dnsPolicy = "sandbox-"+kernel[0], kernel[0]
	}
	fp := fingerprintFile{
		AcceptLanguages:          accept,
		BrowserPath:              engine.Exe,
		DownloadsDir:             downloadsDir,
		ExtensionDir:             filepath.Join(dir, "fingerprint-guard-extension"),
		FingerprintPlatform:      "windows",
		FingerprintSeed:          seed,
		Language:                 lang,
		Locale:                   sb.Locale,
		ProfileDir:               profileDir,
		Proxy:                    proxyURL,
		SessionLoginExtensionDir: filepath.Join(dir, "claude-session-login-extension"),
		Timezone:                 sb.Timezone,
		UpdatedAt:                ts,
		UploadStagingDir:         filepath.Join(dir, "Uploads"),
		WebRTCPolicy:             "disable_non_proxied_udp",
	}
	fp.Args = buildFingerprintArgs(dir, profileDir, ports.Debug, proxyURL, seed, engine, lang, accept, want.Timezone)
	fp.Profile = fingerprintProfile{
		SchemaVersion:       1,
		Enabled:             true,
		ProfileID:           "brp-" + strings.TrimPrefix(sb.ID, "sbx_"),
		Engine:              engineInfo{engine.Name, engine.Version, engine.Brand, engine.BrandVersion, engine.Source, "engine-consistent", "chromium-engine-consistent"},
		Egress:              egressInfo{ProxyConfigHash: hash, Timezone: sb.Timezone, RecommendedLocale: sb.Locale, CheckedAt: ts},
		Identity:            identityInfo{"windows", sb.Locale, lang, strings.Split(accept, ","), accept, sb.Timezone, seed},
		Device:              deviceInfo{device.HardwareConcurrency, device.DeviceMemoryGB, device.ScreenWidth, device.ScreenHeight, device.ViewportWidth, device.ViewportHeight, device.AvailWidth, device.AvailHeight, device.OuterWidth, device.OuterHeight, device.DeviceScaleFactor, device.ColorDepth, device.PixelDepth, device.TouchSupport, device.GPUVendor, device.GPURenderer, device.PlatformVersion},
		Network:             networkInfo{proxyMode, proxyURL, true, true, true, dnsPolicy, "off", "", browserProxyBypassList},
		Permissions:         map[string]string{"geolocation": "deny", "notifications": "ask", "camera": "ask", "microphone": "ask", "midi": "ask", "clipboard": "ask", "usb": "ask", "serial": "ask", "bluetooth": "ask", "sensors": "ask"},
		Geolocation:         geolocationInfo{"coarse-egress-city", 25000},
		FingerprintSurfaces: map[string]string{"canvas": "seeded", "audio": "seeded", "webgl": "seeded", "webgpu": "disabled", "fonts": "seeded-no-cjk-enumeration", "client_rects": "seeded", "plugins": "fixed", "media_devices": "permission-gated"},
		Storage:             storageInfo{true, "fingerprint-profile", false, "profile-isolated"},
		Directories:         directoriesInfo{profileDir, downloadsDir, filepath.Join(dir, "Uploads")},
		// Upload sanitization is not enforced by the current launcher yet; do
		// not advertise it as active in the profile record.
		UploadSanitization: uploadSanitization{false, false, false, false, false, []string{".lnk", ".url", ".webloc"}, false},
		UpdatedAt:          ts,
	}
	data, _ := json.MarshalIndent(fp, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "fingerprint.json"), append(data, '\n'), 0o600); err != nil {
		return nil, err
	}
	// The state database keeps the profile object, not the launch record.
	sb.BrowserProfileJSON = jsonText(fp.Profile)
	if measure != nil {
		measure(guard)
	}
	return fp.Args, nil
}

// Browser is a running sandbox browser.
type Browser struct {
	cmd     *exec.Cmd
	Ports   Ports
	control *browserControl
}

// LaunchBrowser starts the sandbox browser on a rendered command line. The
// browser's output goes to browser.log in workDir.
func LaunchBrowser(ctx context.Context, engine *Engine, args []string, ports Ports, workDir string) (*Browser, error) {
	return launchBrowserObserved(ctx, engine, args, ports, workDir, nil)
}

func launchBrowserObserved(ctx context.Context, engine *Engine, args []string, ports Ports, workDir string, reports chan<- browserPageEvent) (*Browser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkBrowserLaunchEngine(engine); err != nil {
		return nil, err
	}
	blank, request, err := prepareBrowserLaunch(args, ports, workDir)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd := exec.Command(engine.Exe, blank...)
	cmd.Dir = filepath.Dir(engine.Exe)
	// 这里绝不能隐藏窗口：hideWindow() 会把 Chromium 的顶层窗口变成 SW_HIDE，
	// 进程、私有连接、渲染全都正常，就是桌面上什么都看不到（踩过）。
	logf, err := os.OpenFile(filepath.Join(workDir, "browser.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		cmd.Stdout, cmd.Stderr = logf, logf
	}
	pipe, err := startBrowserPipe(cmd, workDir)
	if err != nil {
		if logf != nil {
			logf.Close()
		}
		return nil, fmt.Errorf("sbx: start browser: %w", err)
	}
	if logf != nil {
		logf.Close()
	}
	// The pid is kept beside the profile: OpenBrowser uses it to tell a
	// browser in the user's own session from one left running in another
	// session (see browserInOtherSession). The creation time is stored with it
	// so a reused PID is never mistaken for this browser.
	b := &Browser{cmd: cmd, Ports: ports}
	request.PID, request.Created, request.Exe = cmd.Process.Pid, processCreationMS(cmd.Process.Pid), engine.Exe
	b.control = bindBrowserControl(request, pipe)
	session := b.control.session
	stop := context.AfterFunc(ctx, session.close)
	defer stop()
	success := false
	defer func() {
		if !success {
			b.Stop()
		}
	}()
	if request.Created <= 0 {
		return nil, errors.New("无法确认新浏览器的启动时间，已取消启动")
	}
	if err := writeFileAtomic(filepath.Join(workDir, browserPIDFile), []byte(fmt.Sprintf("%d\n%d\n", request.PID, request.Created/1000)), 0600); err != nil {
		return nil, fmt.Errorf("sbx: record browser pid: %w", err)
	}
	if reports != nil && !isBrowserCheckSet(request.Pages) {
		return nil, errors.New("实测页面与预设站点不一致")
	}
	if err := request.verify(); err != nil {
		return nil, err
	}
	if err := session.applyInitial(); err != nil {
		return nil, fmt.Errorf("浏览器语言和时区初始化失败：%w", err)
	}
	if err := request.verify(); err != nil {
		return nil, err
	}
	if err := session.openObservedPages(request.Pages, reports); err != nil {
		return nil, err
	}
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	b.control.ready.Store(true)
	revealBrowserInstance(request)
	success = true
	return b, nil
}

// Stop ends the browser.
func (b *Browser) Stop() {
	if b != nil && b.cmd.Process != nil {
		b.cmd.Process.Kill()
		b.cmd.Wait()
		if b.control != nil {
			b.control.session.close()
		}
	}
}

// Ask the verified browser itself. Starting a second executable for forwarding
// can create an unmanaged browser if the original closes during the handoff.
func (s *Service) openBrowserNewWindow(ctx context.Context, sb *Sandbox, ports Ports, owner int, log func(string)) error {
	engine, err := s.selectedEngine(sb)
	if err != nil {
		return err
	}
	if err := checkBrowserLaunchEngine(engine); err != nil {
		return err
	}
	want := expectedBrowserLaunch(sb, browserProfileDir(s.Paths, sb.ID), ports)
	req := browserLocaleRequest{PID: owner, Created: processCreationMS(owner), Debug: ports.Debug, Exe: engine.Exe, Want: want}
	if err := req.openBlankWindow(ctx); err != nil {
		return err
	}
	if !browserLocaleReady(s.Paths.BrowserDir(sb.ID), owner, ports.Debug) {
		return errors.New("浏览器语言和时区服务已断开，请保存工作并关闭此沙箱的所有浏览器窗口后重开")
	}
	if log != nil {
		log("已在同一指纹配置下打开新窗口")
	}
	return nil
}

// browserAlreadyOpen reports whether a browser already listens on the
// sandbox's debugging port.
func browserAlreadyOpen(ports Ports) bool { return portsOpen(ports.Debug) }

// browserPIDFile is where LaunchBrowser records the pid of the sandbox's
// browser, inside the sandbox's browser directory.
const browserPIDFile = "browser.pid"

// browserRecord reads the pid and recorded creation time when the sandbox's
// browser was launched. Old pid files (single integer) yield created 0.
func browserRecord(workDir string) (int, int64) {
	data, err := os.ReadFile(filepath.Join(workDir, browserPIDFile))
	if err != nil {
		return 0, 0
	}
	lines := strings.Fields(strings.TrimSpace(string(data)))
	if len(lines) == 0 {
		return 0, 0
	}
	pid, err := strconv.Atoi(lines[0])
	if err != nil || pid <= 0 {
		return 0, 0
	}
	var created int64
	if len(lines) > 1 {
		if v, err := strconv.ParseInt(lines[1], 10, 64); err == nil && v > 0 {
			created = v
		}
	}
	return pid, created
}

// browserPID reads the pid recorded when the sandbox's browser was launched.
func browserPID(workDir string) int {
	pid, _ := browserRecord(workDir)
	return pid
}

// A browser in another Windows session must be closed there by its user.
func browserInOtherSession(workDir string, _ Ports, profileDir string) int {
	mine, ok := processSessionID(os.Getpid())
	if !ok {
		return 0
	}
	pid, created := browserRecord(workDir)
	if pid > 0 && processMatchesProfileAt(pid, profileDir, created) {
		if theirs, ok := processSessionID(pid); ok && theirs != mine {
			return pid
		}
	}
	return 0
}

// sessionHasNoDesktop reports whether this process runs in Windows session 0,
// the services session: a window created here is never visible to anyone.
func sessionHasNoDesktop() bool {
	sid, ok := processSessionID(os.Getpid())
	return ok && sid == 0
}
