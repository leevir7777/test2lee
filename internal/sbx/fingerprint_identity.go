package sbx

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Device/GPU/screen settings are derived from the sandbox fingerprint seed.
// Code Sandbox 1.2.3 replaced the old fixed 12/8GB/1920x1080 profile with
// seed-derived values and passes them to the browser via fingerprint flags.
// Deriving here keeps fingerprint.json and the actual command line identical
// for every sandbox and makes two sandboxes look like different machines.

type gpuPreset struct {
	Vendor   string
	Renderer string
}

type fingerprintDevice struct {
	HardwareConcurrency int
	DeviceMemoryGB      float64
	ScreenWidth         int
	ScreenHeight        int
	ViewportWidth       int
	ViewportHeight      int
	AvailWidth          int
	AvailHeight         int
	OuterWidth          int
	OuterHeight         int
	DeviceScaleFactor   float64
	ColorDepth          int
	PixelDepth          int
	TouchSupport        bool
	GPUVendor           string
	GPURenderer         string
	PlatformVersion     string
}

var fingerprintConcurrencyPool = []int{4, 6, 8, 12, 16}
var fingerprintMemoryPool = []float64{4, 8, 16, 32}
var fingerprintScreenPool = [][2]int{
	{1920, 1080},
	{1920, 1200},
	{2048, 1152},
	{2560, 1440},
	{2560, 1600},
	{3440, 1440},
	{3840, 2160},
}
var fingerprintScalePool = []float64{1, 1.25, 1.5, 1.75, 2}
var fingerprintPlatformVersionPool = []string{"10.0.0", "14.0.0", "15.0.0"}
var fingerprintGPUPool = []gpuPreset{
	{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 580 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
}

func fingerprintDomainIndex(seed, domain string, n int) int {
	if n <= 0 {
		return 0
	}
	sum := sha256Sum([]byte("lee-sandbox-fingerprint-v1|" + domain + "|" + seed))
	return int(binary.BigEndian.Uint64(sum[:8]) % uint64(n))
}

// sha256Sum is a tiny wrapper so tests and callers do not need to import
// crypto/sha256 in every file that needs a stable domain index.
func sha256Sum(data []byte) [32]byte {
	return sha256.Sum256(data)
}

// fingerprintDeviceForSeed returns stable per-sandbox hardware. The seed is
// the only input: the same sandbox always reports the same device, and two
// sandboxes with different seeds should report different devices often enough
// to avoid a shared hardware fingerprint.
func fingerprintDeviceForSeed(seed string) fingerprintDevice {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		seed = "0"
	}
	screen := fingerprintScreenPool[fingerprintDomainIndex(seed, "screen", len(fingerprintScreenPool))]
	gpu := fingerprintGPUPool[fingerprintDomainIndex(seed, "gpu", len(fingerprintGPUPool))]
	d := fingerprintDevice{
		HardwareConcurrency: fingerprintConcurrencyPool[fingerprintDomainIndex(seed, "concurrency", len(fingerprintConcurrencyPool))],
		DeviceMemoryGB:      fingerprintMemoryPool[fingerprintDomainIndex(seed, "memory", len(fingerprintMemoryPool))],
		ScreenWidth:         screen[0],
		ScreenHeight:        screen[1],
		OuterWidth:          windowWidth,
		OuterHeight:         windowHeight,
		DeviceScaleFactor:   fingerprintScalePool[fingerprintDomainIndex(seed, "scale", len(fingerprintScalePool))],
		ColorDepth:          24,
		PixelDepth:          24,
		GPUVendor:           gpu.Vendor,
		GPURenderer:         gpu.Renderer,
		PlatformVersion:     fingerprintPlatformVersionPool[fingerprintDomainIndex(seed, "platform-version", len(fingerprintPlatformVersionPool))],
	}
	// Keep the fixed Code Sandbox window inside the selected screen.
	if d.OuterWidth > d.ScreenWidth-40 {
		d.OuterWidth = d.ScreenWidth - 40
	}
	if d.OuterHeight > d.ScreenHeight-80 {
		d.OuterHeight = d.ScreenHeight - 80
	}
	d.ViewportWidth = d.OuterWidth - 11
	d.ViewportHeight = d.OuterHeight - 94
	d.AvailWidth = d.ScreenWidth
	d.AvailHeight = d.ScreenHeight - 48
	if d.AvailHeight < d.OuterHeight {
		d.AvailHeight = d.OuterHeight
	}
	return d
}

// newFingerprintSeed returns a fresh non-zero 31-bit decimal seed. Code
// Sandbox's observed fingerprints are 31-bit decimal numbers; 0 would make
// --fingerprint= empty/zero, so it is excluded.
func newFingerprintSeed() string {
	for {
		v := uint64(randomUint32()) & 0x7FFFFFFF
		if v != 0 {
			return strconv.FormatUint(v, 10)
		}
	}
}

// uniqueFingerprintSeed avoids reusing a seed already stored by another
// sandbox. 31 bits make accidental collisions rare, but a managed rotation
// loop must never produce a duplicate when it can avoid it.
func (s *Service) uniqueFingerprintSeed(excludeID string) string {
	used := map[string]bool{}
	if s.Store != nil {
		if all, err := s.Store.ListSandboxes(); err == nil {
			for _, sb := range all {
				if sb == nil || sb.ID == excludeID {
					continue
				}
				if seed := strings.TrimSpace(sb.FingerprintSeed); seed != "" {
					used[seed] = true
				}
			}
		}
	}
	for i := 0; i < 64; i++ {
		seed := newFingerprintSeed()
		if !used[seed] {
			return seed
		}
	}
	return newFingerprintSeed()
}

// ensureFingerprintSeed repairs rows created before the seed column was
// populated and writes the repaired seed back to the store.
func (s *Service) ensureFingerprintSeed(sb *Sandbox) {
	if sb == nil || strings.TrimSpace(sb.FingerprintSeed) != "" {
		return
	}
	sb.FingerprintSeed = s.uniqueFingerprintSeed(sb.ID)
	if s.Store != nil {
		_ = s.Store.SaveSandbox(sb)
	}
}

// ensureBrowserDownloadPreferences writes Chromium's per-profile download
// directory before the browser starts. Without this Chromium uses the host's
// shared Downloads folder, leaking files between sandboxes and the desktop.
func ensureBrowserDownloadPreferences(profileDir, downloadsDir string) error {
	return ensureBrowserPreferences(profileDir, downloadsDir, "")
}

// Chromium keeps the selected languages across launches. Refresh both prefs
// before startup so a reused profile cannot undo a sandbox language change.
func ensureBrowserPreferences(profileDir, downloadsDir, accept string) error {
	return prepareBrowserPreferences(profileDir, downloadsDir, accept, false)
}

func prepareBrowserPreferences(profileDir, downloadsDir, accept string, initialBookmarks bool) error {
	defaultDir := filepath.Join(profileDir, "Default")
	prefsPath := filepath.Join(defaultDir, "Preferences")
	marker := filepath.Join(defaultDir, ".lee-bookmarks-v1")
	managedProfile := initialBookmarks
	if initialBookmarks {
		for _, dir := range []string{profileDir, defaultDir, prefsPath} {
			if linked, err := isReparsePoint(dir); err != nil || linked {
				return fmt.Errorf("sbx: 沙箱浏览器资料目录不可用或指向外部位置")
			}
		}
		if _, err := os.Lstat(marker); err == nil {
			initialBookmarks = false
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.MkdirAll(defaultDir, 0o755); err != nil {
		return err
	}
	root := map[string]any{}
	if data, err := os.ReadFile(prefsPath); err == nil {
		if len(bytes.TrimSpace(data)) > 0 {
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.UseNumber()
			if !json.Valid(data) || decoder.Decode(&root) != nil || root == nil {
				return fmt.Errorf("sbx: browser Preferences 不是合法 JSON 对象")
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	recordToolbar := false
	if managedProfile {
		var err error
		recordToolbar, err = prepareGuardToolbar(defaultDir, downloadsDir, root)
		if err != nil {
			return fmt.Errorf("sbx: 准备隔离状态图标失败 %w", err)
		}
	}
	if initialBookmarks {
		if err := prepareInitialBookmarks(defaultDir, downloadsDir, accept, root); err != nil {
			return fmt.Errorf("sbx: 准备浏览器书签失败 %w", err)
		}
	}
	if accept != "" {
		intl, _ := root["intl"].(map[string]any)
		if intl == nil {
			intl = map[string]any{}
			root["intl"] = intl
		}
		intl["accept_languages"] = accept
		intl["selected_languages"] = accept
	}
	download, _ := root["download"].(map[string]any)
	if download == nil {
		download = map[string]any{}
		root["download"] = download
	}
	download["default_directory"] = downloadsDir
	// R7-P2-04：下载不弹“另存为”，强制写入沙箱 Downloads，避免用户把文件存到
	// 宿主任意目录而绕过沙箱目录隔离（历史上 prompt_for_download=true 会允许
	// 选择宿主路径）。
	download["prompt_for_download"] = false
	download["directory_upgrade"] = true
	// R7-P2-04：DoH 关闭。浏览器走沙箱 SOCKS 远程解析，DoH 会把 DNS 查询绕过
	// 代理与核心分流，形成独立加密通道；与 fingerprint.json 的 doh_mode=off 对齐。
	doh, _ := root["dns_over_https"].(map[string]any)
	if doh == nil {
		doh = map[string]any{}
		root["dns_over_https"] = doh
	}
	doh["mode"] = "off"
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := stageBrowserProfileFile(prefsPath, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, prefsPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if recordToolbar {
		if err := createInitialBookmarkFile(filepath.Join(defaultDir, guardToolbarMarker), []byte("1\n")); err != nil {
			return err
		}
	}
	if initialBookmarks {
		// Mark only after Preferences has been published. Chromium may prune
		// unknown preference keys and users can delete the entire Bookmarks file.
		return createInitialBookmarkFile(marker, []byte("1\n"))
	}
	return nil
}
