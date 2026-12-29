package sbx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var macBrowserNames = []string{"Chromium", "Google Chrome"}

// Supplied by the native build after checking the pinned DMG, code signature,
// identity and architecture. Both Lee executables must resolve the same helper.
var bundledChromiumSHA256 string

const macBundledProvider = "lee-chromium"

// Directly executing a separate app bundle may leave it hidden. Only raise
// the exact newly requested instance after verifying its private control pipe.
func revealBrowserInstance(req browserLocaleRequest) {
	if req.PID > 1 && req.ownsPipe() && req.verify() == nil {
		macBrowserHidden(req.PID, true)
	}
}

func macBundledExecutable(host string) string {
	bin := filepath.Dir(host)
	contents := filepath.Dir(bin)
	if !filepath.IsAbs(host) || filepath.Base(bin) != "MacOS" || filepath.Base(contents) != "Contents" ||
		!strings.HasSuffix(filepath.Dir(contents), ".app") {
		return ""
	}
	return filepath.Join(contents, "Helpers", "Chromium.app", "Contents", "MacOS", "Chromium")
}

var bundledChromiumPath = sync.OnceValue(func() string {
	host, err := os.Executable()
	if err != nil {
		return ""
	}
	host, err = filepath.EvalSymlinks(host)
	if err != nil {
		return ""
	}
	return macBundledExecutable(host)
})

func checkedMacExecutable(exe string) bool {
	real, err := filepath.EvalSymlinks(exe)
	if err != nil || real != exe {
		return false
	}
	info, err := os.Lstat(exe)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

func macBrowserPath(exe string) string {
	if exe == "" {
		return ""
	}
	if exe == bundledChromiumPath() {
		if len(bundledChromiumSHA256) != 64 || !checkedMacExecutable(exe) {
			return ""
		}
		sum, _, err := hashFile(exe)
		if err == nil && strings.EqualFold(sum, bundledChromiumSHA256) {
			return exe
		}
		return ""
	}
	for _, name := range macBrowserNames {
		if exe != filepath.Join("/Applications", name+".app", "Contents", "MacOS", name) {
			continue
		}
		if checkedMacExecutable(exe) {
			return exe
		}
	}
	return ""
}
func nativeBrowserVersion(exe string) string {
	if macBrowserPath(exe) == "" {
		return ""
	}
	plist := filepath.Join(filepath.Dir(filepath.Dir(exe)), "Info.plist")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	data, e := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", plist).Output()
	if e != nil {
		return ""
	}
	ver := strings.TrimSpace(string(data))
	if !looksVersion(ver) {
		return ""
	}
	return ver
}
func installedMacBrowsers() ([]EngineChoice, error) {
	// engineFromInventory uses the first entry as the default. A damaged
	// bundle must never cause a silent launch of the user's normal browser.
	exe := bundledChromiumPath()
	version := nativeBrowserVersion(exe)
	if version == "" {
		return nil, errors.New("内置 Chromium 缺失或校验失败，请重新安装完整的 Lee Sandbox")
	}
	major, _, _ := strings.Cut(version, ".")
	all := []EngineChoice{{
		ID: "engine:" + macBundledProvider + ":" + version, Provider: macBundledProvider,
		Version: version, Brand: "Chromium", BrandVersion: major, Source: "Lee Sandbox · Chromium", Exe: exe,
	}}
	// Keep old explicit selections addressable. Never reuse the user's profile.
	for _, name := range macBrowserNames {
		exe := filepath.Join("/Applications", name+".app", "Contents", "MacOS", name)
		version := nativeBrowserVersion(exe)
		if version == "" {
			continue
		}
		major, _, _ := strings.Cut(version, ".")
		provider := "chromium"
		if name == "Google Chrome" {
			provider = "google-chrome"
		}
		all = append(all, EngineChoice{ID: "engine:" + provider + ":" + version, Provider: provider, Version: version, Brand: name, BrandVersion: major, Source: "macOS · /Applications", Exe: exe})
	}
	return all, nil
}
func verifyBrowserProfileVacant(ctx context.Context, exe, profile string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if macBrowserPath(exe) == "" || !filepath.IsAbs(profile) {
		return os.ErrPermission
	}
	if exe == bundledChromiumPath() {
		// Verify the complete nested app before use, including its signed
		// rendering framework. Keep this out of frequent process polling.
		browser := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
		check, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := exec.CommandContext(check, "/usr/bin/codesign", "--verify", "--deep", "--strict", browser).Run(); err != nil {
			return errors.New("内置 Chromium 签名校验失败，请重新安装完整的 Lee Sandbox")
		}
	}
	if _, e := os.Lstat(filepath.Join(profile, "SingletonLock")); !os.IsNotExist(e) {
		return errors.New("此沙箱的浏览器资料仍被占用，请先完全退出该窗口")
	}
	return nil
}
