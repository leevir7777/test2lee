package sbx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var macBrowserNames = []string{"Chromium", "Google Chrome"}

func macBrowserPath(exe string) string {
	for _, name := range macBrowserNames {
		if exe != filepath.Join("/Applications", name+".app", "Contents", "MacOS", name) {
			continue
		}
		real, e := filepath.EvalSymlinks(exe)
		info, e2 := os.Lstat(exe)
		if e == nil && real == exe && e2 == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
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
	all := []EngineChoice{}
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
	if len(all) == 0 {
		return nil, errors.New("请先将 Chromium 或 Google Chrome 安装到「应用程序」目录")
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
	if _, e := os.Lstat(filepath.Join(profile, "SingletonLock")); !os.IsNotExist(e) {
		return errors.New("此沙箱的浏览器资料仍被占用，请先完全退出该窗口")
	}
	return nil
}
