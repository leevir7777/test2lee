package claudeinject

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// SignedDesktopWebRTCPolicy is also checked before a managed window is reused.
const SignedDesktopWebRTCPolicy = "disable_non_proxied_udp"

func signedDesktopArgs(dir, addr, lang string) []string {
	accept := lang
	if base, _, regional := strings.Cut(lang, "-"); regional {
		accept += "," + base
	}
	return []string{
		"--user-data-dir=" + dir, "--proxy-server=" + addr, "--disable-quic",
		"--webrtc-ip-handling-policy=" + SignedDesktopWebRTCPolicy,
		"--force-webrtc-ip-handling-policy=" + SignedDesktopWebRTCPolicy,
		"--lang=" + lang, "--accept-lang=" + accept,
	}
}

// SignedDesktopCommand starts the intact vendor image and keeps its data
// separate. It cannot carry the patched SDK, bridge or worker credentials.
func SignedDesktopCommand(i *DesktopInstall, dir string, socks int, lang string, locale DesktopLocaleSettings) (*exec.Cmd, error) {
	if i == nil || socks < 1 || socks > 65535 || !filepath.IsAbs(dir) || filepath.Clean(dir) == filepath.VolumeName(dir)+string(filepath.Separator) {
		return nil, fmt.Errorf("missing verified Desktop profile or proxy")
	}
	a := AuditInstallAt(i, AuditOptions{})
	if a.SignedOnly && !a.OriginalTreeValid {
		return nil, ErrOfficialFiles
	}
	if !a.ExeSignatureValid || a.VersionMismatch || !a.ASAROriginalKnown || !a.ASAROriginal || a.ASARInjected {
		return nil, fmt.Errorf("Claude Desktop requires a trusted executable and original, supported app.asar")
	}
	if err := ensureStageOutsideOrigin(dir, i); err != nil {
		return nil, err
	}
	if err := prepareSignedDesktopLocale(dir, lang); err != nil {
		return nil, err
	}
	for _, sub := range []string{"roaming", "local"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0700); err != nil {
			return nil, err
		}
	}
	addr := "socks5://127.0.0.1:" + strconv.Itoa(socks)
	args := signedDesktopArgs(dir, addr, lang)
	cmd := exec.Command(i.Exe, args...)
	cmd.Dir = filepath.Dir(i.Exe)
	env := buildDesktopLaunchEnv(os.Environ(), DesktopProxySettings{SocksURL: addr}, locale)
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		key = strings.ToUpper(key)
		if key == "APPDATA" || key == "LOCALAPPDATA" || strings.HasPrefix(key, "CS_") || strings.HasPrefix(key, "ELECTRON_") || strings.HasPrefix(key, "ANTHROPIC_") || strings.HasPrefix(key, "CLAUDE_") || key == "NODE_OPTIONS" || key == "NODE_EXTRA_CA_CERTS" || key == "NODE_TLS_REJECT_UNAUTHORIZED" {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	cmd.Env = append(cmd.Env, "APPDATA="+filepath.Join(dir, "roaming"), "LOCALAPPDATA="+filepath.Join(dir, "local"))
	return cmd, nil
}

// The verified 4.23118.1 build reads Electron Store's "locale" before it
// consults Windows preferred languages. --lang alone sets Chromium's locale,
// not the Desktop UI. Match the catalogs in resources/i18n of that build.
func desktopCatalog(lang string) string {
	tag := strings.ToLower(lang)
	switch tag {
	case "zh-tw", "zh-hk", "zh-mo", "zh-hant":
		return "zh-Hant"
	case "es-419", "es-mx":
		return "es-419"
	}
	base, _, _ := strings.Cut(tag, "-")
	switch base {
	case "zh":
		return "zh-Hans"
	case "ja":
		return "ja-JP"
	case "de", "fr", "it", "es", "id":
		return base + "-" + strings.ToUpper(base)
	case "hi":
		return "hi-IN"
	case "ko":
		return "ko-KR"
	case "pt":
		return "pt-BR"
	case "am", "bho", "bn", "da", "fi", "fil", "gu", "ha", "ig", "kn", "ml", "mr",
		"nb", "nl", "ny", "om", "rn", "ru", "rw", "so", "sv", "sw", "ta", "te",
		"th", "tr", "uk", "vi", "wo", "yo":
		return base
	}
	return "en-US"
}

// SignedDesktopLocaleMatches reads only Lee's managed profile. Electron can
// change this preference without changing the running process's --lang.
// A legacy profile without a saved locale returns os.ErrNotExist: its UI
// may follow Windows, even when Chromium was started in English.
func SignedDesktopLocaleMatches(sandboxRoot, lang string) (bool, error) {
	dir := filepath.Join(DefaultManagedDir(sandboxRoot), "user-data")
	expected := filepath.Join(DefaultManagedDir(canonicalPathForBoundary(sandboxRoot)), "user-data")
	if !filepath.IsAbs(sandboxRoot) || !samePath(canonicalPathForBoundary(dir), expected) {
		return false, fmt.Errorf("无法确认沙箱 Claude Desktop 资料目录")
	}
	cfg, err := readSignedDesktopConfig(filepath.Join(dir, "config.json"))
	if err != nil {
		return false, err
	}
	raw, ok := cfg["locale"]
	if !ok {
		return false, os.ErrNotExist
	}
	var saved string
	if json.Unmarshal(raw, &saved) != nil || strings.TrimSpace(saved) == "" {
		return false, fmt.Errorf("沙箱 Claude Desktop 语言配置无效")
	}
	return saved == desktopCatalog(lang), nil
}

func readSignedDesktopConfig(path string) (map[string]json.RawMessage, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("沙箱 Claude Desktop 语言配置必须是普通文件")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg map[string]json.RawMessage
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if json.Unmarshal(data, &cfg) != nil || cfg == nil {
		return nil, fmt.Errorf("沙箱 Claude Desktop 的 config.json 不是有效 JSON 对象，已保留原文件")
	}
	return cfg, nil
}

func prepareSignedDesktopLocale(dir, lang string) error {
	// Only Lee's named user-data directory may be reused. A fresh isolated
	// profile is also allowed for diagnostics. Never adopt a user's existing
	// Claude directory or follow a link to another profile's config.
	real := canonicalPathForBoundary(dir)
	managed := filepath.Base(real) == "user-data" && filepath.Base(filepath.Dir(real)) == ManagedDirName
	if !managed {
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			return fmt.Errorf("拒绝修改非 Lee 沙箱的现有 Claude Desktop 资料")
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, "config.json")
	cfg, err := readSignedDesktopConfig(path)
	if os.IsNotExist(err) {
		cfg = map[string]json.RawMessage{}
	} else if err != nil {
		return err
	}
	encoded, err := json.Marshal(desktopCatalog(lang))
	if err != nil {
		return err
	}
	if bytes.Equal(cfg["locale"], encoded) {
		return nil
	}
	cfg["locale"] = encoded
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'), 0600)
}
