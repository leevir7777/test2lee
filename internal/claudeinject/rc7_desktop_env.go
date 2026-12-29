package claudeinject

import "strings"

// R7-P1-10: explicit Desktop process environment contract.
//
// The launched Claude Desktop must never inherit the host's proxy or locale
// residuals (a dead IDM/system proxy, a host NO_PROXY that bypasses the sandbox
// endpoint, or a host TZ/LANG that leaks the user's real region). Only the
// sandbox endpoints are injected. Variables the Electron runtime needs
// (PATH, SYSTEMROOT, USERPROFILE, APPDATA, LOCALAPPDATA, TEMP, ...) are kept.

var desktopScrubbedExactKeys = map[string]bool{
	"HTTP_PROXY":  true,
	"HTTPS_PROXY": true,
	"ALL_PROXY":   true,
	"NO_PROXY":    true,
	"TZ":          true,
	"LANG":        true,
	"LANGUAGE":    true,
}

// isScrubbedDesktopKey reports whether KEY is a host proxy/locale variable
// that must be removed before the sandbox injects its own values. Matching is
// case-insensitive because Windows and Unix shells spell these differently.
func isScrubbedDesktopKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if desktopScrubbedExactKeys[upper] {
		return true
	}
	// LC_* (LC_ALL, LC_CTYPE, LC_MESSAGES, ...) are all locale residuals.
	if strings.HasPrefix(upper, "LC_") {
		return true
	}
	return false
}

// scrubDesktopEnv drops proxy/locale entries from a raw os.Environ() slice,
// preserving every other variable and its order.
func scrubDesktopEnv(hostEnv []string) []string {
	out := make([]string, 0, len(hostEnv))
	for _, entry := range hostEnv {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			// A malformed entry without '=' cannot be a proxy/locale variable;
			// keep it rather than silently dropping an unknown Windows value.
			out = append(out, entry)
			continue
		}
		if isScrubbedDesktopKey(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// setDesktopEnv replaces the value of an existing exact-key entry or appends
// it. Matching is case-sensitive on purpose: Windows and Node honor both
// HTTP_PROXY and http_proxy spellings as distinct environment-block entries,
// and scrubDesktopEnv has already removed every proxy/locale key regardless
// of case, so no stale entry can shadow the injected value.
func setDesktopEnv(env []string, key, value string) []string {
	prefix := key + "="
	for i, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

// mergeDesktopEntry appends a KEY=VALUE entry, replacing any pre-existing
// entry with the same key case-insensitively. Later updates win, which lets
// the caller override injected defaults (for example an explicit local HTTP
// CONNECT endpoint) via extraEnv.
func mergeDesktopEntry(env []string, entry string) []string {
	key, _, ok := strings.Cut(entry, "=")
	if !ok {
		return append(env, entry)
	}
	for i, existing := range env {
		if k, _, ok2 := strings.Cut(existing, "="); ok2 && strings.EqualFold(k, key) {
			env[i] = entry
			return env
		}
	}
	return append(env, entry)
}

// DesktopProxySettings describes the loopback endpoints the Desktop child may
// use. SocksURL is required and is normalized to socks5h so DNS resolves
// through the proxy. HTTPURL is optional: the browser inbound is a SOCKS-only
// listener in the current kernels, so HTTP(S)_PROXY is only injected when a
// real local HTTP CONNECT/mixed entry is known. When HTTPURL is empty the
// Node patches and Chromium proxy switch carry traffic over SOCKS.
type DesktopProxySettings struct {
	SocksURL string
	HTTPURL  string
	NoProxy  string
}

// DesktopLocaleSettings are the POSIX locale entries for the Desktop process.
// They are derived from the sandbox locale (e.g. zh_CN.UTF-8) and timezone.
type DesktopLocaleSettings struct {
	Lang     string
	LCAll    string
	Language string
	TZ       string
}

// buildDesktopLaunchEnv produces the final child environment: host proxy and
// locale residuals removed, sandbox proxy/locale injected, then extra entries
// (worker grant, explicit HTTP CONNECT URL) merged last.
func buildDesktopLaunchEnv(hostEnv []string, proxy DesktopProxySettings, locale DesktopLocaleSettings, extra ...string) []string {
	env := scrubDesktopEnv(hostEnv)

	if socks := desktopSocks5hURL(proxy.SocksURL); socks != "" {
		env = setDesktopEnv(env, "ALL_PROXY", socks)
		env = setDesktopEnv(env, "all_proxy", socks)
	}
	if httpURL := strings.TrimSpace(proxy.HTTPURL); httpURL != "" {
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			env = setDesktopEnv(env, key, httpURL)
		}
	}
	noProxy := strings.TrimSpace(proxy.NoProxy)
	if noProxy == "" {
		noProxy = "localhost,127.0.0.1,::1"
	}
	env = setDesktopEnv(env, "NO_PROXY", noProxy)
	env = setDesktopEnv(env, "no_proxy", noProxy)

	if tz := strings.TrimSpace(locale.TZ); tz != "" {
		env = setDesktopEnv(env, "TZ", tz)
	}
	if lang := strings.TrimSpace(locale.Lang); lang != "" {
		env = setDesktopEnv(env, "LANG", lang)
		if lc := strings.TrimSpace(locale.LCAll); lc != "" {
			env = setDesktopEnv(env, "LC_ALL", lc)
		} else {
			env = setDesktopEnv(env, "LC_ALL", lang)
		}
	}
	if language := strings.TrimSpace(locale.Language); language != "" {
		env = setDesktopEnv(env, "LANGUAGE", language)
	}

	for _, entry := range extra {
		env = mergeDesktopEntry(env, entry)
	}
	return env
}

// desktopSocks5hURL normalizes a socks5:// loopback URL to socks5h:// so host
// DNS never resolves outside the proxy. Other schemes (http/https) are left
// untouched.
func desktopSocks5hURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "socks5://") {
		return "socks5h://" + strings.TrimPrefix(raw, "socks5://")
	}
	return raw
}
