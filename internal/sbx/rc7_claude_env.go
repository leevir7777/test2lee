package sbx

import "strings"

// R7-P1-10 / R7-P2-03: Desktop process environment helpers.
//
// The Windows Claude Desktop child is launched with an explicit, scrubbed
// environment (see internal/claudeinject.buildDesktopLaunchEnv). These helpers
// derive the POSIX locale entries and any optional local HTTP CONNECT endpoint
// from the sandbox state so the Go profile and the process environment agree.

// desktopPOSIXLocale returns the full POSIX locale (e.g. zh_CN.UTF-8) and the
// LANGUAGE list (e.g. zh_CN:zh) for a sandbox locale. It mirrors
// guestLocaleEnvironment / ApplyLocaleTimezone so the Desktop process and the
// guest shell never disagree.
func desktopPOSIXLocale(locale string) (full, language string) {
	normalized, _, languageList, ok := localeParts(locale)
	if !ok || normalized == "" {
		return "", ""
	}
	return normalized, languageList
}

// desktopHTTPConnectURL reports a loopback HTTP CONNECT/mixed endpoint for the
// Desktop browser data plane, or "" when only SOCKS5 is available.
//
// Both supported kernels currently expose the browser inbound as a pure
// unauthenticated SOCKS5 listener (mihomo `socks-port`; sing-box `socks`
// inbound), so the Desktop is injected with ALL_PROXY=socks5h://... and the
// Node patches route through SOCKS. A mixed/HTTP entry would be returned here
// and additionally injected as HTTP(S)_PROXY. The environment builder already
// supports the HTTPURL branch and is unit-tested independently.
func desktopHTTPConnectURL(_ *Sandbox, _ Ports) string {
	return ""
}

// desktopProfileLanguages derives the ordered Languages list from the
// Accept-Languages header value. For zh the result is [zh-CN zh]; for en it
// is [en-US en], matching the sandbox locale rather than a hard-coded en list.
func desktopProfileLanguages(language, accept string) []string {
	if accept != "" {
		parts := strings.Split(accept, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return []string{language, "en"}
}

// desktopLaunchExtraEnv builds the per-launch extra environment entries for
// the Claude Desktop child: the worker grant, POSIX locale and an optional
// local HTTP CONNECT proxy. The launcher scrubs inherited proxy/locale
// variables before merging these, so these values always win.
func desktopLaunchExtraEnv(sb *Sandbox, ports Ports, workerGrant string) []string {
	env := []string{"CS_WORKER_GRANT=" + workerGrant}
	if sb == nil {
		return env
	}
	if lang, language := desktopPOSIXLocale(sb.Locale); lang != "" {
		env = append(env, "LANG="+lang, "LC_ALL="+lang)
		if language != "" {
			env = append(env, "LANGUAGE="+language)
		}
	}
	if httpURL := desktopHTTPConnectURL(sb, ports); httpURL != "" {
		env = append(env,
			"HTTP_PROXY="+httpURL, "HTTPS_PROXY="+httpURL,
			"http_proxy="+httpURL, "https_proxy="+httpURL)
	}
	return env
}
