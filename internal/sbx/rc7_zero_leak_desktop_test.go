package sbx

import (
	"strings"
	"testing"
)

// R7-P2-03 / R7-P1-10: the Desktop profile language and its process locale
// must follow the sandbox locale, and the launch extras must carry the worker
// grant without inventing a host HTTP proxy. The host-proxy scrub and SOCKS
// injection are tested in internal/claudeinject.
func TestRC7LeakDesktopLocaleProfileZh(t *testing.T) {
	sb := &Sandbox{Locale: "zh_CN.UTF-8", Timezone: "Asia/Shanghai"}

	lang, accept := browserLanguage(sb.Locale)
	if lang != "zh-CN" {
		t.Fatalf("zh Language = %q, want zh-CN", lang)
	}
	if accept != "zh-CN,zh" {
		t.Fatalf("zh AcceptLanguages = %q, want zh-CN,zh", accept)
	}
	langs := desktopProfileLanguages(lang, accept)
	if strings.Join(langs, ",") != "zh-CN,zh" {
		t.Fatalf("zh Languages = %v, want [zh-CN zh]", langs)
	}

	full, languageList := desktopPOSIXLocale(sb.Locale)
	if full != "zh_CN.UTF-8" {
		t.Fatalf("POSIX full locale = %q", full)
	}
	if languageList == "" || !strings.Contains(languageList, "zh_CN") {
		t.Fatalf("LANGUAGE list = %q, want a zh_CN entry", languageList)
	}

	env := desktopLaunchExtraEnv(sb, Ports{BrowserSocks: 7890}, "grant-123")
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"CS_WORKER_GRANT=grant-123",
		"LANG=zh_CN.UTF-8",
		"LC_ALL=zh_CN.UTF-8",
		"LANGUAGE=" + languageList,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("desktop extra env missing %q:\n%s", want, joined)
		}
	}
	// The browser inbound is SOCKS-only; no HTTP(S)_PROXY may be synthesized.
	for _, banned := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if strings.Contains(joined, banned+"=") {
			t.Errorf("unexpected HTTP proxy entry %s in:\n%s", banned, joined)
		}
	}
}

func TestRC7LeakDesktopLocaleProfileEn(t *testing.T) {
	sb := &Sandbox{Locale: "en_US.UTF-8", Timezone: "America/New_York"}

	lang, accept := browserLanguage(sb.Locale)
	if lang != "en-US" {
		t.Fatalf("en Language = %q, want en-US", lang)
	}
	if accept != "en-US,en" {
		t.Fatalf("en AcceptLanguages = %q, want en-US,en", accept)
	}
	if got := strings.Join(desktopProfileLanguages(lang, accept), ","); got != "en-US,en" {
		t.Fatalf("en Languages = %q", got)
	}

	full, _ := desktopPOSIXLocale(sb.Locale)
	if full != "en_US.UTF-8" {
		t.Fatalf("en POSIX locale = %q", full)
	}
}

func TestRC7LeakDesktopLocaleEmptyFallsBack(t *testing.T) {
	sb := &Sandbox{}
	if lang, _ := browserLanguage(sb.Locale); lang != "en-US" {
		t.Fatalf("empty locale should default to en-US, got %q", lang)
	}
	// No POSIX entries when the locale cannot be normalized.
	if full, _ := desktopPOSIXLocale(sb.Locale); full != "" {
		t.Fatalf("unexpected POSIX locale for empty input: %q", full)
	}
	env := desktopLaunchExtraEnv(sb, Ports{}, "g")
	if len(env) != 1 || env[0] != "CS_WORKER_GRANT=g" {
		t.Fatalf("only the grant should be present, got %v", env)
	}
}

func TestRC7LeakDesktopHTTPConnectCapability(t *testing.T) {
	// Current kernels expose a pure SOCKS5 browser inbound. The optional
	// HTTP-CONNECT branch is still implemented and unit-tested in
	// claudeinject; this guard documents the production capability.
	if got := desktopHTTPConnectURL(&Sandbox{}, Ports{BrowserSocks: 7890}); got != "" {
		t.Fatalf("expected no mixed HTTP entry for SOCKS-only browser port, got %q", got)
	}
}
