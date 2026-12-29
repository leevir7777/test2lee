package claudeinject

import (
	"strings"
	"testing"
)

// R7-P1-10: the Claude Desktop child process must never inherit the host's
// proxy or locale residuals. The sandbox endpoint is injected explicitly and
// NO_PROXY is limited to loopback.
func TestRC7DesktopEnvScrubsHostProxyAndLocale(t *testing.T) {
	host := []string{
		"PATH=C:\\Windows\\System32;C:\\Windows",
		"SYSTEMROOT=C:\\Windows",
		"USERPROFILE=C:\\Users\\lee",
		"APPDATA=C:\\Users\\lee\\AppData\\Roaming",
		"LOCALAPPDATA=C:\\Users\\lee\\AppData\\Local",
		"TEMP=C:\\Users\\lee\\AppData\\Local\\Temp",
		"HTTP_PROXY=http://evil.example:8080",
		"HTTPS_PROXY=http://evil.example:8080",
		"ALL_PROXY=socks5://evil.example:1080",
		"NO_PROXY=evil.example,10.0.0.0/8",
		"http_proxy=http://evil.example:8080",
		"https_proxy=http://evil.example:8080",
		"all_proxy=socks5://evil.example:1080",
		"no_proxy=evil.example",
		"TZ=Asia/Shanghai",
		"LANG=zh_CN.UTF-8",
		"LANGUAGE=zh_CN:zh",
		"LC_ALL=zh_CN.UTF-8",
		"LC_CTYPE=zh_CN.UTF-8",
		"LC_MESSAGES=zh_CN.UTF-8",
	}

	env := buildDesktopLaunchEnv(host,
		DesktopProxySettings{SocksURL: "socks5://127.0.0.1:7890"},
		DesktopLocaleSettings{TZ: "America/New_York"},
		"CS_WORKER_GRANT=grant-value",
	)

	joined := strings.Join(env, "\n")
	for _, banned := range []string{
		"evil.example", "10.0.0.0/8", "Asia/Shanghai", "zh_CN.UTF-8", "zh_CN:zh",
	} {
		if strings.Contains(joined, banned) {
			t.Fatalf("host residual %q survived in Desktop env:\n%s", banned, joined)
		}
	}
	for _, kept := range []string{
		"PATH=C:\\Windows\\System32", "SYSTEMROOT=C:\\Windows", "USERPROFILE=C:\\Users\\lee",
		"APPDATA=", "LOCALAPPDATA=", "TEMP=",
	} {
		if !strings.Contains(joined, kept) {
			t.Fatalf("necessary system variable %q missing:\n%s", kept, joined)
		}
	}

	want := map[string]string{
		"ALL_PROXY":     "socks5h://127.0.0.1:7890",
		"all_proxy":     "socks5h://127.0.0.1:7890",
		"NO_PROXY":      "localhost,127.0.0.1,::1",
		"no_proxy":      "localhost,127.0.0.1,::1",
		"TZ":            "America/New_York",
		"CS_WORKER_GRANT": "grant-value",
	}
	for k, v := range want {
		if !hasEnvEntry(env, k+"="+v) {
			t.Errorf("missing %s=%s in:\n%s", k, v, joined)
		}
	}

	// No HTTP(S)_PROXY is injected when only the SOCKS endpoint exists.
	if hasEnvKey(env, "HTTP_PROXY") || hasEnvKey(env, "HTTPS_PROXY") ||
		hasEnvKey(env, "http_proxy") || hasEnvKey(env, "https_proxy") {
		t.Fatalf("HTTP proxy must not be invented without a CONNECT entry:\n%s", joined)
	}
}

func TestRC7DesktopEnvHTTPConnectWhenAvailable(t *testing.T) {
	env := buildDesktopLaunchEnv(nil,
		DesktopProxySettings{
			SocksURL: "socks5h://127.0.0.1:7890",
			HTTPURL:  "http://127.0.0.1:7890",
		},
		DesktopLocaleSettings{Lang: "en_US.UTF-8", Language: "en_US"},
	)
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"HTTP_PROXY=http://127.0.0.1:7890",
		"HTTPS_PROXY=http://127.0.0.1:7890",
		"http_proxy=http://127.0.0.1:7890",
		"https_proxy=http://127.0.0.1:7890",
		"LANG=en_US.UTF-8",
		"LC_ALL=en_US.UTF-8",
		"LANGUAGE=en_US",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestRC7DesktopEnvExtraOverridesInjected(t *testing.T) {
	env := buildDesktopLaunchEnv(nil,
		DesktopProxySettings{SocksURL: "socks5h://127.0.0.1:1"},
		DesktopLocaleSettings{},
		"HTTP_PROXY=http://explicit-connect:9",
		"HTTPS_PROXY=http://explicit-connect:9",
	)
	if !hasEnvEntry(env, "HTTP_PROXY=http://explicit-connect:9") {
		t.Fatalf("explicit HTTP_PROXY extra should win:\n%s", strings.Join(env, "\n"))
	}
}

func TestRC7SocksURLNormalization(t *testing.T) {
	cases := map[string]string{
		"socks5://127.0.0.1:7890":  "socks5h://127.0.0.1:7890",
		"socks5h://127.0.0.1:7890": "socks5h://127.0.0.1:7890",
		"http://127.0.0.1:7890":    "http://127.0.0.1:7890",
		"":                         "",
	}
	for in, want := range cases {
		if got := desktopSocks5hURL(in); got != want {
			t.Errorf("desktopSocks5hURL(%q)=%q want %q", in, got, want)
		}
	}
}

func hasEnvEntry(env []string, entry string) bool {
	for _, e := range env {
		if e == entry {
			return true
		}
	}
	return false
}

func hasEnvKey(env []string, key string) bool {
	prefix := key + "="
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}
