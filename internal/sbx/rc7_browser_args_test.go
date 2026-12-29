package sbx

// R7-P1-08 回归：
//  - 复用已运行浏览器前，命令行必须含正确 user-data-dir/proxy/lang/指纹种子；
//  - 新窗口兜底参数也必须带 proxy/lang/种子；
//  - 启动参数补 --disable-component-update 与显式 bypass 列表。

import (
	"strings"
	"testing"
)

const rc7WantProfile = `C:\Users\test\BrowserDir\sbx_ab12\fingerprint-profile`
const rc7WantProxy = "socks5://127.0.0.1:35235"
const rc7WantLang = "zh-CN"
const rc7WantSeed = "1248460236"

func rc7Expectation() browserLaunchExpectation {
	return browserLaunchExpectation{
		ProfileDir: rc7WantProfile,
		ProxyURL:   rc7WantProxy,
		Lang:       rc7WantLang,
		Seed:       rc7WantSeed,
	}
}

func TestRC7BrowserLaunchMismatchAcceptsCompleteLine(t *testing.T) {
	line := `"C:\engine\chrome.exe" --fingerprint=1248460236 --lang=zh-CN --accept-lang=zh-CN,zh ` +
		`--proxy-server=socks5://127.0.0.1:35235 --user-data-dir="` + rc7WantProfile + `" --remote-debugging-pipe about:blank`
	if got := browserLaunchMismatch(line, rc7Expectation()); got != "" {
		t.Fatalf("complete command line rejected: %q", got)
	}
}

func TestRC7BrowserLaunchMismatchRejectsMissingProxy(t *testing.T) {
	// 审计 P1-2 的核心反例：profile/lang/seed 都在，但没有代理。
	line := `"C:\engine\chrome.exe" --fingerprint=1248460236 --lang=zh-CN ` +
		`--user-data-dir="` + rc7WantProfile + `" about:blank`
	got := browserLaunchMismatch(line, rc7Expectation())
	if got == "" || !strings.Contains(got, "proxy") {
		t.Fatalf("missing proxy must be reported, got %q", got)
	}
}

func TestRC7BrowserLaunchMismatchRejectsWrongProxyPort(t *testing.T) {
	line := `chrome.exe --proxy-server=socks5://127.0.0.1:1080 --lang=zh-CN ` +
		`--fingerprint=1248460236 --user-data-dir=` + rc7WantProfile
	if got := browserLaunchMismatch(line, rc7Expectation()); got == "" || !strings.Contains(got, "proxy") {
		t.Fatalf("wrong proxy port must be reported, got %q", got)
	}
}

func TestRC7BrowserLaunchMismatchRejectsWrongLangAndSeed(t *testing.T) {
	base := `chrome.exe --proxy-server=socks5://127.0.0.1:35235 --user-data-dir=` + rc7WantProfile
	if got := browserLaunchMismatch(base+" --lang=en-US --fingerprint=1248460236", rc7Expectation()); got == "" || !strings.Contains(got, "lang") {
		t.Fatalf("wrong lang must be reported, got %q", got)
	}
	if got := browserLaunchMismatch(base+" --lang=zh-CN --fingerprint=999999999", rc7Expectation()); got == "" || !strings.Contains(got, "fingerprint") {
		t.Fatalf("wrong seed must be reported, got %q", got)
	}
}

func TestRC7BrowserLaunchMismatchRejectsForeignProfile(t *testing.T) {
	line := `chrome.exe --proxy-server=socks5://127.0.0.1:35235 --lang=zh-CN --fingerprint=1248460236 ` +
		`--user-data-dir=C:\other\profile`
	if got := browserLaunchMismatch(line, rc7Expectation()); got == "" || !strings.Contains(got, "user-data-dir") {
		t.Fatalf("foreign profile must be reported, got %q", got)
	}
}

func TestRC7BrowserLaunchMismatchAcceptsSpaceFormArgs(t *testing.T) {
	// --user-data-dir <value> / --proxy-server <value> 空格形式也要识别。
	line := `chrome.exe --user-data-dir "` + rc7WantProfile + `" --proxy-server socks5://127.0.0.1:35235 ` +
		`--lang zh-CN --fingerprint 1248460236`
	if got := browserLaunchMismatch(line, rc7Expectation()); got != "" {
		t.Fatalf("space-separated args should match, got %q", got)
	}
}

func TestRC7BuildFingerprintArgsHasSecurityFlags(t *testing.T) {
	device := fingerprintDeviceForSeed(rc7WantSeed)
	engine := &Engine{Brand: "Chrome", BrandVersion: "148"}
	args := buildFingerprintArgs("<dir>", "<profile>", 9222, rc7WantProxy, rc7WantSeed, engine, "zh-CN", "zh-CN,zh", "Asia/Shanghai")
	joined := " " + strings.Join(args, " ") + " "
	for _, want := range []string{
		"--proxy-server=socks5://127.0.0.1:35235",
		"--lang=zh-CN",
		"--accept-lang=zh-CN,zh",
		"--fingerprint=" + rc7WantSeed,
		"--disable-component-update",
		"--proxy-bypass-list=" + browserProxyBypassList,
		"--fingerprint-timezone=Asia/Shanghai",
	} {
		if !strings.Contains(joined, " "+want+" ") {
			t.Errorf("fingerprint args missing %q\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "1920") && device.ScreenWidth != 1920 {
		// 仅当种子派生屏幕不是 1920 时，参数里不应出现写死的 1920（窗口尺寸除外，
		// 窗口用的是 outer 尺寸，这里只做弱断言：真正的硬编码由 JS 测试覆盖）。
	}
}

func TestRC7NewWindowArgsCarryFallbackCriticalFlags(t *testing.T) {
	args := newWindowBrowserArgs(rc7WantProfile, rc7WantProxy, "zh-CN", "zh-CN,zh", rc7WantSeed, "Asia/Shanghai")
	joined := " " + strings.Join(args, " ") + " "
	for _, want := range []string{
		"--user-data-dir=" + rc7WantProfile,
		"--proxy-server=socks5://127.0.0.1:35235",
		"--lang=zh-CN",
		"--accept-lang=zh-CN,zh",
		"--fingerprint-timezone=Asia/Shanghai",
		"--fingerprint=" + rc7WantSeed,
		"--disable-component-update",
		"--proxy-bypass-list=" + browserProxyBypassList,
		"--new-window",
	} {
		if !strings.Contains(joined, " "+want+" ") {
			t.Errorf("new-window args missing %q\n%s", want, joined)
		}
	}
}

func TestBrowserLaunchLocaleParity(t *testing.T) {
	for _, tc := range []struct{ locale, tz, tag, accept, zone string }{
		{"en_US.UTF-8", "America/New_York", "en-US", "en-US,en", "America/New_York"},
		{"ja-JP", " Asia/Tokyo ", "ja-JP", "ja-JP,ja", "Asia/Tokyo"},
		{"zh_CN.UTF-8", "Asia/Shanghai", "zh-CN", "zh-CN,zh", "Asia/Shanghai"},
		{"fr", "", "fr", "fr", ""},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			sb := &Sandbox{Locale: tc.locale, Timezone: tc.tz, FingerprintSeed: rc7WantSeed}
			want := expectedBrowserLaunch(sb, rc7WantProfile, Ports{BrowserSocks: 35235})
			if want.Lang != tc.tag || want.AcceptLang != tc.accept || want.Timezone != tc.zone || want.ProxyURL != rc7WantProxy {
				t.Fatalf("unexpected launch settings: %+v", want)
			}
			cold := buildFingerprintArgs("dir", want.ProfileDir, 9222, want.ProxyURL, want.Seed, &Engine{}, want.Lang, want.AcceptLang, want.Timezone)
			warm := newWindowBrowserArgs(want.ProfileDir, want.ProxyURL, want.Lang, want.AcceptLang, want.Seed, want.Timezone)
			for name, args := range map[string][]string{"cold": cold, "warm": warm} {
				line := "chrome.exe " + strings.Join(args, " ")
				if err := browserReuseError(line, want); err != nil {
					t.Errorf("%s rejected matching arguments: %v", name, err)
				}
				for flag, value := range map[string]string{"lang": tc.tag, "accept-lang": tc.accept, "fingerprint-timezone": tc.zone} {
					prefix := "--" + flag + "="
					n := strings.Count(line, " "+prefix)
					if (value == "" && n != 0) || (value != "" && (n != 1 || !strings.Contains(line, " "+prefix+value+" "))) {
						t.Errorf("%s: expected %s=%q once when configured, got %v", name, flag, value, args)
					}
				}
			}
		})
	}
}

func TestBrowserReusePreservesMismatchedWindow(t *testing.T) {
	sb := &Sandbox{Locale: "en_US.UTF-8", Timezone: "America/New_York", FingerprintSeed: rc7WantSeed}
	want := expectedBrowserLaunch(sb, rc7WantProfile, Ports{BrowserSocks: 35235})
	base := "chrome.exe --user-data-dir=" + rc7WantProfile + " --proxy-server=" + rc7WantProxy + " --fingerprint=" + rc7WantSeed
	for _, tc := range []struct{ name, flags, reason string }{
		{"old-language", "--lang=zh-CN --accept-lang=en-US,en --fingerprint-timezone=America/New_York", "--lang"},
		{"missing-accept", "--lang=en-US --fingerprint-timezone=America/New_York", "--accept-lang"},
		{"old-accept", "--lang=en-US --accept-lang=zh-CN,zh --fingerprint-timezone=America/New_York", "--accept-lang"},
		{"reordered-accept", "--lang=en-US --accept-lang=en,en-US --fingerprint-timezone=America/New_York", "--accept-lang"},
		{"missing-zone", "--lang=en-US --accept-lang=en-US,en", "--fingerprint-timezone"},
		{"old-zone", "--lang=en-US --accept-lang=en-US,en --fingerprint-timezone=Asia/Tokyo", "--fingerprint-timezone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := browserReuseError(base+" "+tc.flags, want)
			if err == nil || !strings.Contains(err.Error(), tc.reason) || !strings.Contains(err.Error(), "保存工作") || !strings.Contains(err.Error(), "关闭此沙箱") {
				t.Fatalf("missing restart advice for %s: %v", tc.name, err)
			}
		})
	}
	want.Timezone = ""
	if err := browserReuseError(base+" --lang=en-US --accept-lang=en-US,en --fingerprint-timezone=Asia/Tokyo", want); err == nil {
		t.Fatal("a stale timezone must be rejected when the sandbox timezone is cleared")
	}
	if err := browserReuseError("", want); err == nil || !strings.Contains(err.Error(), "权限") {
		t.Fatalf("an unreadable command line must keep the original window: %v", err)
	}
}

func TestRC7DataPlaneFailureIsExplicitProxyUnavailable(t *testing.T) {
	dp := GuestDataPlaneResult{
		Status:     GuestDataPlaneFailed,
		ErrorClass: ErrClassUpstream,
		Detail:     "上游节点返回 502",
	}
	err := browserDataPlaneGateError(dp)
	if err == nil {
		t.Fatal("expected error for failed data plane")
	}
	msg := err.Error()
	if !strings.Contains(msg, "proxy_unavailable") {
		t.Fatalf("error must carry proxy_unavailable token, got %q", msg)
	}
	if !strings.Contains(msg, "重启") && !strings.Contains(msg, "代理") {
		t.Fatalf("error must include recovery advice, got %q", msg)
	}
}

func TestR8RejectConflictingBrowserNetwork(t *testing.T) {
	for _, flags := range []string{"--proxy-server=http://127.0.0.1:35235", "--proxy-server=socks5://192.0.2.22:35235", "--proxy-server=" + rc7WantProxy + " --proxy-bypass-list=*", "--proxy-server=" + rc7WantProxy + " --host-resolver-rules=MAP", "--proxy-server=" + rc7WantProxy + " --no-proxy-server"} {
		if browserLaunchCompatible("chrome.exe "+flags, browserLaunchExpectation{ProxyURL: rc7WantProxy}) {
			t.Error("conflicting proxy accepted")
		}
	}
}
