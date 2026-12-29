package sbx

// R7-P1-08 / R7-P2-04：浏览器进程启动参数校验与新窗口兜底参数。
//
// 复用已运行浏览器前，必须确认其命令行携带正确的 user-data-dir、
// --proxy-server（对应本沙箱 BrowserSocks）、语言、请求语言、时区与 --fingerprint 种子；
// 缺代理/错语言/错种子的旧进程不得被当作“可复用”，否则新窗口会绕过沙箱代理。
// 匹配逻辑抽成纯函数，便于用 fake 命令行做单测（不启动真实浏览器）。

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

// browserProxyBypassList 是 Chromium 显式代理绕过列表。
// 不用 <local>（会隐式放通全部本地/局域网主机）；<-loopback> 关闭 Chromium
// 对 loopback 的默认代理绕过，回环目标由核心私网直连规则处理。
// 若未来确有必须由浏览器直连的本地服务，应在此显式追加主机/端口并同步
// fingerprint.json 的 network.browser_bypass_list。
const browserProxyBypassList = "<-loopback>"

// browserLaunchExpectation 是复用判定所需的期望启动参数。
type browserLaunchExpectation struct {
	ProfileDir string
	ProxyURL   string // socks5://127.0.0.1:<BrowserSocks>
	Lang       string // BCP47，如 zh-CN
	AcceptLang string // 有序的请求语言列表，如 zh-CN,zh
	Timezone   string // IANA 时区，空值表示不指定时区
	Seed       string // --fingerprint 种子；为空表示不校验
}

func expectedBrowserLaunch(sb *Sandbox, profileDir string, ports Ports) browserLaunchExpectation {
	lang, accept := browserLanguage(sb.Locale)
	return browserLaunchExpectation{
		ProfileDir: profileDir,
		ProxyURL:   fmt.Sprintf("socks5://127.0.0.1:%d", ports.BrowserSocks),
		Lang:       lang,
		AcceptLang: accept,
		Timezone:   strings.TrimSpace(sb.Timezone),
		Seed:       strings.TrimSpace(sb.FingerprintSeed),
	}
}

// Chromium may start a new process if single-instance forwarding fails.
// Both paths must use the same locale switches, including their defaults.
func appendBrowserLocaleArgs(args []string, lang, accept, timezone string) []string {
	if lang == "" {
		lang, accept = "en-US", "en-US,en"
	}
	if accept == "" {
		accept = lang
		if base, _, regional := strings.Cut(lang, "-"); regional {
			accept += "," + base
		}
	}
	args = append(args, "--lang="+lang, "--accept-lang="+accept)
	if tz := strings.TrimSpace(timezone); tz != "" {
		args = append(args, "--fingerprint-timezone="+tz)
	}
	return args
}

// tokenizeBrowserCommandLine 按空白切分命令行并去掉成对双引号（Windows 路径含空格）。
func tokenizeBrowserCommandLine(line string) []string {
	var tokens []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			inQuotes = !inQuotes
		case (c == ' ' || c == '\t') && !inQuotes:
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// browserFlagValues 解析 --name=value 与 --name value 两种形式。
func browserFlagValues(tokens []string) map[string]string {
	m := map[string]string{}
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if !strings.HasPrefix(t, "--") {
			continue
		}
		name, val, hasEq := strings.Cut(strings.TrimPrefix(t, "--"), "=")
		if name == "" {
			continue
		}
		if hasEq {
			m[name] = val
			continue
		}
		if i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "--") {
			m[name] = tokens[i+1]
			i++
		} else {
			m[name] = ""
		}
	}
	return m
}

// Chromium on Windows accepts more than one switch prefix. Do not let
// normalization or last-value-wins parsing hide a conflicting launch policy.
func browserSwitchConflict(tokens []string) string {
	seen := make(map[string]bool)
	for _, token := range tokens {
		if token == "--" {
			return "不支持在启动参数中插入分隔符"
		}
		if !strings.HasPrefix(token, "-") && !strings.HasPrefix(token, "/") {
			continue
		}
		raw, value, _ := strings.Cut(strings.TrimLeft(token, "-/"), "=")
		name := strings.ToLower(raw)
		switch name {
		case "app", "app-id", "restore-last-session", "no-proxy-server", "proxy-pac-url", "proxy-auto-detect",
			"host-resolver-rules", "disable-extensions", "enable-quic", "remote-debugging-port", "remote-debugging-address", "remote-allow-origins":
			return "不支持与沙箱浏览器冲突的参数 --" + name
		case "enable-features":
			if strings.Contains(strings.ToLower(value), "directsockets") {
				return "浏览器不能额外开启 DirectSockets"
			}
		case "remote-debugging-pipe", "remote-debugging-io-pipes", "profile-directory", "user-data-dir",
			"proxy-server", "proxy-bypass-list", "lang", "accept-lang", "fingerprint-timezone", "fingerprint",
			"load-extension", "disable-extensions-except", "force-webrtc-ip-handling-policy", "disable-features",
			"disable-non-proxied-udp", "disable-quic":
			if seen[name] || !strings.HasPrefix(token, "--") || raw != name {
				return "浏览器启动参数重复或格式异常 --" + name
			}
			seen[name] = true
		}
	}
	return ""
}

func managedBrowserFlags(m map[string]string, workDir string, requireExtensions bool) bool {
	_, quic := m["disable-quic"]
	_, udp := m["disable-non-proxied-udp"]
	if m["profile-directory"] != "Default" || !quic || !udp || m["force-webrtc-ip-handling-policy"] != "disable_non_proxied_udp" ||
		!containsString(strings.Split(m["disable-features"], ","), "DirectSockets") {
		return false
	}
	loaded, loadFlag := m["load-extension"]
	allowed, allowFlag := m["disable-extensions-except"]
	if !loadFlag && !allowFlag && !requireExtensions {
		return true
	}
	want := filepath.Join(workDir, "fingerprint-guard-extension") + "," + filepath.Join(workDir, "claude-session-login-extension")
	return !strings.Contains(workDir, ",") && loaded == want && allowed == want
}

// sameBrowserProfilePath 比较两个 profile 路径（忽略大小写与 /-\ 差异）。
func sameBrowserProfilePath(a, b string) bool {
	a = strings.TrimSpace(strings.ReplaceAll(a, "/", "\\"))
	b = strings.TrimSpace(strings.ReplaceAll(b, "/", "\\"))
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// browserProxyPortFromURL 从 socks5://host:port / host:port 中取端口。
func browserProxyPortFromURL(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	raw = strings.TrimPrefix(raw, "[")
	if host, port, err := net.SplitHostPort(raw); err == nil {
		_ = host
		p, perr := strconv.Atoi(port)
		return p, perr == nil && p > 0
	}
	// 兜底：最后一个冒号后的数字。
	if i := strings.LastIndex(raw, ":"); i >= 0 {
		if p, err := strconv.Atoi(raw[i+1:]); err == nil && p > 0 {
			return p, true
		}
	}
	return 0, false
}

// browserLaunchMismatch 返回命令行与期望配置不一致的原因；空串表示兼容。
// 校验顺序：user-data-dir → proxy-server → 语言与时区 → fingerprint。
func browserLaunchMismatch(commandLine string, want browserLaunchExpectation) string {
	tokens := tokenizeBrowserCommandLine(commandLine)
	if reason := browserSwitchConflict(tokens); reason != "" {
		return reason
	}
	flags := browserFlagValues(tokens)

	if want.ProfileDir != "" {
		got := flags["user-data-dir"]
		if got == "" || !sameBrowserProfilePath(got, want.ProfileDir) {
			return "浏览器资料目录（--user-data-dir）不匹配"
		}
	}

	if want.ProxyURL != "" {
		wantPort, ok := browserProxyPortFromURL(want.ProxyURL)
		gotProxy := flags["proxy-server"]
		if !ok || gotProxy == "" {
			return fmt.Sprintf("缺少 --proxy-server（期望 %s），该进程可能直连", want.ProxyURL)
		}
		gotPort, gotOK := browserProxyPortFromURL(gotProxy)
		if !gotOK || gotPort != wantPort || !strings.EqualFold(gotProxy, want.ProxyURL) {
			return fmt.Sprintf("--proxy-server 与当前沙箱不匹配（期望 %s）", want.ProxyURL)
		}
	}

	if bypass, ok := flags["proxy-bypass-list"]; ok && bypass != browserProxyBypassList {
		return "代理绕过列表不匹配"
	}
	if want.Lang != "" {
		gotLang := strings.TrimSpace(flags["lang"])
		if gotLang == "" || !strings.EqualFold(gotLang, want.Lang) {
			return "界面语言（--lang）不匹配"
		}
	}
	if want.AcceptLang != "" && !strings.EqualFold(strings.TrimSpace(flags["accept-lang"]), want.AcceptLang) {
		return "网页请求语言（--accept-lang）不匹配"
	}
	// Clearing a previously assigned timezone also requires a fresh process.
	if (want.Lang != "" || want.Timezone != "") && strings.TrimSpace(flags["fingerprint-timezone"]) != want.Timezone {
		return "时区（--fingerprint-timezone）不匹配"
	}

	if want.Seed != "" {
		gotSeed := strings.TrimSpace(flags["fingerprint"])
		if gotSeed != want.Seed {
			return "指纹种子（--fingerprint）不匹配"
		}
	}

	return ""
}

// A launch mismatch must not silently discard the user's open tabs.
func browserReuseError(commandLine string, want browserLaunchExpectation) error {
	if strings.TrimSpace(commandLine) == "" {
		return fmt.Errorf("sbx: 无法读取浏览器进程命令行，已保留窗口，请检查权限后重试")
	}
	if mismatch := browserLaunchMismatch(commandLine, want); mismatch != "" {
		return fmt.Errorf("sbx: 当前浏览器与沙箱设置不一致（%s）。已保留原窗口，请保存工作并关闭此沙箱的所有浏览器窗口，再从 Lee Sandbox 打开浏览器", mismatch)
	}
	return nil
}

// browserLaunchCompatible 是 browserLaunchMismatch 的布尔包装。
func browserLaunchCompatible(commandLine string, want browserLaunchExpectation) bool {
	return browserLaunchMismatch(commandLine, want) == ""
}

// newWindowBrowserArgs 构造“新窗口/单实例转发失败后的兜底新进程”参数。
// 即使 Chromium 单实例转发失败而真的拉起第二个进程，也必须带代理、语言、
// 种子与安全开关，避免无代理兜底进程直连。
func newWindowBrowserArgs(profileDir, proxyURL, lang, accept, seed, timezone string) []string {
	args := []string{
		"--user-data-dir=" + profileDir,
		"--profile-directory=Default",
		"--new-window",
		"--disable-component-update",
		"--disable-quic", "--disable-non-proxied-udp", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-features=DirectSockets",
		"--proxy-bypass-list=" + browserProxyBypassList,
	}
	if proxyURL != "" {
		args = append(args, "--proxy-server="+proxyURL)
	}
	args = appendBrowserLocaleArgs(args, lang, accept, timezone)
	if seed != "" {
		args = append(args, "--fingerprint="+seed)
	}
	args = append(args, "about:blank")
	return args
}

// browserDataPlaneGateError 把失败的数据面探测结果转成明确的
// proxy_unavailable 错误与恢复建议；OK 时返回 nil。
func browserDataPlaneGateError(dp GuestDataPlaneResult) error {
	if dp.OK() {
		return nil
	}
	if dp.ErrorClass == "origin_rejected" {
		return fmt.Errorf("sbx: origin_rejected: %s。此次未打开浏览器，请稍后重试", dp.Detail)
	}
	detail := strings.TrimSpace(dp.Detail)
	if detail == "" {
		detail = strings.TrimSpace(dp.ErrorClass)
	}
	if detail == "" {
		detail = "浏览器 SOCKS 数据面探测失败"
	}
	return fmt.Errorf(
		"sbx: proxy_unavailable: 浏览器代理数据面不可用（%s）。浏览器不会绕过代理直连；请检查代理内核/节点状态与端口，切换可用线路或重启代理后再打开浏览器",
		detail)
}
