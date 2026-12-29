package sbx

// R7-P2-04：核心 bypass 规则过宽校验。
//
// BypassRulesJSON 是字符串数组（域名/后缀或 CIDR），最终进入 sing-box/mihomo
// 的直连规则。历史上允许 "*"、"0.0.0.0/0"、"::/0" 或整段公网 CIDR，等于让
// 浏览器/核心绕过代理直连所有目标。这里提供与生成侧同源的纯校验 helper：
//   - 拒绝 "*"、"*.*"、默认路由 0.0.0.0/0、::/0；
//   - CIDR 仅允许私网/RFC1918、回环、链路本地、ULA；
//   - 域名允许明确主机名与 *.example.com 前缀通配。
//
// 节点服务器自身 IP 的 direct 由核心生成配置时单独追加（singbox.go 中
// `server` 地址的直连规则），不依赖用户在 BypassRulesJSON 里填公网 CIDR，
// 因此本校验不会误伤节点保活。

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

// validateBypassRuleValue 校验单条 bypass 规则。空串视为未设置（跳过）。
func validateBypassRuleValue(raw string) error {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil
	}

	if strings.Contains(v, "/") {
		prefix, err := netip.ParsePrefix(v)
		if err != nil {
			return fmt.Errorf("bypass CIDR %q 非法: %w", v, err)
		}
		addr := prefix.Addr()
		// 默认路由 / 全量地址空间：0.0.0.0/0、::/0，以及 0.0.0.0/8 这类
		// “本网段”大段同样不属于私网 LAN，拒绝。
		if prefix.Bits() == 0 || addr.IsUnspecified() {
			return fmt.Errorf("拒绝默认路由/全量 CIDR %q（仅允许私网/LAN 与明确域名）", v)
		}
		if !isAllowedPrivateBypassPrefix(prefix) {
			return fmt.Errorf("拒绝公网 CIDR %q：浏览器/核心直连仅允许私网/LAN、回环与链路本地地址；公网目标请走代理或改用明确域名白名单", v)
		}
		return nil
	}

	// 域名/主机名。
	if v == "*" || v == "*.*" {
		return fmt.Errorf("拒绝通配全部域名 %q", v)
	}
	if strings.Contains(v, "*") {
		if !strings.HasPrefix(v, "*.") {
			return fmt.Errorf("仅允许 *.example.com 形式的前缀通配，拒绝 %q", v)
		}
	}
	if !validBypassHostname(v) {
		return fmt.Errorf("非法域名/主机名 %q", v)
	}
	// Imported and pre-existing rules must obey the same service locks as
	// the editor, including parent suffixes which would cover a service.
	suffix := NormalizeDomain(v)
	for _, host := range LockedProxyDomains {
		if suffix == host || strings.HasSuffix(suffix, "."+host) || strings.HasSuffix(host, "."+suffix) {
			return fmt.Errorf("域名 %q 已锁定为代理出口，不能设置直连", v)
		}
	}
	// A DIRECT rule for even one of the verification endpoints can
	// compare a host address against itself and misreport isolation.
	if coversExitHost(v) {
		return fmt.Errorf("直连规则 %q 覆盖沙箱出口检测服务，请缩小域名范围", v)
	}
	return nil
}

func coversExitHost(rule string) bool {
	suffix := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rule)), "*.")
	for _, host := range [...]string{"ipinfo.io", "api.ipify.org", "ip.me", "ifconfig.me", "ifconfig.co", "icanhazip.com"} {
		if suffix == host || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// isAllowedPrivateBypassPrefix 判断 CIDR 是否落在允许的本地/私网范围。
func isAllowedPrivateBypassPrefix(p netip.Prefix) bool {
	// Check containment of the whole prefix, not just its input address.
	if !p.IsValid() || p.Addr().Is4In6() {
		return false
	}
	p = p.Masked()
	for _, allowed := range privateBypassNetworks {
		if p.Bits() >= allowed.Bits() && allowed.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

var privateBypassNetworks = [...]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/24"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff02::/16"),
}

// validBypassHostname 做宽松但安全的主机名校验（允许单标签 localhost/intranet）。
func validBypassHostname(h string) bool {
	h = strings.TrimPrefix(strings.ToLower(h), "*.")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '.' {
			return false
		}
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// validateBypassRulesJSON 解析 BypassRulesJSON（[]string）并逐条校验。
// 空字符串或 "[]" 通过；非法 JSON 返回错误。
func validateBypassRulesJSON(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var rules []string
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return fmt.Errorf("BypassRulesJSON 不是合法的字符串数组: %w", err)
	}
	for _, rule := range rules {
		if err := validateBypassRuleValue(rule); err != nil {
			return err
		}
	}
	return nil
}
