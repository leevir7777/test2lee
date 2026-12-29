package sbx

// R7-P1-09：宿主浏览器外链白名单强制校验。
//
// 可由沙箱、插件（ui/openUrl）、账号/OAuth 流程触发的宿主打开 URL，必须命中
// 显式白名单（固定文档链接、loopback 本地管理面、插件 manifest 声明的
// openUrls 模式）。非白名单 URL 拒绝并记录审计决策，避免被诱导打开任意
// 钓鱼/恶意站点或 file:/javascript: 协议。
//
// 实际执行侧（hostbridge 的 ui/openUrl 处理、workbench 宿主工具 API、
// desktop/windows/MainWindow.cs 的 Process.Start）需要在“打开前”调用
// ValidateHostOpenURL；本文件提供可单测的纯校验与审计结构。C# 侧建议见
// rc7-impl/B-browser-implementation.md。

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// HostOpenRequest 描述一次宿主打开 URL 请求的来源上下文。
type HostOpenRequest struct {
	URL      string
	Source   string // 如 plugin:<id> / sandbox / account-oauth / desktop:appReference
	PluginID string
}

// HostOpenDecision 是一次校验/审计记录。
type HostOpenDecision struct {
	Allowed  bool
	Reason   string
	URL      string
	Source   string
	PluginID string
	At       string
}

// DefaultHostOpenAllowlist 是固定允许的宿主外链：项目文档/仓库与本机管理面。
// 插件自身声明的 openUrls 应作为额外 pattern 传入（见 hostbridge manifest）。
func DefaultHostOpenAllowlist() []string {
	return []string{
		"https://github.com/leevir7777/Lee-sandbox/",
		"http://127.0.0.1",
		"http://localhost",
	}
}

// ValidateHostOpenURL 校验单个 URL 是否命中允许模式。allowed 为 nil 时使用
// 默认固定白名单。支持的 pattern：
//   - https://host/path 或 https://host/path/*（路径前缀，* 为通配）；
//   - http://127.0.0.1 / http://localhost（任意端口与路径，本机管理面）；
//   - *.example.com 主机后缀通配。
func ValidateHostOpenURL(raw string, allowed []string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("宿主打开 URL 为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("宿主打开 URL 解析失败: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("仅允许 http/https 外链，拒绝协议 %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("宿主打开 URL 缺少主机")
	}
	if u.User != nil {
		return errors.New("宿主打开 URL 不允许携带 userinfo（用户名/密码）")
	}
	reqHost := strings.ToLower(u.Hostname())
	reqPort := u.Port()

	if len(allowed) == 0 {
		allowed = DefaultHostOpenAllowlist()
	}
	for _, pattern := range allowed {
		if hostPatternMatches(u, reqHost, reqPort, pattern) {
			return nil
		}
	}
	return fmt.Errorf("URL 不在宿主打开白名单(allowlist)内，已拒绝: %s", raw)
}

// hostPatternMatches 判断请求 URL 是否匹配单个允许 pattern。
func hostPatternMatches(u *url.URL, reqHost, reqPort, pattern string) bool {
	p, err := url.Parse(strings.TrimSpace(pattern))
	if err != nil || p.Host == "" {
		return false
	}
	if !strings.EqualFold(p.Scheme, u.Scheme) {
		return false
	}
	ph := strings.ToLower(p.Hostname())

	// 显式端口必须一致；pattern 未写端口（含 loopback 任意端口）则不限制。
	if p.Port() != "" && p.Port() != reqPort {
		return false
	}

	hostOK := false
	if strings.HasPrefix(ph, "*.") {
		suffix := strings.TrimPrefix(ph, "*.")
		hostOK = reqHost == suffix || strings.HasSuffix(reqHost, "."+suffix)
	} else {
		hostOK = reqHost == ph
	}
	if !hostOK {
		return false
	}

	pp := p.Path
	if pp == "" || pp == "/" {
		return true
	}
	reqPath := u.Path
	if strings.HasSuffix(pp, "*") {
		prefix := strings.TrimSuffix(pp, "*")
		return strings.HasPrefix(reqPath, prefix)
	}
	if reqPath == pp {
		return true
	}
	dirPrefix := strings.TrimSuffix(pp, "/") + "/"
	return strings.HasPrefix(reqPath, dirPrefix)
}

// ValidateAndAuditHostOpenURL 校验并产出审计决策；audit 非空时同步回调
// （可写日志/审计表）。无论允许与否都返回决策，错误用于调用方拒绝。
func ValidateAndAuditHostOpenURL(req HostOpenRequest, allowed []string, audit func(HostOpenDecision)) (HostOpenDecision, error) {
	if allowed == nil {
		allowed = DefaultHostOpenAllowlist()
	}
	decision := HostOpenDecision{
		URL:      req.URL,
		Source:   req.Source,
		PluginID: req.PluginID,
		At:       now(),
	}
	err := ValidateHostOpenURL(req.URL, allowed)
	if err != nil {
		decision.Allowed = false
		decision.Reason = err.Error()
	} else {
		decision.Allowed = true
		decision.Reason = "allowed"
	}
	if audit != nil {
		audit(decision)
	}
	return decision, err
}
