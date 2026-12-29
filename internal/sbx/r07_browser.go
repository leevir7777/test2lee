package sbx

// r07_browser.go 是 R07 要求的“浏览器 SOCKS 数据面”独立验证。
//
// Guest 混合入口（HTTP CONNECT + SOCKS5，带认证）与浏览器本地 SOCKS 入口
// （127.0.0.1:BrowserSocks，无认证）是两条不同的数据面。SetKernel 运行态
// 切换必须两者都 verified；本文件提供宿主侧真实 SOCKS5 握手 + TLS + 应答
// 校验的可测实现，不依赖 WSL/公网（目标可指向本地 httptest）。

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// browserProbeTimeout 是单次浏览器 SOCKS 数据面探测的宿主侧预算。
const browserProbeTimeout = 12 * time.Second

// r07BrowserDataPlaneHook 是测试注入点；nil 时走真实 SOCKS5/TLS 探测。
// 测试包 init 会把它默认置为 OK，避免旧的内核切换单测依赖真实浏览器端口。
var r07BrowserDataPlaneHook func(ctx context.Context, sb *Sandbox, ports Ports) GuestDataPlaneResult

// verifyBrowserSOCKSDataPlane 验证浏览器本地 SOCKS 入口能完成 TLS 与受控应答。
func (s *Service) verifyBrowserSOCKSDataPlane(ctx context.Context, sb *Sandbox, ports Ports) GuestDataPlaneResult {
	return s.verifyBrowserSOCKSWithin(ctx, sb, ports, browserProbeTimeout)
}

func (s *Service) verifyBrowserSOCKSWithin(ctx context.Context, sb *Sandbox, ports Ports, budget time.Duration) GuestDataPlaneResult {
	if r07BrowserDataPlaneHook != nil {
		return r07BrowserDataPlaneHook(ctx, sb, ports)
	}
	start := time.Now()
	target := browserProbeTarget()
	res := GuestDataPlaneResult{
		Status:   GuestDataPlaneUnavailable,
		ProxyURL: "socks5://127.0.0.1:" + strconv.Itoa(ports.BrowserSocks),
		ProbedAt: now(),
	}
	if ports.BrowserSocks <= 0 {
		res.ErrorClass = ErrClassUnavailable
		res.Detail = "浏览器 SOCKS 端口未分配"
		return res
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// A transient tunnel stall should not consume the entire launch budget.
	// Retain endpoint, sandbox listener, TLS verification and nonce on every attempt.
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ports.BrowserSocks))
	nonce := browserProbeNonce()
	dp := retrySandboxTransport(pctx, func(attempt context.Context) GuestDataPlaneResult {
		return probeSOCKS5HTTPS(attempt, addr, "", "", target, nonce, nil, budget)
	})
	dp.ElapsedMS = time.Since(start).Milliseconds()
	if dp.ProbedAt == "" {
		dp.ProbedAt = now()
	}
	return dp
}

// probeSOCKS5HTTPS 经指定 SOCKS5 代理访问 HTTPS 目标：
//   - 代理不可达/拒绝连接 → proxy_absent；
//   - SOCKS5 认证失败 → auth_failed；
//   - TLS 证书/握手失败 → tls_failed；
//   - DNS 失败 → dns_failed；超时 → timeout；
//   - 仅完整的受控 HTTPS 响应可用于判定。源站拒绝与代理拒绝分别报告。
//
// tlsConf 为 nil 时使用系统证书校验（生产）；测试可传入自定义 CA 或
// InsecureSkipVerify 配置。
func probeSOCKS5HTTPS(ctx context.Context, socksAddr, user, password, target, expectedNonce string,
	tlsConf *tls.Config, timeout time.Duration) GuestDataPlaneResult {

	res := GuestDataPlaneResult{
		Status:   GuestDataPlaneUnavailable,
		ProxyURL: maskSOCKSURL(socksAddr, user, password),
		ProbedAt: now(),
	}
	if timeout <= 0 {
		timeout = browserProbeTimeout
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(target, "#") {
		res.ErrorClass = ErrClassProtocol
		res.Detail = "浏览器探测需要不含凭据、查询参数或片段的 HTTPS 地址"
		return res
	}
	res.Target = u.String()
	if ctx == nil {
		ctx = context.Background()
	}

	var auth *proxy.Auth
	if user != "" {
		auth = &proxy.Auth{User: user, Password: password}
	}
	dialer, err := proxy.SOCKS5("tcp", socksAddr, auth, &net.Dialer{Timeout: timeout})
	if err != nil {
		res.ErrorClass = ErrClassAuth
		res.Status = GuestDataPlaneFailed
		res.Detail = "SOCKS5 拨号器构造失败：" + err.Error()
		return res
	}

	transport := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			if cd, ok := dialer.(interface {
				DialContext(context.Context, string, string) (net.Conn, error)
			}); ok {
				return cd.DialContext(dctx, network, addr)
			}
			return dialer.Dial(network, addr)
		},
		TLSClientConfig: tlsConf,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		res.ErrorClass = ErrClassProtocol
		res.Detail = "构造探测请求失败：" + err.Error()
		return res
	}
	resp, err := client.Do(req)
	if err != nil {
		class := classifyProxyTransportError(err, "")
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = class
		if errors.Is(err, context.DeadlineExceeded) {
			res.ErrorClass = ErrClassTimeout
		}
		res.Detail = "浏览器 SOCKS 数据面探测失败：" + sanitizeTransportErr(err, socksAddr, user, password)
		return res
	}
	defer resp.Body.Close()
	// A denial is final even when its body is truncated. The official
	// window can present a challenge, but it cannot prove a nonce match.
	res.HTTPStatus = resp.StatusCode
	challenge := strings.EqualFold(resp.Header.Get("cf-mitigated"), "challenge")
	if resp.StatusCode == http.StatusProxyAuthRequired {
		res.Status, res.ErrorClass = GuestDataPlaneFailed, ErrClassAuth
		res.Detail = "代理要求认证（HTTP 407）"
		return res
	}
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && (!challenge || expectedNonce != "")) {
		res.Status, res.ErrorClass = GuestDataPlaneFailed, "origin_rejected"
		res.Detail = fmt.Sprintf("代理和 TLS 已连通，探测站点拒绝请求或限流（HTTP %d）", resp.StatusCode)
		return res
	}
	if resp.StatusCode >= 500 {
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassUpstream
		res.Detail = fmt.Sprintf("浏览器 SOCKS 上游返回 HTTP %d", resp.StatusCode)
		return res
	}
	const maxProbeBody = 1 << 20
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody+1))
	// Only the complete interactive page is eligible for a hand-off to
	// the official window. A known refusal survives body and deadline errors.
	if resp.StatusCode == http.StatusForbidden && (readErr != nil || len(body) > maxProbeBody || len(body) == 0) {
		res.Status, res.ErrorClass = GuestDataPlaneFailed, "origin_rejected"
		res.Detail = "代理和 TLS 已连通，站点返回 HTTP 403，未取得完整的交互验证页面"
		return res
	}
	if readErr != nil {
		res.Status, res.ErrorClass = GuestDataPlaneFailed, ErrClassUpstream
		if ctx.Err() != nil || errors.Is(readErr, context.DeadlineExceeded) {
			res.ErrorClass = classifyProxyTransportError(readErr, "")
		}
		res.Detail = fmt.Sprintf("探测站点的应答不完整（HTTP %d）", resp.StatusCode)
		return res
	}
	if len(body) > maxProbeBody {
		res.Status, res.ErrorClass = GuestDataPlaneFailed, ErrClassResponseMismatch
		res.Detail = "探测站点的应答超出长度限制"
		return res
	}
	if expectedNonce != "" && (challenge || !strings.Contains(string(body), expectedNonce)) {
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassResponseMismatch
		res.Detail = "浏览器 SOCKS 应答未包含期望 nonce（HTTP " + fmt.Sprintf("%d", resp.StatusCode) + "）"
		return res
	}
	res.Status = GuestDataPlaneOK
	res.ErrorClass = ""
	res.ResponseMatched = true
	res.Detail = fmt.Sprintf("代理传输层已连通（HTTP %d，%d 字节）", resp.StatusCode, len(body))
	if challenge {
		res.InteractiveChallenge = true
		res.Detail = "已通过代理建立 TLS 连接，网站要求交互验证，请在官方窗口继续"
	}
	return res
}

func (dp GuestDataPlaneResult) launchNotice(language string) string {
	var parts []string
	if language == "en-US" {
		if dp.Attempts > 1 {
			parts = append(parts, fmt.Sprintf("Proxy check succeeded on attempt %d using the same route.", dp.Attempts))
		}
		if dp.InteractiveChallenge {
			parts = append(parts, "The site requested an interactive check. Complete it in the official window if prompted.")
		}
		return strings.Join(parts, " ")
	}
	if dp.Attempts > 1 {
		parts = append(parts, fmt.Sprintf("同一条线路第 %d 次探测成功。", dp.Attempts))
	}
	if dp.InteractiveChallenge {
		parts = append(parts, "站点要求交互验证。如出现提示，请在官方窗口内完成。")
	}
	return strings.Join(parts, "")
}

// maskSOCKSURL 生成不含密码的 SOCKS URL 展示串。
func maskSOCKSURL(addr, user, password string) string {
	if user == "" {
		return "socks5://" + addr
	}
	return "socks5://" + user + ":***@" + addr
}

// sanitizeTransportErr 去掉错误文本中可能出现的代理凭据。
func sanitizeTransportErr(err error, addr, user, password string) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if password != "" {
		s = strings.ReplaceAll(s, password, "***")
	}
	if user != "" && addr != "" {
		s = strings.ReplaceAll(s, user+":"+password+"@"+addr, user+":***@"+addr)
	}
	return s
}

// errSOCKS5Auth 是测试/分类用的哨兵错误，便于断言 SOCKS5 认证失败分类。
var errSOCKS5Auth = errors.New("socks5 authentication failed")

// retrySandboxTransport is for idempotent health probes, never for user
// submissions. A cancellation, identity/authentication or certificate failure
// must not be masked by a later response.
func retrySandboxTransport(ctx context.Context, probe func(context.Context) GuestDataPlaneResult) GuestDataPlaneResult {
	var result GuestDataPlaneResult
	var firstFailure string
	for i := 0; i < 3; i++ {
		if ctx.Err() != nil {
			break
		}
		attempt := ctx
		cancel := func() {}
		if i < 2 {
			budget := 4 * time.Second
			if end, ok := ctx.Deadline(); ok && time.Until(end) < budget {
				budget = time.Until(end)
			}
			attempt, cancel = context.WithTimeout(ctx, budget)
		}
		result = probe(attempt)
		cancel()
		result.Attempts = i + 1
		result.FirstErrorClass = firstFailure
		if result.ErrorClass == "origin_rejected" {
			return result
		}
		if ctx.Err() != nil {
			break
		}
		if result.OK() || (result.ErrorClass != ErrClassTimeout && result.ErrorClass != ErrClassUpstream) {
			return result
		}
		if i == 2 {
			return result
		}
		if firstFailure == "" {
			firstFailure = result.ErrorClass
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(i+1) * 100 * time.Millisecond):
		}
	}
	if err := ctx.Err(); err != nil {
		result.Status = GuestDataPlaneFailed
		result.ResponseMatched = false
		result.ErrorClass = ErrClassCancelled
		result.Detail = "已取消代理检查"
		if errors.Is(err, context.DeadlineExceeded) {
			result.ErrorClass = ErrClassTimeout
			result.Detail = "当前沙箱的代理检查超时，请检查节点或切换线路"
		}
	}
	return result
}
