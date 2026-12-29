package sbx

// guest_proxy_contract.go 是 P0-01 的单一协议契约：
//
// 两个宿主内核（sing-box 1.13.x 与 mihomo）的 Guest 入口都是同一个带认证的
// mixed 监听器——同一个端口同时讲 HTTP CONNECT 与 SOCKS5。所有需要给 Guest
// 生成代理 URL / 环境变量 / 探测目标的地方（/etc/profile.d、Claude 预检、
// 终端启动、SetKernel 数据面校验）都必须从 GuestProxySpec 取，不再各自硬编码
// http://user:pass@host:port。
//
// 错误分类常量同时用于 Guest curl 探测、strict 出口探针与内核切换结果，
// 便于在错误文本与 JSON 结构中辨认；旧的 State 字符串字段保持不变。

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// GuestProxySchemeHTTP 是 HTTP CONNECT 代理 URL 的 scheme。
	GuestProxySchemeHTTP = "http"
	// GuestProxySchemeSOCKS5H 是远端 DNS（socks5h）URL 的 scheme。
	GuestProxySchemeSOCKS5H = "socks5h"

	// GuestInboundTag 是两个内核共用的 Guest 入口 tag/name。
	GuestInboundTag = "vm-socks-in"

	// Guest 数据面探测结果状态。
	GuestDataPlaneOK          = "ok"
	GuestDataPlaneFailed      = "failed"
	GuestDataPlaneUnavailable = "unavailable"
	GuestDataPlaneSkipped     = "skipped"
	GuestDataPlaneCancelled   = "cancelled" // 探测被请求 ctx 取消（未得到确定性结论，严格闸门不提交）
	GuestDataPlaneTimeout     = "timeout"   // 探测超时（严格闸门不提交）

	// 统一错误分类（写入 ErrorClass / 错误文本）。
	ErrClassProtocol         = "protocol_error"       // 代理协议应答异常（不是合法 HTTP/SOCKS 应答等）
	ErrClassAuth             = "auth_failed"          // 正确凭据被代理拒绝（407 / SOCKS 认证失败）
	ErrClassAuthRequired     = "auth_required"        // 未带凭据时被要求认证（匿名挑战，正向证据）
	ErrClassAuthOpen         = "auth_open"            // 匿名或错误凭据竟被接受：代理未强制认证
	ErrClassResponseMismatch = "response_mismatch"    // 正确凭据 TLS 成功，但应答/nonce 与受控目标不符
	ErrClassDNS              = "dns_failed"           // 目标域名解析失败
	ErrClassTLS              = "tls_failed"           // TLS 握手/证书校验失败
	ErrClassUpstream         = "upstream_unreachable" // 上游节点/目标不可达（连接重置、5xx 等）
	ErrClassProxyAbsent      = "proxy_absent"         // 代理端口没监听/拒绝连接
	ErrClassTimeout          = "timeout"              // 探测超时
	ErrClassCancelled        = "cancelled"            // 探测被取消
	ErrClassUnavailable      = "probe_unavailable"    // Guest 未运行/无法执行探测，不是“流量失败”
)

// guestProbeNonceEnv 是受控 HTTPS 目标期望回显的随机 nonce 环境变量。
// 设置后，正确凭据探测必须在响应体中包含该 nonce，否则判 response_mismatch。
const guestProbeNonceEnv = "LEE_SANDBOX_GUEST_PROBE_NONCE"

// guestBrowserProbeTargetEnv / NonceEnv 是浏览器 SOCKS 数据面的受控目标。
const (
	guestBrowserProbeTargetEnv = "LEE_SANDBOX_BROWSER_PROBE_TARGET"
	guestBrowserProbeNonceEnv  = "LEE_SANDBOX_BROWSER_PROBE_NONCE"
)

// guestProbeTargetDefault 是生产路径里 Guest 数据面验证使用的合法受控 HTTPS
// 目标。返回 401/403/404 等非 5xx 都证明 CONNECT + 认证 + TLS + DNS 链路通。
// 可用 LEE_SANDBOX_GUEST_PROBE_TARGET 覆盖（例如本机受控端点）。
const guestProbeTargetDefault = "https://api.anthropic.com/"

// GuestProxySpec 描述一个沙箱 Guest 代理入口的完整契约。Host 是 Guest 访问
// 宿主用的地址（WSL NAT 模式为网关 IP，镜像/回环模式为 127.0.0.1），Port 是
// Ports.VMSocks。HTTPURL 与 SOCKS5URL 指向同一个 mixed 端口，凭据相同。
type GuestProxySpec struct {
	Kernel   string `json:"kernel,omitempty"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	// Password 不进 JSON：该结构可能被日志/报告序列化，密码只在内存与
	// URL 构造时使用；需要脱敏展示时用 SanitizedURL / Masked。
	Password string `json:"-"`

	// HTTPURL 是带认证的 HTTP 代理 URL，用于 HTTP(S)_PROXY。
	// 自定义 MarshalJSON 会把其中的密码掩码；直接 json.Marshal 不会泄漏明文。
	HTTPURL string `json:"http_url"`
	// SOCKS5URL 是带认证的 socks5h URL，用于只支持 SOCKS 的工具/ALL_PROXY。
	SOCKS5URL string `json:"socks5h_url"`
	// ALLURL 写入 ALL_PROXY/all_proxy。mixed 入口同样支持 HTTP CONNECT，
	// 默认与 HTTPURL 一致；需要 SOCKS 时可显式设为 SOCKS5URL。
	ALLURL string `json:"all_proxy_url,omitempty"`
}

// GuestProxySpecMasked 是对外（API/UI/诊断/日志）的脱敏契约结构。
// URL 中的密码一律为 ***，只暴露 host/port/user 与“是否配置了密码”。
type GuestProxySpecMasked struct {
	Kernel      string `json:"kernel,omitempty"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	PasswordSet bool   `json:"password_set,omitempty"`
	HTTPURL     string `json:"http_url"`
	SOCKS5URL   string `json:"socks5h_url"`
	ALLURL      string `json:"all_proxy_url,omitempty"`
}

// Masked 返回可安全序列化/展示的脱敏结构。
func (g GuestProxySpec) Masked() GuestProxySpecMasked {
	return GuestProxySpecMasked{
		Kernel:      g.Kernel,
		Host:        g.Host,
		Port:        g.Port,
		Username:    g.Username,
		PasswordSet: g.Password != "",
		HTTPURL:     maskProxyURL(g.HTTPURL),
		SOCKS5URL:   maskProxyURL(g.SOCKS5URL),
		ALLURL:      maskProxyURL(g.ALLURL),
	}
}

// MarshalJSON 保证即使调用方直接序列化 GuestProxySpec（例如整份诊断报告、
// API 响应或测试日志），URL 中的密码也不会进入 JSON 文本。
func (g GuestProxySpec) MarshalJSON() ([]byte, error) {
	return json.Marshal(g.Masked())
}

// String 让 fmt.Sprintf("%v"/"%+v") 与日志中的默认格式化走脱敏路径。
func (g GuestProxySpec) String() string {
	m := g.Masked()
	return fmt.Sprintf("GuestProxySpec{kernel=%s host=%s port=%d user=%s http=%s socks5=%s all=%s}",
		m.Kernel, m.Host, m.Port, m.Username, m.HTTPURL, m.SOCKS5URL, m.ALLURL)
}

// GoString 让 fmt.Sprintf("%#v") 也不泄漏密码。
func (g GuestProxySpec) GoString() string { return g.String() }

// maskProxyURL 把 URL userinfo 中的密码替换为字面 ***。
// 不用 url.UserPassword 重建，因为 Go 会把 '*' 百分号编码成 %2A，
// 导致日志/诊断里看不到统一的 *** 掩码。这里在原始字符串上做最小替换，
// 同时兼容已百分号编码的用户名/密码。
func maskProxyURL(raw string) string {
	if raw == "" {
		return ""
	}
	hasPass := false
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		if _, ok := u.User.Password(); ok {
			hasPass = true
		}
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		rest := raw[idx+3:]
		if at := strings.Index(rest, "@"); at >= 0 {
			userinfo := rest[:at]
			user := userinfo
			if colon := strings.Index(userinfo, ":"); colon >= 0 {
				user = userinfo[:colon]
			}
			// 只有确实存在密码段（user:pass）时才替换；无密码的 user@host 不动。
			if hasPass || strings.Contains(userinfo, ":") {
				return raw[:idx+3] + user + ":***@" + rest[at+1:]
			}
		}
	}
	return raw
}

// NewGuestProxySpec 从内核名、Guest 可达宿主地址、端口与凭据构造契约。
// host 为空时回退 127.0.0.1（仅用于无法解析网关的场景；调用方在需要严格
// 地址的路径上应先解析 GuestHostAddress）。
func NewGuestProxySpec(kernel, host string, port int, user, password string) GuestProxySpec {
	host = strings.TrimSpace(host)
	if host == "" {
		host = "127.0.0.1"
	}
	spec := GuestProxySpec{
		Kernel:   kernel,
		Host:     host,
		Port:     port,
		Username: user,
		Password: password,
	}
	spec.HTTPURL = guestProxyURL(GuestProxySchemeHTTP, host, port, user, password)
	spec.SOCKS5URL = guestProxyURL(GuestProxySchemeSOCKS5H, host, port, user, password)
	spec.ALLURL = spec.HTTPURL
	return spec
}

func guestProxyURL(scheme, host string, port int, user, password string) string {
	u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(port))}
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}

// GuestProxyURL 生成 Guest 用的带认证 HTTP 代理 URL。这是给只需要一个 URL 的
// 调用方（历史签名兼容）的薄封装；新代码优先使用 GuestProxySpec。
func GuestProxyURL(sb *Sandbox, ports Ports, host string) string {
	if sb == nil {
		return ""
	}
	user, password := vmSocksCredential(sb)
	return NewGuestProxySpec("", host, ports.VMSocks, user, password).HTTPURL
}

// SanitizedURL 返回去掉密码的 HTTP 代理 URL，用于日志/错误/报告。
func (g GuestProxySpec) SanitizedURL() string {
	return maskProxyURL(g.HTTPURL)
}

// SanitizedSOCKSURL / SanitizedAllURL 分别返回其余两个入口的脱敏 URL。
func (g GuestProxySpec) SanitizedSOCKSURL() string { return maskProxyURL(g.SOCKS5URL) }
func (g GuestProxySpec) SanitizedAllURL() string   { return maskProxyURL(g.ALLURL) }

// SanitizeText 把任意错误/日志文本中可能残留的三个带密码 URL 与裸密码替换掉。
// 它用于 curl 错误、wsl 输出、install 错误等可能回显命令行/环境变量的位置。
func (g GuestProxySpec) SanitizeText(s string) string {
	if s == "" {
		return ""
	}
	for _, raw := range []string{g.HTTPURL, g.SOCKS5URL, g.ALLURL} {
		if raw != "" {
			s = strings.ReplaceAll(s, raw, maskProxyURL(raw))
		}
	}
	if g.Password != "" {
		s = strings.ReplaceAll(s, g.Password, "***")
	}
	return s
}

// SanitizedError 返回脱敏后的 error；err 为 nil 时返回 nil。
func (g GuestProxySpec) SanitizedError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(g.SanitizeText(err.Error()))
}

// sanitizeProxyURL 是历史兼容入口：把 URL 中的密码替换成 ***。
func sanitizeProxyURL(raw, host string, port int) string {
	if masked := maskProxyURL(raw); masked != raw {
		return masked
	}
	if raw == "" {
		return ""
	}
	// 兜底：URL 解析失败且没有 scheme 时，按 host:port 形态掩码 userinfo。
	if host != "" && port > 0 {
		if idx := strings.Index(raw, "@"); idx >= 0 {
			schemeEnd := strings.Index(raw, "://")
			if schemeEnd >= 0 {
				return raw[:schemeEnd+3] + "***:***@" + raw[idx+1:]
			}
		}
	}
	return raw
}

// guestProbeTarget 返回生产探测目标；测试可用环境变量覆盖为本地受控端点。
func guestProbeTarget() string {
	if v := strings.TrimSpace(os.Getenv("LEE_SANDBOX_GUEST_PROBE_TARGET")); v != "" {
		return v
	}
	return guestProbeTargetDefault
}

// guestProbeNonce 返回受控目标期望回显的 nonce（可空）。
func guestProbeNonce() string {
	return strings.TrimSpace(os.Getenv(guestProbeNonceEnv))
}

// browserProbeTarget / browserProbeNonce 是浏览器 SOCKS 数据面的受控目标。
func browserProbeTarget() string {
	if v := strings.TrimSpace(os.Getenv(guestBrowserProbeTargetEnv)); v != "" {
		return v
	}
	return guestProbeTargetDefault
}

func browserProbeNonce() string {
	return strings.TrimSpace(os.Getenv(guestBrowserProbeNonceEnv))
}

// GuestDataPlaneResult 是一次 Guest 数据面验证的结构化结果。Status 为
// ok/failed/unavailable/skipped；failed 时 ErrorClass 是上面的 ErrClass* 之一。
type GuestDataPlaneResult struct {
	Attempts             int    `json:"attempts,omitempty"` // Authenticated diagnostic reads, excluding both negative controls.
	FirstErrorClass      string `json:"first_error_class,omitempty"`
	HTTPStatus           int    `json:"http_status,omitempty"`
	InteractiveChallenge bool   `json:"interactive_challenge,omitempty"`
	Status               string `json:"status"`
	ErrorClass           string `json:"error_class,omitempty"`
	// State 保留旧 ClaudeNetworkProbe.State 取值，便于前端/日志对照。
	State  string `json:"state,omitempty"`
	Detail string `json:"detail,omitempty"`
	// ProxyURL 是脱敏后的实际探测入口。
	ProxyURL  string `json:"proxy_url,omitempty"`
	Target    string `json:"target,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms,omitempty"`
	ProbedAt  string `json:"probed_at,omitempty"`

	// 认证负例证据（R07/N15）：
	// AuthRequired 表示匿名探测确实收到代理认证挑战（407/明确认证错误）；
	// AnonymousRejected 表示匿名访问被拒绝；WrongCredsRejected 表示错误凭据被拒绝；
	// ResponseMatched 表示正确凭据拿到了期望应答（配置 nonce 时必须匹配）。
	AuthRequired       bool `json:"auth_required,omitempty"`
	AnonymousRejected  bool `json:"anonymous_rejected,omitempty"`
	WrongCredsRejected bool `json:"wrong_creds_rejected,omitempty"`
	ResponseMatched    bool `json:"response_matched,omitempty"`

	// BrowserSOCKS 是浏览器本地 SOCKS 数据面的独立验证结果（R07/N16）。
	BrowserSOCKS *GuestDataPlaneResult `json:"browser_socks,omitempty"`

	// wrongCredsProbed 是不序列化的内部标记：脚本/钩子确实跑了错凭据请求。
	// 由生产探测路径在解析到 WRONG 段时置位；测试钩子可直接设置
	// WrongCredsRejected 或通过 SetWrongCredsProbed 标记。
	wrongCredsProbed bool `json:"-"`
}

// OK 表示数据面真实可用。
func (r GuestDataPlaneResult) OK() bool { return r.Status == GuestDataPlaneOK }

// Verified 是严格闸门判定：状态必须为 ok，且认证负例与期望应答证据齐全。
// 未执行错误凭据探测（WrongCredsChecked=false）时不强制 WrongCredsRejected，
// 以兼容旧钩子/旧脚本；生产探测始终执行三组请求。
func (r GuestDataPlaneResult) Verified() bool {
	if !r.OK() {
		return false
	}
	if !r.AnonymousRejected {
		return false
	}
	if r.WrongCredsChecked() && !r.WrongCredsRejected {
		return false
	}
	if !r.ResponseMatched {
		return false
	}
	return true
}

// WrongCredsChecked 报告是否真的执行了错误凭据探测。WrongCredsRejected 为
// false 且没有任何错误凭据输出时，视为“未检查”，而不是“错误凭据被接受”。
func (r GuestDataPlaneResult) WrongCredsChecked() bool {
	return r.WrongCredsRejected || r.wrongCredsProbed
}

// SetWrongCredsProbed 标记错误凭据探测确实执行（供测试钩子使用）。
func (r *GuestDataPlaneResult) SetWrongCredsProbed() { r.wrongCredsProbed = true }

// guestProxySpec keeps legacy callers bounded by the guest query deadline.
func (s *Service) guestProxySpec(sb *Sandbox, kernel string) (GuestProxySpec, error) {
	return s.guestProxySpecContext(context.Background(), sb, kernel)
}

// A real guest may use loopback only when its own network probe says so.
// The in-memory kernel simulator has no WSL distribution.
func (s *Service) guestProxySpecContext(ctx context.Context, sb *Sandbox, kernel string) (GuestProxySpec, error) {
	if s.runtime == nil && s.startKernelProxyHook != nil {
		return s.guestProxySpecForHost(sb, kernel, "127.0.0.1")
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return GuestProxySpec{}, fmt.Errorf("未能确认 WSL 运行状态：%w", err)
	}
	if !up {
		return GuestProxySpec{}, errors.New("沙箱未运行，无法确认 Guest 代理地址")
	}
	host, err := s.runtime.GuestHostAddressContext(ctx, sb)
	if err != nil {
		return GuestProxySpec{}, fmt.Errorf("读取 Guest 代理地址失败：%w", err)
	}
	return s.guestProxySpecForHost(sb, kernel, host)
}

// guestProxySpecForHost 用已解析的 host 生成契约（启动/终端路径在 host 解析
// 成功后调用）。
func (s *Service) guestProxySpecForHost(sb *Sandbox, kernel, host string) (GuestProxySpec, error) {
	if strings.TrimSpace(host) == "" {
		return GuestProxySpec{}, errors.New("未确认 Guest 代理地址")
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return GuestProxySpec{}, err
	}
	if ports.VMSocks <= 0 {
		return GuestProxySpec{}, errors.New("sbx: guest proxy port is not allocated")
	}
	user, password := vmSocksCredential(sb)
	return NewGuestProxySpec(kernel, host, ports.VMSocks, user, password), nil
}

// installGuestProxyEnv 是写 Guest profile.d 的统一入口；测试通过
// installGuestProxyEnvHook 注入，避免依赖真实 WSL。
func (s *Service) installGuestProxyEnv(ctx context.Context, sb *Sandbox, spec GuestProxySpec) error {
	if s.installGuestProxyEnvHook != nil {
		return s.installGuestProxyEnvHook(ctx, sb, spec)
	}
	if s.runtime == nil {
		return errors.New("sbx: guest runtime is unavailable; cannot install proxy profile")
	}
	return s.runtime.installClaudeProxyEnvContext(ctx, sb, spec)
}

// rewriteGuestProxyEnv 幂等重写 Guest 代理环境。返回错误供恢复路径决定是否
// degraded；日志与错误文本均经过凭据脱敏。
func (s *Service) rewriteGuestProxyEnv(ctx context.Context, sb *Sandbox, kernel string, log func(string)) error {
	_, err := s.writeCheckedGuestProxyEnv(ctx, sb, kernel, nil, log)
	return err
}

// A check may outlive a gateway or port reassignment. Only write the same
// contract the candidate verified. Restore callers verify the written one.
func (s *Service) writeCheckedGuestProxyEnv(ctx context.Context, sb *Sandbox, kernel string, expected *GuestProxySpec, log func(string)) (GuestProxySpec, error) {
	if log == nil {
		log = func(string) {}
	}
	// Rewriting Guest proxy state is an explicit start/kernel-reconfigure
	// action. Allocate only when the reservation is missing; corrupt records
	// must fail rather than be overwritten.
	if _, err := s.Paths.EnsurePorts(sb.ID); err != nil {
		return GuestProxySpec{}, err
	}
	spec, err := s.guestProxySpecContext(ctx, sb, kernel)
	if err != nil {
		log("未重写 Guest 代理环境：" + err.Error())
		return GuestProxySpec{}, err
	}
	if expected != nil && spec != *expected {
		return GuestProxySpec{}, errors.New("验证期间 Guest 代理地址或配置已更改，请重试")
	}
	if err := s.installGuestProxyEnv(ctx, sb, spec); err != nil {
		safe := spec.SanitizeText(err.Error())
		log("恢复后重写 Guest 代理环境失败：" + safe)
		return GuestProxySpec{}, errors.New(safe)
	}
	return spec, nil
}

// verifyGuestDataPlane 执行候选内核的 Guest 数据面验证。测试钩子优先；生产
// 路径在 Guest 未运行/无法执行时返回 unavailable，而不是伪造成失败或成功。
func (s *Service) verifyGuestDataPlane(ctx context.Context, sb *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
	if s.guestDataPlaneProbeHook != nil {
		return s.guestDataPlaneProbeHook(ctx, sb, spec)
	}
	return s.probeGuestDataPlane(ctx, sb, spec)
}

// probeGuestDataPlane 在真实 Guest 内执行三组受控探测：
// 匿名必须被拒、错误凭据必须被拒、正确凭据必须完成 TLS 校验并拿到期望应答。
// 它只在 Guest 确实运行且命令能执行时给出 failed/ok；执行环境本身不可用
// （无 WSL、runtime 缺失、Guest 未运行、超时无输出、请求被取消）归为
// unavailable/timeout/cancelled，严格闸门一律不提交。
func (s *Service) probeGuestDataPlane(ctx context.Context, sb *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
	start := time.Now()
	target := guestProbeTarget()
	nonce := guestProbeNonce()
	res := GuestDataPlaneResult{
		Status:   GuestDataPlaneUnavailable,
		Target:   target,
		ProxyURL: spec.SanitizedURL(),
		ProbedAt: now(),
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		res.ErrorClass = guestCheckClass(err)
		switch res.ErrorClass {
		case ErrClassTimeout:
			res.Status = GuestDataPlaneTimeout
		case ErrClassCancelled:
			res.Status = GuestDataPlaneCancelled
		}
		res.Detail = "未能确认 WSL 运行状态：" + err.Error()
		return res
	}
	if !up {
		res.ErrorClass = ErrClassUnavailable
		res.Detail = "沙箱未运行或 guest runtime 不可用，未验证 guest 数据面"
		return res
	}
	if spec.Port <= 0 || spec.Host == "" {
		res.ErrorClass = ErrClassUnavailable
		res.Detail = "guest 代理契约不完整（host/port 缺失）"
		return res
	}

	proxyHost := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	noAuthProxy := "http://" + proxyHost
	wrongProxy := guestProxyURL(GuestProxySchemeHTTP, spec.Host, spec.Port, spec.Username, "lee-wrong-"+randomHex(6))
	script := guestDataPlaneCurlScript(proxyHost, noAuthProxy, wrongProxy, spec.HTTPURL, target, nonce)

	// ctx 取消时必须真正杀掉并回收 guest 执行进程，不能只放弃等待。
	// At most two 3s local controls, 4/7/10s HTTPS reads and 600ms
	// backoff, with time for the guest to start. Earlier callers' deadlines
	// still cancel the underlying WSL command.
	probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, execErr := s.rootExecGuest(probeCtx, sb, script)
	res.ElapsedMS = time.Since(start).Milliseconds()

	if probeCtx.Err() == context.Canceled {
		res.Status = GuestDataPlaneCancelled
		res.ErrorClass = ErrClassCancelled
		res.Detail = "guest 数据面探测被取消（底层执行已终止）"
		return res
	}
	if probeCtx.Err() == context.DeadlineExceeded {
		res.Status = GuestDataPlaneTimeout
		res.ErrorClass = ErrClassTimeout
		res.Detail = "guest 数据面探测超时（未得到确定性结果）"
		return res
	}
	if execErr != nil && strings.TrimSpace(out) == "" {
		res.ErrorClass = ErrClassUnavailable
		res.Detail = "guest 内探测命令无法执行：" + spec.SanitizeText(execErr.Error())
		return res
	}

	sections := parseSectionOutput(out)
	noCode, noRC, noErr := parseCurlProbeLine(sections["NOAUTH"])
	wrongCode, wrongRC, wrongErr := parseCurlProbeLine(sections["WRONG"])
	auCode, auRC, auErr, auBody := parseCurlProbeBody(sections["AUTH"])
	res.Attempts, auErr = guestProbeAttempts(auErr)

	wrongRan := strings.TrimSpace(sections["WRONG"]) != "" || wrongCode != "" || wrongRC != ""
	probeIn := guestProbeInput{
		NoConnect:     controlConnectCode(sections["NOAUTH"]),
		WrongConnect:  controlConnectCode(sections["WRONG"]),
		NoCode:        noCode,
		NoRC:          noRC,
		NoErr:         noErr,
		WrongCode:     wrongCode,
		WrongRC:       wrongRC,
		WrongErr:      wrongErr,
		AuthCode:      auCode,
		AuthRC:        auRC,
		AuthErr:       auErr,
		AuthBody:      auBody,
		ExpectedNonce: nonce,
		WrongProbeRan: wrongRan,
	}
	verdict := classifyGuestProbe(probeIn)
	res.State = verdict.State
	res.AuthRequired = verdict.AuthRequired
	res.AnonymousRejected = verdict.AnonymousRejected
	res.WrongCredsRejected = verdict.WrongCredsRejected
	res.ResponseMatched = verdict.ResponseMatched
	// 只要 WRONG 段确实执行，就标记“已检查错误凭据”；是否被拒由
	// WrongCredsRejected 表达（被接受时分类器已判 auth_open）。
	if wrongRan {
		res.SetWrongCredsProbed()
	}

	switch {
	case verdict.AuthOK:
		res.Status = GuestDataPlaneOK
		res.ErrorClass = ""
		res.Detail = "匿名/错误凭据均被拒，正确凭据经 TLS 校验拿到期望应答（HTTP " + auCode + "）"
		return res
	case verdict.Class == ErrClassAuthOpen:
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassAuthOpen
		res.Detail = "代理未强制认证：匿名或错误凭据竟得到应答（HTTP " + auCode + "）；" +
			spec.SanitizeText(auErr)
	case verdict.State == "proxy_auth_failed":
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassAuth
		res.Detail = "guest 代理认证失败（HTTP 407）：" + sanitizeCurlError(auErr, spec)
	case verdict.State == "proxy_absent":
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassProxyAbsent
		res.Detail = "guest 连不到代理端口：" + sanitizeCurlError(auErr, spec)
	case verdict.State == "dns_failed":
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassDNS
		res.Detail = "代理可达但 guest 内 DNS 解析失败：" + sanitizeCurlError(auErr, spec)
	case verdict.State == "tls_failed":
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassTLS
		res.Detail = "经代理的 TLS 握手/证书校验失败：" + sanitizeCurlError(auErr, spec)
	case verdict.State == "protocol_error":
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassProtocol
		res.Detail = "代理协议应答异常：" + sanitizeCurlError(auErr, spec)
	case verdict.State == "response_mismatch":
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = ErrClassResponseMismatch
		res.Detail = "正确凭据 TLS 成功但响应与期望 nonce/固定应答不符：" + sanitizeCurlError(auErr, spec)
	case verdict.State == "upstream_unreachable":
		res.Status = GuestDataPlaneFailed
		if verdict.Class == ErrClassTimeout {
			res.ErrorClass = ErrClassTimeout
		} else {
			res.ErrorClass = ErrClassUpstream
		}
		res.Detail = "代理上游不可达：" + sanitizeCurlError(auErr, spec)
	default:
		res.Status = GuestDataPlaneFailed
		res.ErrorClass = verdict.Class
		if res.ErrorClass == "" {
			res.ErrorClass = ErrClassUpstream
		}
		res.Detail = fmt.Sprintf("guest 数据面探测失败（RC=%s HTTP=%s）：%s", auRC, auCode, sanitizeCurlError(auErr, spec))
	}
	return res
}

// sanitizeCurlError 去掉 curl 错误文本里的代理凭据（三个 URL 与裸密码）。
func sanitizeCurlError(s string, spec GuestProxySpec) string {
	return strings.TrimSpace(spec.SanitizeText(s))
}

// parseCurlProbeBody 在 parseCurlProbeLine 基础上额外提取 BODY=...__LEE_BODY_END__。
func parseCurlProbeBody(line string) (httpCode, rc, errLine, body string) {
	// The guest uses one hex field so that multiline HTML or a server
	// supplied "RC=" / section marker cannot alter the transport evidence.
	if prefix, rest, ok := strings.Cut(line, " BODY_HEX="); ok {
		encoded, meta, ok := strings.Cut(rest, " RC=")
		if !ok || len(encoded) > 2*8192 {
			return "000", "125", "invalid probe frame", ""
		}
		raw, err := hex.DecodeString(encoded)
		if err != nil {
			return "000", "125", "invalid response frame", ""
		}
		httpCode, rc, errLine = parseCurlProbeLine(prefix + " RC=" + meta)
		if rc == "" {
			return "000", "125", "incomplete probe frame", ""
		}
		return httpCode, rc, errLine, string(raw)
	}
	httpCode, rc, errLine = parseCurlProbeLine(line)
	if i := strings.Index(line, "BODY="); i >= 0 {
		rest := line[i+len("BODY="):]
		if j := strings.Index(rest, "__LEE_BODY_END__"); j >= 0 {
			body = rest[:j]
		} else {
			body = rest
		}
	}
	return
}

// Only the outer shell sees the script. Pass it to the workspace shell over
// stdin, and use a second pipe for curl's config. Neither command line
// contains the proxy URL. The caller still gets the actual curl exit status.
const guestProbePrelude = `umask 077
lee_probe_err=$(mktemp /tmp/lee-probe.XXXXXXXXXX) || exit 125
trap 'rm -f -- "$lee_probe_err"' EXIT
probe() {
  printf '%s\n' "$1" | runuser -u workspace -- env -i HOME=/workspace PATH=/usr/bin:/bin /bin/bash --noprofile --norc -s 2>"$lee_probe_err"
  rc=$?
  err=$(tail -c 400 "$lee_probe_err" 2>/dev/null | tr '\n' ' ')
  printf ' RC=%s ERR=%s\n' "$rc" "$err"
}
`

func guestProbeCurl(proxy, target, options string) string {
	if !strings.HasPrefix(proxy, "http://") || strings.ContainsAny(proxy, "\r\n\"\\") {
		return "exit 125"
	}
	return `printf 'proxy = "%s"\n' ` + shQuote(proxy) + ` | curl -q --config - --noproxy '' -sS ` + options + " -- " + shQuote(target)
}

func guestProbeStep(name, script string) string {
	return "echo \"@@" + name + "@@\"\nprobe " + shQuote(script) + "\n"
}

func guestProbeAttempts(message string) (int, string) {
	const prefix = "LEE_ATTEMPTS="
	i := strings.LastIndex(message, prefix)
	if i < 0 || (i > 0 && message[i-1] != ' ') {
		return 0, message
	}
	n, err := strconv.Atoi(strings.TrimSpace(message[i+len(prefix):]))
	if err != nil || n < 1 || n > 4 {
		return 0, message
	}
	return n, strings.TrimSpace(message[:i])
}

// Retry only this read-only diagnostic GET. The final status is the only
// one printed to stdout. Never retry a proxy refusal or certificate error.
func guestProbeRead(command string, attempts int) string {
	return guestProbeReadPlan(command, attempts, "", "")
}

func guestProbeReadPlan(command string, attempts int, beforeRead, afterRead string) string {
	return fmt.Sprintf(`(
last_error=$(mktemp /tmp/lee-read.XXXXXXXXXX) || exit 125
trap 'rm -f -- "$last_error"' EXIT
attempt=1
max_attempts=%d
split_middle=0
lee_samples=
while :; do
  %s
  rc=0
  code=$( { %s; } 2>"$last_error") || rc=$?
  %s
  if [ "$attempt" -ge "$max_attempts" ]; then break; fi
  case "$rc:${code%%%% *}" in
    28:000|52:000|0:502|0:503|0:504) ;;
    *) break ;;
  esac
  if %t; then
    case "$code" in
      *[!0-9.\ ]*) lee_samples=invalid ;;
      *) lee_samples="${lee_samples}$budget $code RC=$rc;" ;;
    esac
  fi
  attempt=$((attempt+1))
  sleep 0.3
done
printf '%%s' "$code"
tail -c 320 "$last_error" >&2
if [ -n "$lee_samples" ]; then printf ' LEE_READS=%%s' "$lee_samples" >&2; fi
printf ' LEE_ATTEMPTS=%%s\n' "$attempt" >&2
exit "$rc"
)`, attempts, beforeRead, command, afterRead, afterRead != "")
}

// The local CONNECT often succeeds immediately even when the upstream
// TLS handshake is slow. Give subsequent read-only attempts more time
// within the parent deadline, without retrying auth or certificate errors.
func guestTimedRead(proxy, target, output string, seconds [3]int) string {
	setup := fmt.Sprintf(`case "$attempt" in 1) budget=%d ;; 2) budget=%d ;; *) budget=%d ;; esac
`, seconds[0], seconds[1], seconds[2])
	return guestProbeRead(setup+guestProbeCurl(proxy, target, `--max-time "$budget" `+output), len(seconds))
}

func guestProxyControlProbes(noAuthProxy, wrongProxy, target string) string {
	const opts = "--max-time 3 -o /dev/null -w '%{http_code} CONNECT=%{http_connect}'"
	return guestProbePrelude +
		guestProbeStep("NOAUTH", guestProbeCurl(noAuthProxy, target, opts)) +
		guestProbeStep("WRONG", guestProbeCurl(wrongProxy, target, opts))
}

// guestDataPlaneCurlScript 生成 guest 内三组 curl 探测：
// 匿名（@@NOAUTH@@）、错误凭据（@@WRONG@@）、正确凭据（@@AUTH@@，带响应体）。
// 输出段落标记与 Claude 预检一致（@@NOAUTH@@/@@AUTH@@），新增 @@WRONG@@。
func guestDataPlaneCurlScript(proxyHost, noAuthProxy, wrongProxy, authProxy, target, nonce string) string {
	authCmd := `body=$(mktemp /tmp/lee-body.XXXXXXXXXX) || exit 125
trap 'rm -f -- "$body"' EXIT
` + guestTimedRead(authProxy, target, `-o "$body" -w '%{http_code}'`, [3]int{4, 7, 10}) + `
rc=$?
printf ' BODY_HEX='
head -c 8192 "$body" 2>/dev/null | od -An -v -tx1 | tr -d ' \n'
exit "$rc"`
	return guestProxyControlProbes(noAuthProxy, wrongProxy, target) + guestProbeStep("AUTH", authCmd)
}

// parseCurlProbeLine 从一行 curl 输出中提取 HTTP 状态码、退出码与错误文本。
func parseCurlProbeLine(line string) (httpCode, rc, errLine string) {
	line = strings.TrimSpace(line)
	fields := strings.Fields(line)
	if len(fields) > 0 {
		httpCode = fields[0]
	}
	for _, f := range fields {
		if strings.HasPrefix(f, "RC=") {
			rc = strings.TrimPrefix(f, "RC=")
		}
	}
	if idx := strings.Index(line, "ERR="); idx >= 0 {
		errLine = strings.TrimSpace(line[idx+4:])
	}
	return
}

// Only trust the fixed write-out prefix from the two body-free control
// probes. Never infer a CONNECT denial from an origin status or curl text.
func controlConnectCode(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 3 || len(fields[0]) != 3 || !strings.HasPrefix(fields[1], "CONNECT=") || !strings.HasPrefix(fields[2], "RC=") {
		return ""
	}
	return strings.TrimPrefix(fields[1], "CONNECT=")
}

// guestProbeInput 是一次受控 HTTPS 数据面验证的三组 curl 结果：
// 匿名、错误凭据、正确凭据（含响应体，用于 nonce/固定应答校验）。
type guestProbeInput struct {
	NoConnect, WrongConnect             string
	NoCode, NoRC, NoErr                 string
	WrongCode, WrongRC, WrongErr        string
	AuthCode, AuthRC, AuthErr, AuthBody string
	// ExpectedNonce 非空时，正确凭据响应体必须包含它（随机 nonce 回显）。
	ExpectedNonce string
	// WrongProbeRan 表示错误凭据请求确实执行（区别于旧脚本没有该段）。
	WrongProbeRan bool
}

// guestProbeVerdict 是严格分类结果。
type guestProbeVerdict struct {
	State              string
	Class              string
	Reachable          bool
	AuthRequired       bool // 匿名请求收到认证挑战
	AnonymousRejected  bool // 匿名确实被拒（407/明确代理认证错误）
	WrongCredsRejected bool // 错误凭据确实被拒
	ResponseMatched    bool // 正确凭据拿到期望应答（无 nonce 时以收到 HTTP 应答为准）
	AuthOK             bool // 全部通过
}

// proxyAuthChallenge 判断一次 curl 结果是否为代理级认证挑战（407 或明确的
// 代理认证错误文本）。注意：源站返回的 401/403 不算代理挑战。
func proxyAuthChallenge(code, errText string) bool {
	if strings.TrimSpace(code) == "407" {
		return true
	}
	l := strings.ToLower(errText)
	return containsHTTPStatusToken(l, "407") ||
		strings.Contains(l, "proxy authentication required") ||
		strings.Contains(l, "authentication required for proxy") ||
		strings.Contains(l, "received http code 407")
}

// proxyAuthAccepted 判断请求是否在未被代理拒绝的情况下拿到了真实 HTTP 应答
// （curl rc=0；若调用方未解析 rc（空串），只要状态码是真实三位码、不是 000
// 也视为收到应答——状态码本身已足以区分连接失败）。
func proxyAuthAccepted(rc, code string) bool {
	if rc = strings.TrimSpace(rc); rc != "" && rc != "0" {
		return false
	}
	c := strings.TrimSpace(code)
	if len(c) != 3 || c == "000" {
		return false
	}
	return c[0] >= '1' && c[0] <= '5'
}

// classifyGuestProbe 按 R07/N15 严格判定三组探测。
// 判定顺序：正确凭据被拒 → 匿名/错误凭据竟被接受（auth_open）→ 代理缺席 →
// TLS → DNS → 协议异常 → 超时 → 上游不可达 → 成功（含 nonce 校验）。
func classifyGuestProbe(in guestProbeInput) guestProbeVerdict {
	// A transient warning remains on stderr even after curl succeeds. Never
	// turn the last successful authenticated GET into a stale timeout.
	errLower := strings.ToLower(in.AuthErr)
	if in.AuthRC == "0" && proxyAuthAccepted(in.AuthRC, in.AuthCode) {
		errLower = ""
	}
	v := guestProbeVerdict{}

	anonChallenged := proxyAuthChallenge(in.NoCode, in.NoErr)
	wrongChallenged := proxyAuthChallenge(in.WrongCode, in.WrongErr)
	if in.NoConnect != "" {
		anonChallenged = in.NoCode == "000" && in.NoRC == "56" && in.NoConnect == "407"
	}
	if in.WrongConnect != "" {
		// Mihomo challenges an anonymous CONNECT with 407 but rejects
		// incorrect credentials with 403. No origin response may be present.
		wrongChallenged = in.WrongCode == "000" && in.WrongRC == "56" &&
			(in.WrongConnect == "407" || (in.WrongConnect == "403" && anonChallenged))
	}
	authChallenged := proxyAuthChallenge(in.AuthCode, errLower)
	if anonChallenged {
		v.Reachable, v.AuthRequired, v.AnonymousRejected = true, true, true
	}
	if in.WrongProbeRan && wrongChallenged {
		v.WrongCredsRejected = true
	}

	// 1) 正确凭据被代理拒绝：凭据不一致或代理认证异常。
	if authChallenged {
		v.State = "proxy_auth_failed"
		v.Class = ErrClassAuth
		v.Reachable = true
		return v
	}

	// 2) 匿名访问竟拿到真实应答：代理没有强制认证（安全缺陷），不能判 proxy_ok。
	if proxyAuthAccepted(in.NoRC, in.NoCode) && !anonChallenged {
		v.State = "proxy_auth_open"
		v.Class = ErrClassAuthOpen
		v.Reachable = true
		return v
	}
	// 3) 错误凭据竟被接受：同样属于认证未强制/弱凭据。
	if in.WrongProbeRan && proxyAuthAccepted(in.WrongRC, in.WrongCode) && !wrongChallenged {
		v.State = "proxy_auth_open"
		v.Class = ErrClassAuthOpen
		v.Reachable = true
		return v
	}

	// 4) 代理端口本身没连上：优先于 DNS/TLS 判定。
	if !v.Reachable && (strings.Contains(errLower, "connection refused") ||
		strings.Contains(errLower, "failed to connect") ||
		strings.Contains(errLower, "couldn't connect to server")) {
		v.State = "proxy_absent"
		v.Class = ErrClassProxyAbsent
		return v
	}
	v.Reachable = true

	// 5) 传输/TLS/DNS/协议/超时分类（针对正确凭据请求）。
	switch {
	case in.AuthRC == "28" && !strings.Contains(errLower, "certificate"):
		v.State = "upstream_unreachable"
		v.Class = ErrClassTimeout
		return v
	case in.AuthRC == "35" || in.AuthRC == "60" ||
		strings.Contains(errLower, "ssl connect error") ||
		strings.Contains(errLower, "ssl certificate") ||
		strings.Contains(errLower, "certificate problem") ||
		strings.Contains(errLower, "certificate verify failed") ||
		strings.Contains(errLower, "tls handshake"):
		v.State = "tls_failed"
		v.Class = ErrClassTLS
		return v
	case in.AuthRC == "6" ||
		strings.Contains(errLower, "could not resolve host") ||
		strings.Contains(errLower, "name or service not known"):
		v.State = "dns_failed"
		v.Class = ErrClassDNS
		return v
	case strings.Contains(errLower, "proxy protocol") ||
		strings.Contains(errLower, "http/0.9") ||
		strings.Contains(errLower, "malformed") ||
		strings.Contains(errLower, "invalid http response") ||
		strings.Contains(errLower, "received invalid") ||
		strings.Contains(errLower, "unsupported proxy"):
		v.State = "protocol_error"
		v.Class = ErrClassProtocol
		return v
	case in.AuthRC == "28" || strings.Contains(errLower, "timed out") || strings.Contains(errLower, "timeout"):
		v.State = "upstream_unreachable"
		v.Class = ErrClassTimeout
		return v
	}

	// 6) 正确凭据拿到 HTTP 应答：5xx 归上游不可达；其余（2xx/3xx/4xx，含源站
	// 401/403/404）证明 CONNECT+认证+TLS+DNS 链路成立。
	if proxyAuthAccepted(in.AuthRC, in.AuthCode) {
		if strings.HasPrefix(strings.TrimSpace(in.AuthCode), "5") {
			v.State = "upstream_unreachable"
			v.Class = ErrClassUpstream
			return v
		}
		if in.ExpectedNonce != "" && !strings.Contains(in.AuthBody, in.ExpectedNonce) {
			v.State = "response_mismatch"
			v.Class = ErrClassResponseMismatch
			return v
		}
		v.ResponseMatched = true
		// 错误凭据段确实跑过但没被拒（且不是上面的 open 分支）也不能算全绿；
		// 正常情况下上面已拦截，这里仅做防御性判定。
		if in.WrongProbeRan && (!v.AnonymousRejected || !v.WrongCredsRejected) {
			v.State = "proxy_auth_open"
			v.Class = ErrClassAuthOpen
			return v
		}
		v.State = "proxy_ok"
		v.Class = ""
		v.AuthOK = true
		return v
	}

	// 7) 无确定性 HTTP 应答：上游/代理不可达。
	v.State = "upstream_unreachable"
	v.Class = ErrClassUpstream
	return v
}

// classifyGuestCurl 是旧签名的兼容封装（claude_preflight 与历史测试使用）。
// 它不要求错误凭据段；匿名挑战与正确凭据成功的判定与严格分类器一致。
func classifyGuestCurl(noCode, noErr, auCode, auRC, auErr string) (state, class string, reachable, authRequired, authOK bool) {
	v := classifyGuestProbe(guestProbeInput{
		NoCode:   noCode,
		NoErr:    noErr,
		AuthCode: auCode,
		AuthRC:   auRC,
		AuthErr:  auErr,
	})
	return v.State, v.Class, v.Reachable, v.AuthRequired, v.AuthOK
}

// containsHTTPStatusToken reports whether code appears as a standalone numeric
// token, not as a substring of a port, timestamp or address. A naive
// strings.Contains(l, "407") misclassified a TLS error against
// https://127.0.0.1:52407 as auth_failed.
func containsHTTPStatusToken(text, code string) bool {
	for from := 0; from <= len(text)-len(code); {
		i := strings.Index(text[from:], code)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(code)
		beforeOK := start == 0 || text[start-1] < '0' || text[start-1] > '9'
		afterOK := end == len(text) || text[end] < '0' || text[end] > '9'
		if beforeOK && afterOK {
			return true
		}
		from = start + 1
	}
	return false
}

// classifyProxyTransportError 把宿主侧 HTTP/SOCKS 探测的 Go error 与内核日志
// 归类为统一错误分类（strict 探针、egress 检测共用）。
func classifyProxyTransportError(err error, logText string) string {
	// Typed results belong to the current request. Even an ephemeral
	// process may have logged a different request before this one.
	var status exitHTTPError
	switch {
	case errors.Is(err, context.Canceled):
		return ErrClassCancelled
	case errors.Is(err, context.DeadlineExceeded):
		return ErrClassTimeout
	case errors.As(err, &status):
		if status == 407 {
			return ErrClassAuth
		}
		return ErrClassUpstream
	}
	l := strings.ToLower(logText + " " + func() string {
		if err != nil {
			return err.Error()
		}
		return ""
	}())
	switch {
	case containsHTTPStatusToken(l, "407") || strings.Contains(l, "authentication failed") ||
		strings.Contains(l, "proxy auth") || strings.Contains(l, "unauthorized") ||
		strings.Contains(l, "认证失败") || strings.Contains(l, "拒绝认证") ||
		strings.Contains(l, "代理认证") || strings.Contains(l, "凭据"):
		return ErrClassAuth
	case strings.Contains(l, "certificate") || strings.Contains(l, "x509") || strings.Contains(l, "证书") || strings.Contains(l, "curl: (60)") || strings.Contains(l, "curl: (35)"):
		return ErrClassTLS
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) || strings.Contains(l, "curl: (28)") || strings.Contains(l, "timed out") || strings.Contains(l, "deadline exceeded") || strings.Contains(l, "i/o timeout") || strings.Contains(l, "handshake timeout") || strings.Contains(l, "ssl connection timeout"):
		return ErrClassTimeout
	case strings.Contains(l, "ssl") || strings.Contains(l, "tls"):
		return ErrClassTLS
	case strings.Contains(l, "no such host") || strings.Contains(l, "could not resolve") ||
		strings.Contains(l, "name or service not known") || strings.Contains(l, "dns") ||
		strings.Contains(l, "解析失败") || strings.Contains(l, "无法解析"):
		return ErrClassDNS
	case containsHTTPStatusToken(l, "502") || containsHTTPStatusToken(l, "503") || containsHTTPStatusToken(l, "504") ||
		strings.Contains(l, "bad gateway") || strings.Contains(l, "gateway timeout") ||
		strings.Contains(l, "service unavailable") || strings.Contains(l, "upstream"):
		// 代理已接受 CONNECT，但上游/节点返回 5xx 或重置：归上游不可达，
		// 而不是代理端口缺席。
		return ErrClassUpstream
	case strings.Contains(l, "connection refused") || strings.Contains(l, "failed to connect") ||
		strings.Contains(l, "dial tcp") || strings.Contains(l, "connect:") ||
		strings.Contains(l, "拒绝连接") || strings.Contains(l, "连接被拒绝") ||
		strings.Contains(l, "端口未监听") || strings.Contains(l, "未监听"):
		return ErrClassProxyAbsent
	case strings.Contains(l, "timeout") || strings.Contains(l, "deadline exceeded") ||
		strings.Contains(l, "i/o timeout") || strings.Contains(l, "超时"):
		return ErrClassTimeout
	case strings.Contains(l, "protocol") || strings.Contains(l, "http/0.9") ||
		strings.Contains(l, "malformed") || strings.Contains(l, "unsupported proxy") ||
		strings.Contains(l, "协议异常") || strings.Contains(l, "协议不匹配") ||
		strings.Contains(l, "代理协议"):
		return ErrClassProtocol
	default:
		return ErrClassUpstream
	}
}
