package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/managedproxy"
	"golang.org/x/net/proxy"
)

// EgressResult is what an egress check found, stored as last_egress_json on
// the sandbox and shown next to the egress.
type EgressResult struct {
	Diagnostics  *NodeDiagnostics `json:"diagnostics,omitempty"`
	Attempts     int              `json:"attempts,omitempty"`
	OK           bool             `json:"ok"`
	IP           string           `json:"ip,omitempty"`
	Country      string           `json:"country,omitempty"`
	CountryCode  string           `json:"country_code,omitempty"`
	Region       string           `json:"region,omitempty"`
	City         string           `json:"city,omitempty"`
	Timezone     string           `json:"timezone,omitempty"`
	ASN          string           `json:"asn,omitempty"`
	Organization string           `json:"organization,omitempty"`
	CheckedAt    string           `json:"checked_at"`
	Error        string           `json:"error,omitempty"`
	// ErrorClass 是 P0-01 统一错误分类；Error 仍是面向用户的中文描述。
	ErrorClass string `json:"error_class,omitempty"`
}

// checkConfig is a minimal sing-box configuration used only to probe one
// legacy vless outbound.
func renderCheckConfig(socksPort int, outbound map[string]any) []byte {
	var c singboxConfig
	c.DNS.Final = "dns-proxy"
	c.DNS.Servers = []map[string]any{
		{"tag": "dns-local", "type": "local"},
		{"tag": "dns-proxy", "type": "https", "server": "1.1.1.1", "detour": "proxy-out", "domain_resolver": "dns-local"},
	}
	c.DNS.Strategy = "ipv4_only"
	c.Inbounds = []singboxInbound{{Type: "socks", Tag: "check-socks-in", Listen: "127.0.0.1", ListenPort: socksPort}}
	c.Log.Level = "warn"
	// Resolving the proxy server's own name, if it has one, goes direct.
	c.Route.DefaultDomainResolver = map[string]string{"server": "dns-local"}
	node := make(map[string]any, len(outbound)+1)
	for k, v := range outbound {
		node[k] = v
	}
	node["tag"] = "proxy-out"
	c.Outbounds = []map[string]any{node, {"type": "direct", "tag": "direct"}}
	c.Route.Final = "proxy-out"
	data, _ := json.Marshal(c)
	return data
}

// egressClashProxy turns an egress share link into a Mihomo proxy entry, the
// same parser that builds the sandbox's real Mihomo configuration. Every
// protocol Mihomo understands is supported; the first node of a multi-node
// subscription is used.
func egressClashProxy(egress *Egress) (map[string]any, bool) {
	if egress == nil {
		return nil, false
	}
	link := strings.TrimSpace(egress.NodeLink)
	if link == "" {
		return nil, false
	}
	nodes, err := managedproxy.Parse([]byte(link+"\n"), egress.ID)
	if err != nil || len(nodes) == 0 {
		return nil, false
	}
	cfg := make(map[string]any, len(nodes[0].Config)+1)
	for k, v := range nodes[0].Config {
		cfg[k] = v
	}
	cfg["name"] = "proxy-out"
	return cfg, true
}

// Temporary cores can take up to eight seconds to become ready. Callers
// that cap the whole operation must also allow the full measurement window.
const (
	nodeCoreReadyBudget  = 8 * time.Second
	nodeDiagnosticBudget = nodeCoreReadyBudget + browserExitDiagnosticBudget
)

type nodeExitSchedule func(context.Context) sandboxExitTiming

// A slow VLESS handshake may need ~35 seconds. This is the same three-site
// probe and stagger as the normal node diagnostic, without any of the extra
// browser or switch recovery providers. Derive it after the core is ready.
func manualVLESSNodeTiming(ctx context.Context) sandboxExitTiming {
	t := diagnosticExitTiming(ctx)
	remaining := slowManualExitBudget
	if end, ok := ctx.Deadline(); ok {
		remaining = min(remaining, max(time.Nanosecond, time.Until(end)))
	}
	t.budget, t.request, t.handshake = remaining, remaining, remaining
	return t
}

func nodeDiagnosticPlan(egress *Egress, manual bool) (time.Duration, nodeExitSchedule) {
	if manual && egress != nil && isVLESSLink(egress.NodeLink) {
		return nodeCoreReadyBudget + slowManualExitBudget, manualVLESSNodeTiming
	}
	return nodeDiagnosticBudget, diagnosticExitTiming
}

// CheckManualEgress is for one explicit CLI check. Batch checks and monitors
// continue to use CheckEgress or checkAutomaticEgress with their own budgets.
func (s *Service) CheckManualEgress(ctx context.Context, egressID string) (EgressResult, error) {
	if err := ctx.Err(); err != nil {
		return EgressResult{}, err
	}
	egress, err := s.Store.GetEgress(egressID)
	if err != nil {
		return EgressResult{}, err
	}
	budget, xray := nodeDiagnosticPlan(egress, true)
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return s.checkLoadedEgress(ctx, egress, xray, diagnosticExitTiming, diagnosticExitTiming)
}

// CheckEgress starts a throwaway proxy core on the egress's node and queries
// the exit address and its geo info through it. VLESS uses the same Xray
// transport as the runtime. A missing core is a configuration error.
func (s *Service) CheckEgress(ctx context.Context, egressID string) (EgressResult, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeDiagnosticBudget)
	defer cancel()
	return s.checkEgressWithTiming(ctx, egressID, diagnosticExitTiming, diagnosticExitTiming, diagnosticExitTiming)
}

// Engines without an Xray sidecar retain their existing upper bounds.
func automaticNodeTiming(ctx context.Context) sandboxExitTiming {
	const budget = 22 * time.Second
	remaining := budget
	if deadline, ok := ctx.Deadline(); ok {
		remaining = min(remaining, time.Until(deadline))
	}
	return sandboxExitTiming{
		budget: budget, request: 13 * time.Second, handshake: 11 * time.Second,
		stagger: min(4*time.Second, max(time.Millisecond, remaining/4)),
	}
}

func legacyAutomaticNodeTiming(ctx context.Context) sandboxExitTiming {
	timing := automaticNodeTiming(ctx)
	timing.request, timing.handshake = 18*time.Second, 10*time.Second
	return timing
}

func (s *Service) checkAutomaticEgress(ctx context.Context, egressID string) (EgressResult, error) {
	return s.checkEgressWithTiming(ctx, egressID, xrayAdmissionTiming, automaticNodeTiming, legacyAutomaticNodeTiming)
}

func (s *Service) checkEgressWithTiming(ctx context.Context, egressID string, xraySchedule, schedule, legacy nodeExitSchedule) (EgressResult, error) {
	if err := ctx.Err(); err != nil {
		return EgressResult{}, err
	}
	egress, err := s.Store.GetEgress(egressID)
	if err != nil {
		return EgressResult{}, err
	}
	return s.checkLoadedEgress(ctx, egress, xraySchedule, schedule, legacy)
}

func (s *Service) checkLoadedEgress(ctx context.Context, egress *Egress, xraySchedule, schedule, legacy nodeExitSchedule) (EgressResult, error) {
	if err := ctx.Err(); err != nil {
		return EgressResult{}, err
	}
	// VLESS 探测和运行时统一使用 Xray，避免两条链路选择不同的内核。
	if isVLESSLink(egress.NodeLink) {
		if xcore, xerr := XrayCore(s.Paths); xerr == nil {
			return probeEgressXray(ctx, xcore, egress.NodeLink, xraySchedule), nil
		}
		return EgressResult{}, errors.New("VLESS 需要随附的 Xray 内核，请修复组件后重试")
	}
	if proxyCfg, ok := egressClashProxy(egress); ok {
		if core, cerr := ClashCore(s.Paths); cerr == nil {
			return probeEgressMihomo(ctx, core, proxyCfg, schedule), nil
		}
	}
	core, err := ProxyCore(s.Paths)
	if err != nil {
		return EgressResult{}, err
	}
	var outbound map[string]any
	if err := json.Unmarshal([]byte(egress.ProxyConfigJSON), &outbound); err != nil || len(outbound) == 0 {
		// A non-vless node stored as a Mihomo map: retry with Mihomo even if
		// the default lookup failed.
		if proxyCfg, ok := egressClashProxy(egress); ok {
			if mcore, cerr := ClashCore(s.Paths); cerr == nil {
				return probeEgressMihomo(ctx, mcore, proxyCfg, schedule), nil
			}
		}
		return EgressResult{}, errors.New("sbx: the egress has no proxy outbound")
	}
	return probeEgress(ctx, core, outbound, legacy)
}

// Derive both the transport and the provider schedule from the time
// remaining after startup, on the same explicitly selected SOCKS listener.
func (schedule nodeExitSchedule) inspectCore(ctx context.Context, port int, result *EgressResult, sample func() bool) (exitInfo, error) {
	timing := schedule(ctx)
	client, err := timing.nodeClient(port)
	if err != nil {
		return exitInfo{}, err
	}
	return timing.inspectNodeExit(ctx, client, result, sample)
}

func (timing sandboxExitTiming) nodeClient(port int) (*http.Client, error) {
	dialer, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:         dialer.(proxy.ContextDialer).DialContext,
			TLSHandshakeTimeout: timing.handshake,
			DisableKeepAlives:   true,
		},
		Timeout: timing.request,
	}, nil
}

// probeEgressMihomo runs a throwaway Mihomo with one SOCKS listener bound to
// the egress node and measures the exit IP through it.
func probeEgressMihomo(ctx context.Context, core string, proxyCfg map[string]any, schedule nodeExitSchedule) EgressResult {
	result := EgressResult{CheckedAt: now()}
	port, err := freeProxyPort()
	if err != nil {
		result.Error = "无法分配本地端口：" + err.Error()
		return result
	}
	dir, err := os.MkdirTemp("", "sbx-egress-mh-*")
	if err != nil {
		result.Error = "无法创建临时目录：" + err.Error()
		return result
	}
	defer os.RemoveAll(dir)
	data, err := temporaryMihomoConfig(port, proxyCfg)
	if err != nil {
		result.Error = "无法生成探测配置"
		return result
	}
	var log proxyDiagnosticBuffer
	proc, err := startEgressProcess(ctx, core, dir, []string{"-d", dir, "-f", "-"}, data, &log)
	if err != nil {
		result.Error = "代理内核启动失败：" + err.Error()
		return result
	}
	defer proc.stop()
	if err := proc.ready(ctx, port, nodeCoreReadyBudget); err != nil {
		result.Error = "代理内核没有就绪：" + friendlyProxyFailure(log.String(), err)
		result.ErrorClass = classifyProxyTransportError(err, log.String())
		return result
	}
	info, err := schedule.inspectCore(ctx, port, &result, nil)
	if err != nil {
		result.Error = friendlyProxyFailure(log.String(), err)
		result.ErrorClass = classifyProxyTransportError(err, log.String())
		return result
	}
	applyExitInfo(&result, info)
	if !result.OK {
		result.Error = "出口未返回有效的公网地址"
		result.ErrorClass = ErrClassUpstream
	}
	return result
}

func temporaryMihomoConfig(port int, proxyCfg map[string]any) ([]byte, error) {
	return json.Marshal(map[string]any{
		"mode":         "rule",
		"log-level":    "warning",
		"socks-port":   port,
		"bind-address": "127.0.0.1",
		"allow-lan":    false,
		"proxies":      []any{proxyCfg},
		"rules":        []string{"MATCH,proxy-out"},
	})
}

// probeEgress runs the check for one legacy sing-box outbound.
func probeEgress(ctx context.Context, core string, outbound map[string]any, schedule nodeExitSchedule) (EgressResult, error) {
	result := EgressResult{CheckedAt: now()}
	port, err := freeProxyPort()
	if err != nil {
		return result, err
	}
	dir, err := os.MkdirTemp("", "sbx-egress-*")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(dir)
	var log proxyDiagnosticBuffer
	proc, err := startEgressProcess(ctx, core, dir, []string{"run", "-c", "stdin"}, renderCheckConfig(port, outbound), &log)
	if err != nil {
		return result, fmt.Errorf("sbx: start sing-box: %w", err)
	}
	defer proc.stop()
	if err := proc.ready(ctx, port, nodeCoreReadyBudget); err != nil {
		result.Error = "代理内核没有就绪：" + friendlyProxyFailure(log.String(), err)
		result.ErrorClass = classifyProxyTransportError(err, log.String())
		return result, nil
	}
	info, err := schedule.inspectCore(ctx, port, &result, nil)
	if err != nil {
		result.Error = friendlyProxyFailure(log.String(), err)
		result.ErrorClass = classifyProxyTransportError(err, log.String())
		return result, nil
	}
	applyExitInfo(&result, info)
	if !result.OK {
		result.Error = "出口未返回有效的公网地址"
	}
	return result, nil
}

// exitInfo is the answer of one exit query.
type exitInfo struct {
	IP          string
	Country     string
	CountryCode string
	Region      string
	City        string
	Timezone    string
	Org         string
	ASN         string
}

func applyExitInfo(r *EgressResult, info exitInfo) {
	r.IP = publicGuardIP(info.IP)
	r.OK = r.IP != ""
	if !r.OK {
		info = exitInfo{}
	}
	r.Country, r.CountryCode = info.Country, info.CountryCode
	r.Region, r.City, r.Timezone = info.Region, info.City, info.Timezone
	r.Organization, r.ASN = info.Org, info.ASN
}

// queryExitViaClient asks several public echo services through the given
// client. ipinfo.io/json answers address and geo in one request, which keeps
// the probe to a single round trip on healthy nodes; ipify and ip.me are the
// fallbacks.
func queryExitViaClient(ctx context.Context, client *http.Client) (exitInfo, error) {
	info, _, err := nodeExitRead(ctx, client)
	return info, err
}

// The same bounded, staggered sequence is used for all temporary cores.
// Share the deadline with the caller. A slow provider cannot consume the
// entire budget while other HTTPS providers never get a real request.
func nodeExitRead(ctx context.Context, client *http.Client) (exitInfo, int, error) {
	return diagnosticExitTiming(ctx).measure(ctx, client, nil)
}

func withVerifiedExitGeo(ctx context.Context, client *http.Client, info exitInfo) exitInfo {
	ip := info.IP
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 3500*time.Millisecond {
		return info
	}
	// Optional metadata must use the same explicit transport. No host
	// fallback and no address in the URL. A changed exit is not a match.
	geoCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if body, err := fetch(geoCtx, client, "https://ipinfo.io/json"); err == nil {
		geoIP, geo := parseIpinfoJSON(body)
		if geoIP != "" && net.ParseIP(ip).Equal(net.ParseIP(geoIP)) {
			info = mergeExitInfo(info, geo)
			info.IP = ip
		}
	}
	return info
}

func mergeExitInfo(base, geo exitInfo) exitInfo {
	if geo.CountryCode != "" || geo.Country != "" {
		base.Country, base.CountryCode = geo.Country, geo.CountryCode
	}
	if geo.Region != "" {
		base.Region = geo.Region
	}
	if geo.City != "" {
		base.City = geo.City
	}
	if geo.Timezone != "" {
		base.Timezone = geo.Timezone
	}
	if geo.Org != "" {
		base.Org = geo.Org
	}
	if geo.ASN != "" {
		base.ASN = geo.ASN
	}
	if base.IP == "" {
		base.IP = geo.IP
	}
	return base
}

// parseIpinfoJSON reads the fields of https://ipinfo.io/json.
func parseIpinfoJSON(body []byte) (string, exitInfo) {
	var raw map[string]any
	if json.Unmarshal(body, &raw) != nil {
		return "", exitInfo{}
	}
	str := func(k string) string {
		if v, ok := raw[k].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	ip := publicGuardIP(str("ip"))
	if ip == "" {
		return "", exitInfo{}
	}
	info := exitInfo{IP: ip, Country: str("country"), Region: str("region"), City: str("city"), Timezone: str("timezone"), Org: str("org")}
	if isTwoLetterCountry(info.Country) {
		info.CountryCode = info.Country
		info.Country = ""
	}
	// "org" looks like "AS13335 Cloudflare, Inc."; split the ASN.
	if org := info.Org; strings.HasPrefix(org, "AS") {
		if i := strings.IndexByte(org, ' '); i > 2 {
			info.ASN = org[:i]
			info.Org = strings.TrimSpace(org[i+1:])
		}
	}
	return ip, info
}

// friendlyProxyFailure turns a core log / transport error into a readable
// Chinese reason while keeping the low-level cause short.
func friendlyProxyFailure(logText string, err error) string {
	if errors.Is(err, context.Canceled) {
		return "出口检查已取消"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		logText = ""
	}
	var status exitHTTPError
	if errors.As(err, &status) {
		if status == http.StatusTooManyRequests {
			return "查 IP 服务限流（HTTP 429），本次未核实出口"
		}
		if status == http.StatusProxyAuthRequired {
			return "代理要求认证（HTTP 407）"
		}
		return fmt.Sprintf("查 IP 服务返回 HTTP %d，本次未核实出口", int(status))
	}
	detail := ""
	if err != nil {
		detail = shortErr(err)
	}
	l := strings.ToLower(logText + " " + detail)
	if err != nil {
		l += " " + strings.ToLower(err.Error())
	}
	cause := ""
	switch {
	case strings.Contains(l, "tls handshake timeout") || strings.Contains(l, "handshake timed out"):
		cause = "代理通路握手超时，未收到 HTTPS 响应"
	case strings.Contains(l, "reality") && (strings.Contains(l, "authentication failed") || strings.Contains(l, "auth failed")):
		cause = "节点握手失败：REALITY 认证未通过（节点参数可能已过期，请重新复制链接）"
	case strings.Contains(l, "certificate") || strings.Contains(l, "x509"):
		cause = "TLS 证书校验失败，请检查证书、系统时间与连接目标"
	case strings.Contains(l, "connection refused"):
		cause = "节点拒绝连接：端口未开放或参数错误"
	case strings.Contains(l, "no such host") || strings.Contains(l, "network is unreachable") || strings.Contains(l, "server misbehaving"):
		cause = "无法连接节点服务器：域名解析失败或网络不可达"
	case strings.Contains(l, "eof") || strings.Contains(l, "connection reset"):
		cause = "节点握手被断开（EOF）：节点可能已过期、限流或被当前网络阻断"
	case strings.Contains(l, "timeout") || strings.Contains(l, "deadline exceeded") || strings.Contains(l, "no recent network activity"):
		cause = "连接超时，未在限定时间内收到出口响应"
	case strings.Contains(l, "unexpected address") || strings.Contains(l, "not valid ip"):
		cause = "出口返回的地址不是有效 IP"
	default:
		cause = "节点不可用"
	}
	if detail != "" && !strings.Contains(cause, detail) {
		// keep the message readable: drop multi-line core logs, keep one line
		if len(detail) > 140 {
			detail = detail[:140] + "…"
		}
		if !strings.Contains(strings.ToLower(detail), "unexpected eof") || !strings.Contains(cause, "EOF") {
			return cause + "（" + strings.ReplaceAll(strings.TrimSpace(detail), "\n", " ") + "）"
		}
	}
	return cause
}

type exitHTTPError int

func (e exitHTTPError) Error() string { return fmt.Sprintf("HTTP %d", int(e)) }

func fetch(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	return fetchMeasured(ctx, client, rawURL, nil)
}
func fetchMeasured(ctx context.Context, client *http.Client, rawURL string, m *nodeMeasurements) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "curl/8.5.0")
	if client == nil || client.Transport == nil || client.Transport == http.DefaultTransport {
		return nil, errors.New("出口检查缺少指定的代理连接")
	}
	if tr, ok := client.Transport.(*http.Transport); ok && (tr == nil || tr.DialContext == nil || tr.Proxy != nil || tr.DialTLSContext != nil || tr.DialTLS != nil) {
		return nil, errors.New("出口检查需要独立的代理拨号器")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scoped := *client
	scoped.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := scoped.Do(req.WithContext(m.attach(ctx)))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if m != nil {
		m.observeHTTP(resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, exitHTTPError(resp.StatusCode)
	}
	const maxReply = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if len(data) > maxReply {
		return nil, errors.New("出口服务响应过大")
	}
	return data, err
}

// tailLines returns the last n lines of a log.
func tailLines(log string, n int) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func shortErr(err error) string {
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}
	return err.Error()
}
