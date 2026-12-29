package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ClaudeNetworkProbe is the result of probing the sandbox's real network path
// from inside the guest, as the workspace user and through the same proxy
// endpoint the Claude CLI is configured to use. All requests are credential
// free (no Anthropic API key) so a reachable API returning 401/403 still proves
// DNS + proxy authentication + upstream connectivity.
type ClaudeNetworkProbe struct {
	OpenFirewall      bool                  `json:"open_firewall,omitempty"`
	FirewallScope     string                `json:"firewall_scope,omitempty"`
	Transport         *ClaudeProbeTransport `json:"transport,omitempty"`
	IPErrorClass      string                `json:"ip_error_class,omitempty"`
	IPAttempts        int                   `json:"ip_attempts,omitempty"`
	IPReads           []GuestIPAttempt      `json:"ip_reads,omitempty"`
	Attempts          int                   `json:"attempts,omitempty"`
	State             string                `json:"state"`                 // proxy_ok | guest_unavailable | proxy_absent | proxy_auth_required | proxy_auth_failed | dns_failed | tls_failed | protocol_error | upstream_unreachable
	ErrorClass        string                `json:"error_class,omitempty"` // 统一分类：auth_failed/dns_failed/tls_failed/protocol_error/upstream_unreachable/proxy_absent/timeout
	ProxyReachable    bool                  `json:"proxy_reachable"`
	ProxyAuthRequired bool                  `json:"proxy_auth_required"`
	ProxyAuthOK       bool                  `json:"proxy_auth_ok"`
	EgressIP          string                `json:"egress_ip,omitempty"`
	APIHTTPStatus     int                   `json:"api_http_status,omitempty"`
	LoginState        string                `json:"login_state"` // logged_in | login_required | unknown
	Detail            string                `json:"detail,omitempty"`
}

// ClaudeLaunchRecord is persisted per sandbox every time the Claude action is
// requested, so callers can see exactly how far the launch got.
type ClaudeLaunchRecord struct {
	Time            string `json:"time"`
	ProjectCwd      string `json:"project_cwd,omitempty"`
	LaunchRequested bool   `json:"launch_requested"`
	CLIReady        bool   `json:"cli_ready"`
	ProxyState      string `json:"proxy_state,omitempty"`
	LoginState      string `json:"login_state,omitempty"`
	TerminalOpened  bool   `json:"terminal_opened"`
	State           string `json:"state"` // launched | login_required | failed
	Error           string `json:"error,omitempty"`
}

func claudeLaunchKey(id string) string { return "claude_launch:" + id }

func (s *Service) SaveClaudeLaunchRecord(id string, rec ClaudeLaunchRecord) {
	if b, err := json.Marshal(rec); err == nil {
		_ = s.Store.SetSetting(claudeLaunchKey(id), string(b))
	}
}

func (s *Service) ClaudeLaunchStatus(id string) *ClaudeLaunchRecord {
	raw, err := s.Store.Setting(claudeLaunchKey(id))
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var rec ClaudeLaunchRecord
	if json.Unmarshal([]byte(raw), &rec) != nil {
		return nil
	}
	return &rec
}

// probeClaudeGuestNetwork runs the in-guest connectivity and login-state probes.
func (s *Service) probeClaudeGuestNetwork(ctx context.Context, sb *Sandbox) ClaudeNetworkProbe {
	return s.checkClaudeRoute(ctx, sb, true)
}

// Launch requires a verified proxy and an API response. A third-party IP
// lookup is only for diagnostics. Do not block the terminal on that lookup.
func (s *Service) checkClaudeRoute(ctx context.Context, sb *Sandbox, queryIP bool) ClaudeNetworkProbe {
	return s.checkClaudeRoutePinned(ctx, sb, queryIP, nil)
}

func (s *Service) checkClaudeRoutePinned(ctx context.Context, sb *Sandbox, queryIP bool, pin *claudeGuestPin) ClaudeNetworkProbe {
	if ctx == nil {
		ctx = context.Background()
	}
	res := ClaudeNetworkProbe{State: "proxy_absent", LoginState: "unknown"}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		res.State, res.ErrorClass = "guest_unavailable", guestCheckClass(err)
		res.Detail = "未能确认 WSL 运行状态：" + err.Error()
		return res
	}
	if !up {
		res.Detail = "沙箱未运行"
		return res
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil || ports.VMSocks <= 0 {
		res.Detail = "读取代理端口失败"
		return res
	}
	host, err := s.runtime.GuestHostAddressContext(ctx, sb)
	if err != nil || strings.TrimSpace(host) == "" {
		res.State, res.ErrorClass = "guest_unavailable", guestCheckClass(err)
		res.Detail = "读取沙箱代理地址失败：" + fmt.Sprint(err)
		return res
	}
	// 协议、端口、凭据与 profile.d / 终端 / SetKernel 校验同源。
	spec, err := s.guestProxySpecForHost(sb, s.kernel(sb), host)
	if err != nil {
		res.Detail = "读取沙箱代理端口失败：" + err.Error()
		return res
	}
	if pin == nil && runtime.GOOS == "windows" {
		pin = &claudeGuestPin{spec, s.liveProxy(sb).Process}
	}
	if pin != nil {
		if err := pin.verify(spec); err != nil {
			res.State, res.ErrorClass, res.Detail = "guest_proxy_unverified", ErrClassUnavailable, err.Error()
			return res
		}
	}
	proxyHost := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	noAuthProxy := "http://" + proxyHost
	wrongProxy := guestProxyURL(GuestProxySchemeHTTP, spec.Host, spec.Port, spec.Username, "lee-wrong-"+randomHex(6))
	authProxy := spec.HTTPURL

	cfg, err := sb.ClaudeConfig()
	if err != nil {
		res.Detail = "无法读取 Claude 配置：" + err.Error()
		res.State = "protocol_error"
		res.ErrorClass = "config_error"
		return res
	}
	if diagnostics := cfg.Diagnostics(); len(diagnostics) > 0 {
		res.Detail = "Claude 配置存在历史非法值，已阻止静默回退：" + strings.Join(diagnostics, "；")
		res.State = "protocol_error"
		res.ErrorClass = "config_error"
		return res
	}
	configDir, err := cfg.ConfigDir()
	if err != nil {
		res.Detail = err.Error()
		res.State = "protocol_error"
		res.ErrorClass = "config_error"
		return res
	}
	target, err := claudeProbeURL(cfg)
	if err != nil {
		res.Detail = err.Error()
		res.State = "protocol_error"
		res.ErrorClass = "config_error"
		return res
	}
	// A user launching the CLI skips the third-party IP lookup. Only in
	// this path can a slow VLESS TLS handshake use its unused time.
	budget, last := s.claudeLaunchBudget(sb, queryIP)
	controls := guestProxyControlProbes(noAuthProxy, wrongProxy, target)
	if pin != nil {
		controls = claudeLaunchControls(noAuthProxy, wrongProxy, target)
	}
	script := "lee_control_start=$SECONDS\n" + controls +
		claudeAuthStep(authProxy, target, last) +
		cliLoginScript(configDir)

	// ctx 取消/超时时真正终止 guest 进程（R07），不再只放弃等待。
	probeCtx, cancelProbe := context.WithTimeout(ctx, budget)
	defer cancelProbe()
	out, execErr := s.rootExecGuest(probeCtx, sb, script)
	if probeCtx.Err() == context.Canceled {
		res.State = "upstream_unreachable"
		res.ErrorClass = ErrClassCancelled
		res.Detail = "沙箱内网络探测已取消（底层执行已终止）"
		return res
	}
	if probeCtx.Err() == context.DeadlineExceeded {
		res.State = "upstream_unreachable"
		res.ErrorClass = ErrClassTimeout
		res.Detail = "沙箱内网络探测超时"
		return res
	}
	if execErr != nil && strings.TrimSpace(out) == "" {
		res.State = "upstream_unreachable"
		res.ErrorClass = ErrClassUnavailable
		res.Detail = "沙箱内网络探测执行失败"
		return res
	}
	res = parseClaudePreflight(out)
	if res.State == "guest_proxy_unreachable" && pin != nil {
		res.Detail += s.explainClaudeGuestTCP(ctx, sb, pin)
	}
	// The route test can take 35.9 s. Only after the API and both controls
	// pass, give the independent IP lookup its own deadline under the caller.
	if queryIP && res.State == "proxy_ok" && res.ProxyAuthOK && res.ProxyAuthRequired && res.APIHTTPStatus > 0 {
		read := s.readGuestExitForSurface(ctx, sb, spec, rc7SurfaceClaudeCLI)
		res.EgressIP, res.IPErrorClass, res.IPAttempts, res.IPReads = read.ip, read.class, read.attempts, read.reads
	}
	return res
}

func parseClaudePreflight(out string) ClaudeNetworkProbe {
	res := ClaudeNetworkProbe{LoginState: "unknown"}
	sections := parseSectionOutput(out)
	if sections["LOCAL_CONTROL"] != "" && sections["AUTH"] == "" {
		res.State, res.ErrorClass = "guest_proxy_unverified", ErrClassUnavailable
		res.Detail = "WSL 未完成主机代理的认证拒绝检查，未使用正确凭据继续请求"
		return res
	}
	if raw := sections["LOCAL_TCP"]; raw != "" && sections["AUTH"] == "" {
		line, _, _ := strings.Cut(raw, " ERR=")
		if line == "000 CONNECT=000 RC=28" || line == "000 CONNECT=000 RC=7" {
			res.State, res.ErrorClass = "guest_proxy_unreachable", ErrClassTimeout
			res.Detail = "WSL 到 Windows 主机代理的 TCP 连接三次尝试均失败，最后一次超时（curl RC=28）。未使用正确凭据继续请求"
			if strings.HasSuffix(line, "RC=7") {
				res.ErrorClass = ErrClassProxyAbsent
				res.Detail = "WSL 三次尝试均未连接到 Windows 主机代理（curl RC=7）。未使用正确凭据继续请求"
			}
			return res
		}
	}

	// Do not allow RC= or a status code in curl stderr to override the
	// write-out preceding it. Control responses have no body.
	noLine, _, _ := strings.Cut(sections["NOAUTH"], " ERR=")
	wrongLine, _, _ := strings.Cut(sections["WRONG"], " ERR=")
	noCode, noRC, _ := parseCurlProbeLine(noLine)
	wrongCode, wrongRC, _ := parseCurlProbeLine(wrongLine)
	noConnect, wrongConnect := controlConnectCode(noLine), controlConnectCode(wrongLine)
	trace, stderr := parseClaudeTransport(sections["AUTH"])
	if trace == nil || noConnect == "" || wrongConnect == "" {
		res.State, res.ErrorClass, res.Detail = "protocol_error", ErrClassProtocol, "网络探测缺少有效的连接或认证检测结果"
		return res
	}
	res.Transport = trace
	auCode, auRC := fmt.Sprintf("%03d", trace.HTTP), strconv.Itoa(trace.RC)
	res.Attempts, stderr = guestProbeAttempts(stderr)
	trace.Previous = previousClaudeReads(stderr, res.Attempts)
	// A proxy challenge is identified by CONNECT, never by a number in
	// an address, a curl timing or the origin response body.
	var hint string
	switch {
	case trace.Connect == 407:
		hint = "proxy authentication required"
	case trace.RC == 7:
		hint = "failed to connect"
	case trace.RC == 5:
		hint = "could not resolve host"
	case trace.RC == 51 || trace.RC == 77 || trace.RC == 83 || trace.RC == 90 || trace.RC == 91:
		hint = "ssl certificate"
	}
	res.LoginState = cliLoginState(sections["LOGIN"])

	// 统一分类：匿名/错凭据必须被拒、正确凭据 TLS+应答通过；代理缺席/TLS/DNS/
	// 协议/超时/上游/认证开放分别归类。
	verdict := classifyGuestProbe(guestProbeInput{
		NoConnect:     noConnect,
		WrongConnect:  wrongConnect,
		NoCode:        noCode,
		NoRC:          noRC,
		WrongCode:     wrongCode,
		WrongRC:       wrongRC,
		AuthCode:      auCode,
		AuthRC:        auRC,
		AuthErr:       hint,
		WrongProbeRan: true,
	})
	// Never persist curl stderr. It may include an address or credentials.
	auErr := trace.summary()
	res.ProxyReachable = trace.Phase != "proxy_tcp" || verdict.AnonymousRejected || verdict.WrongCredsRejected
	res.ProxyAuthRequired = verdict.AuthRequired
	res.ProxyAuthOK = verdict.AuthOK
	res.ErrorClass = verdict.Class
	state := verdict.State
	if trace.Phase == "proxy_tcp" && (trace.RC == 28 || trace.RC == 7) && trace.HTTP == 0 &&
		(state == "upstream_unreachable" || state == "proxy_absent" || state == "protocol_error") {
		res.State = "guest_proxy_unreachable"
		res.ErrorClass = ErrClassTimeout
		if trace.RC == 7 {
			res.ErrorClass = ErrClassProxyAbsent
		}
		res.Detail = "WSL 到 Windows 主机代理的 TCP 连接失败，尚未取得本次上游应答：" + auErr
		return res
	}

	// 认证负例与正确凭据路径分别处理：匿名/错凭据被接受（auth_open）、
	// 正确凭据被拒（auth_failed）都不能判 proxy_ok。
	switch state {
	case "proxy_auth_failed":
		res.State = state
		res.Detail = "沙箱代理拒绝了认证（HTTP 407），沙箱凭据与代理不一致"
		return res
	case "proxy_auth_open":
		res.State = state
		res.ErrorClass = ErrClassAuthOpen
		res.Detail = "代理未强制认证：匿名或错误凭据竟得到应答（HTTP " + auCode + "）；" + auErr
		return res
	case "response_mismatch":
		res.State = state
		res.ErrorClass = ErrClassResponseMismatch
		res.Detail = "正确凭据 TLS 成功，但响应与期望 nonce/固定应答不符：" + auErr
		return res
	case "proxy_ok":
		if trace.Phase != "response" {
			res.State, res.ErrorClass, res.Detail = "protocol_error", ErrClassProtocol, "未确认代理隧道及 TLS 应答"
			res.ProxyAuthOK = false
			return res
		}
		// 匿名与错误凭据均被拒，且正确凭据拿到非 5xx 应答（200/401/403/404…），
		// 证明 CONNECT+认证+TLS+DNS 链路成立。
		res.State = state
		res.APIHTTPStatus = trace.HTTP
		// The API verdict and control probes are already complete. Failure
		// of an optional public IP service must not erase the response.
		if res.originRejected() {
			res.State, res.ErrorClass = "origin_rejected", "origin_rejected"
			res.Detail = res.summary()
			return res
		}
		return res
	case "proxy_absent":
		res.State = state
		res.Detail = "沙箱代理端口未监听或拒绝连接：" + auErr
		return res
	case "dns_failed":
		res.State = state
		res.Detail = "代理已连通，但沙箱内域名解析失败：" + auErr
		return res
	case "tls_failed":
		res.State = state
		res.Detail = "代理已连通，但 TLS 握手或证书校验失败：" + auErr
		return res
	case "protocol_error":
		res.State = state
		res.Detail = "代理协议应答异常（可能不是 HTTP CONNECT/SOCKS 入口）：" + auErr
		return res
	case "upstream_unreachable":
		res.State = state
		if res.ErrorClass == ErrClassTimeout {
			res.Detail = "探测超时（代理或上游无响应）：" + auErr
		} else {
			res.Detail = "沙箱代理或节点上游不可达：" + auErr
		}
		return res
	default:
		res.State = "upstream_unreachable"
		if res.ErrorClass == "" {
			res.ErrorClass = ErrClassUpstream
		}
		res.Detail = "沙箱代理或节点上游不可达：" + auErr
		return res
	}
}

func atoiSafe(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func (p ClaudeNetworkProbe) originRejected() bool {
	return p.APIHTTPStatus == 403 || p.APIHTTPStatus == 429
}

func (p ClaudeNetworkProbe) summary() string {
	if p.originRejected() && (p.State == "proxy_ok" || p.State == "origin_rejected") {
		return fmt.Sprintf("代理认证和 TLS 已完成，Claude API 返回 HTTP %d，当前请求被拒绝或限流", p.APIHTTPStatus)
	}
	switch p.State {
	case "guest_unavailable", "guest_proxy_unreachable", "guest_proxy_unverified":
		return p.Detail
	case "proxy_ok":
		s := "代理连通，Claude 服务可达"
		if p.APIHTTPStatus > 0 {
			s += fmt.Sprintf("（HTTP %d，未使用凭据）", p.APIHTTPStatus)
		}
		if p.EgressIP != "" {
			s += "，出口 " + p.EgressIP
		}
		return s
	case "proxy_auth_required":
		return "代理可达但需要认证（无凭据探测返回 407）"
	case "proxy_auth_failed":
		return "代理认证失败（HTTP 407），沙箱凭据与代理不一致"
	case "proxy_auth_open":
		return "代理未强制认证：匿名或错误凭据竟可访问，存在代理开放风险"
	case "response_mismatch":
		return "代理认证与 TLS 正常，但受控应答/nonce 不匹配"
	case "dns_failed":
		return "代理可达但沙箱内 DNS 解析失败"
	case "tls_failed":
		return "代理可达但 TLS 握手/证书校验失败"
	case "protocol_error":
		return "代理协议应答异常（入口可能不是 HTTP CONNECT/SOCKS mixed）"
	case "upstream_unreachable":
		return "代理或节点上游不可达：" + p.Detail
	default:
		return "沙箱代理不存在或未监听：" + p.Detail
	}
}

// ensure runtime referenced so this file compiles on non-windows builds too.
var _ = runtime.GOOS

// Probe the same HTTPS service configured for the CLI. Credentials are
// never appended to a probe URL, query or request header.
func claudeProbeURL(c *ClaudeConfig) (string, error) {
	base := "https://api.anthropic.com"
	if c != nil {
		if _, err := c.SettingsText(); err != nil {
			return "", err
		}
		if _, err := c.ValidatedEnvVars(); err != nil {
			return "", err
		}
		if text, e := c.SettingsText(); e == nil {
			var v struct {
				Env map[string]any `json:"env"`
			}
			if json.Unmarshal([]byte(text), &v) == nil {
				if u, _ := v.Env["ANTHROPIC_BASE_URL"].(string); strings.TrimSpace(u) != "" {
					base = strings.TrimSpace(u)
				}
			}
		}
		for _, ev := range c.EnvVars {
			if strings.TrimSpace(ev.Key) == "ANTHROPIC_BASE_URL" && strings.TrimSpace(ev.Value) != "" {
				base = strings.TrimSpace(ev.Value)
			}
		}
	}
	u, e := url.Parse(base)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", fmt.Errorf("Claude API 地址需要使用 HTTPS，且不能含账号、密码、查询参数或片段")
	}
	path := strings.TrimRight(u.String(), "/")
	if strings.HasSuffix(path, "/v1") {
		return path + "/messages", nil
	}
	if strings.HasSuffix(path, "/v1/messages") {
		return path, nil
	}
	return path + "/v1/messages", nil
}

func (s *Service) claudeGuestExitIP(ctx context.Context, sb *Sandbox, spec GuestProxySpec) string {
	ip, _ := s.readClaudeGuestExitIP(ctx, sb, spec)
	return ip
}

func (s *Service) readClaudeGuestExitIP(ctx context.Context, sb *Sandbox, spec GuestProxySpec) (string, string) {
	return s.measureClaudeGuestExitIP(ctx, sb, spec, nil)
}

// The API request and the separate public address lookup can each retry.
// Count them independently so an IP service timeout is not an API retry.
func (s *Service) measureClaudeGuestExitIP(ctx context.Context, sb *Sandbox, spec GuestProxySpec, attempts *int) (string, string) {
	result := s.readGuestExitForSurface(ctx, sb, spec, rc7SurfaceClaudeCLI)
	if attempts != nil {
		*attempts = result.attempts
	}
	return result.ip, result.class
}

func (s *Service) claudeLaunchBudget(sb *Sandbox, queryIP bool) (time.Duration, int) {
	if !queryIP && sb != nil && sb.CustomEgressID != "" && s.Store != nil {
		if node, err := s.Store.GetEgress(sb.CustomEgressID); err == nil && node != nil && isVLESSLink(node.NodeLink) {
			return claudeRouteBudget + guestIPBudget, 40
		}
	}
	return claudeRouteBudget, 20
}

func claudeAuthStep(proxy, target string, seconds int) string {
	// Pass only the elapsed seconds into the separate workspace shell.
	// As with guestProbeStep, the script itself goes to bash via stdin.
	return "echo '@@AUTH@@'\nprobe \"lee_control_elapsed=$((SECONDS-lee_control_start))\"$'\\n'" +
		shQuote(claudeCheckCommand(proxy, target, seconds)) + "\n"
}

func claudeCheckCommand(proxy, target string, seconds int) string {
	const output = "-o /dev/null -w '%{http_code} %{http_connect} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}'"
	if seconds < 13 {
		return guestTimedRead(proxy, target, output, [3]int{min(seconds, 6), min(seconds, 10), min(seconds, 13)})
	}
	// Only an empty pre-TLS stall after CONNECT may split the middle 10s
	// allowance. On a fourth attempt leave room for a slow (~18 s)
	// redial within the existing 40 s parent. The checks before AUTH
	// can use 6 s. Reserve 16 s for prior reads, 0.9 s for gaps and
	// at least 2 s for WSL startup, rounding and the login-state check.
	// No chat payload, credentials or application traffic is replayed.
	plan := `case "$attempt" in 1) budget=6 ;; 2) budget=10 ;; *) budget=13 ;; esac
if [ "$split_middle" = 1 ] && [ "$attempt" -lt 4 ]; then budget=5; fi
`
	if seconds == 40 {
		// Even with both 3s negative controls, 6+5+5+40 plus three
		// 300ms gaps fits the 66s outer limit. Keep all refusal checks.
		plan += "if [ \"$attempt\" = 4 ]; then budget=40; fi\n"
	} else if seconds >= 20 {
		plan += `if [ "$attempt" = 4 ]; then
  case "${lee_control_elapsed:-}" in
    0|1) budget=20 ;;
    2|3|4|5|6|7) budget=$((21-lee_control_elapsed)) ;;
  esac
fi
`
	}
	const stall = `if [ "$rc" = 28 ] || [ "$rc" = 52 ]; then
    read -r http connect tcp tls first total extra <<< "$code"
    case "$connect" in 000|200) ;; *) break ;; esac
    if [ "$attempt" = 1 ] && [ "$rc" = 28 ] && [ "$http" = 000 ] && [ "$connect" = 200 ] && [ "$tls" = 0.000000 ] && [ "$first" = 0.000000 ] && [ -n "$total" ] && [ -z "$extra" ]; then
      split_middle=1
      max_attempts=4
    fi
  fi`
	return guestProbeReadPlan(guestProbeCurl(proxy, target, `--max-time "$budget" `+output), 3, plan, stall)
}

func cliLoginScript(configDir string) string {
	credFile := configDir + "/.credentials.json"
	stateFile := configDir + "/.claude.json"
	return "echo '@@LOGIN@@'\n" +
		`runuser -u workspace -- env -i HOME=/workspace /bin/bash -c 'if [ -s "$1" ] || { [ -s "$2" ] && grep -q "\"oauthAccount\"" "$2" 2>/dev/null; }; then echo LOGGED_IN; else echo LOGIN_REQUIRED; fi' -- ` +
		shQuote(credFile) + " " + shQuote(stateFile) + " 2>/dev/null | head -n 1\n"
}
func cliLoginState(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "LOGGED_IN":
		return "logged_in"
	case "LOGIN_REQUIRED":
		return "login_required"
	}
	return "unknown"
}
