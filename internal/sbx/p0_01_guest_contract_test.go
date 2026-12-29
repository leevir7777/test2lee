package sbx

// p0_01_guest_contract_test.go 覆盖 P0-01：
//  1. sing-box Guest 入口渲染为带认证 mixed，浏览器 loopback SOCKS 不变；
//  2. GuestProxySpec/GuestProxyURL 单一来源，sing-box/mihomo 两路径一致；
//  3. 本地真实 HTTP CONNECT + Basic 认证代理：无认证/错密码 407，正确认证成功；
//  4. SetKernel 候选数据面失败不提交并恢复旧内核/旧代理/guest 环境；
//     请求 ctx 已取消时恢复仍用独立 ctx 完成；旧内核恢复失败返回 degraded；
//     unavailable 与 strict 模式区分；
//  5. 错误分类纯函数与 profile.d 渲染。
//
// 不依赖公网：CONNNECT 目标是 httptest 本地 TLS 上游，SetKernel 全部走注入钩子。

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- 1. sing-box 渲染契约 ----------

func TestP001RenderSingboxGuestMixedWithAuth(t *testing.T) {
	dir := t.TempDir()
	if err := writeBypassLists(dir, nil); err != nil {
		t.Fatal(err)
	}
	ports := Ports{BrowserSocks: 12001, VMSocks: 12002, ClashAPI: 12003, Debug: 12004}
	outbound := map[string]any{"type": "direct", "tag": "proxy-out"}
	raw := renderSingboxConfig(ports, outbound, "sbx", "root-secret", "test-control", dir, nil)

	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("rendered config is not JSON: %v\n%s", err, string(raw))
	}
	inbounds, ok := cfg["inbounds"].([]any)
	if !ok || len(inbounds) < 2 {
		t.Fatalf("inbounds = %#v, want at least 2", cfg["inbounds"])
	}

	var guest, browser map[string]any
	for _, item := range inbounds {
		m, _ := item.(map[string]any)
		switch m["tag"] {
		case GuestInboundTag:
			guest = m
		case "browser-socks-in":
			browser = m
		}
	}
	if guest == nil {
		t.Fatalf("guest inbound %q missing: %s", GuestInboundTag, string(raw))
	}
	if got := guest["type"]; got != "mixed" {
		t.Fatalf("guest inbound type = %v, want mixed (sing-box 1.13 supports HTTP CONNECT + SOCKS5)", got)
	}
	if got := guest["listen"]; got != "127.0.0.1" {
		t.Fatalf("guest listen = %v, want 127.0.0.1", got)
	}
	if got := guest["listen_port"]; fmt.Sprint(got) != "12002" {
		t.Fatalf("guest port = %v, want 12002", got)
	}
	users, _ := guest["users"].([]any)
	if len(users) != 1 {
		t.Fatalf("guest users = %#v, want exactly 1", guest["users"])
	}
	u0, _ := users[0].(map[string]any)
	if u0["username"] != "sbx" || u0["password"] != "root-secret" {
		t.Fatalf("guest user = %#v, want sbx/root-secret", u0)
	}

	// 浏览器入口保持 loopback 纯 SOCKS，且不带 users（本机测试用）。
	if browser == nil {
		t.Fatal("browser inbound missing")
	}
	if browser["type"] != "socks" {
		t.Fatalf("browser type = %v, want socks", browser["type"])
	}
	if browser["listen"] != "127.0.0.1" {
		t.Fatalf("browser listen = %v, want 127.0.0.1", browser["listen"])
	}
	if _, hasUsers := browser["users"]; hasUsers {
		t.Fatalf("browser inbound must stay unauthenticated loopback socks, got users: %#v", browser["users"])
	}
}

// ---------- 2. 统一 URL/规格 ----------

func TestP001GuestProxySpecSameContractBothKernels(t *testing.T) {
	sb := &Sandbox{ID: "sbx_p001", RootPassword: "p@ss/word"}
	ports := Ports{VMSocks: 21001}
	host := "172.17.0.1"

	for _, kernel := range []string{KernelSingbox, KernelClash} {
		spec := NewGuestProxySpec(kernel, host, ports.VMSocks, "sbx", sb.RootPassword)
		wantHTTP := "http://sbx:p%40ss%2Fword@172.17.0.1:21001"
		if spec.HTTPURL != wantHTTP {
			t.Fatalf("[%s] HTTPURL = %q, want %q", kernel, spec.HTTPURL, wantHTTP)
		}
		if !strings.HasPrefix(spec.SOCKS5URL, "socks5h://sbx:") || !strings.Contains(spec.SOCKS5URL, "@172.17.0.1:21001") {
			t.Fatalf("[%s] SOCKS5URL = %q, want socks5h://user:pass@host:port", kernel, spec.SOCKS5URL)
		}
		if spec.ALLURL != spec.HTTPURL {
			t.Fatalf("[%s] ALLURL default = %q, want HTTPURL %q (mixed speaks CONNECT)", kernel, spec.ALLURL, spec.HTTPURL)
		}
		if got := GuestProxyURL(sb, ports, host); got != spec.HTTPURL {
			t.Fatalf("[%s] GuestProxyURL = %q, want %q", kernel, got, spec.HTTPURL)
		}
		if spec.Port != 21001 || spec.Host != host || spec.Kernel != kernel {
			t.Fatalf("[%s] spec fields wrong: %+v", kernel, spec)
		}
		// 脱敏后不得包含明文密码。
		masked := spec.SanitizedURL()
		if strings.Contains(masked, "p@ss") || strings.Contains(masked, "p%40ss") {
			t.Fatalf("[%s] sanitized URL leaks password: %q", kernel, masked)
		}
	}

	// host 为空回退 loopback，且不 panic。
	fb := NewGuestProxySpec(KernelSingbox, "", 1, "u", "p")
	if !strings.HasPrefix(fb.HTTPURL, "http://u:p@127.0.0.1:1") {
		t.Fatalf("empty host fallback wrong: %q", fb.HTTPURL)
	}
}

func TestP001ProfileScriptWritesAllProxy(t *testing.T) {
	spec := NewGuestProxySpec(KernelClash, "172.17.0.1", 21001, "sbx", "secret")
	body := ClaudeProxyProfileScriptForSpec(spec)
	for _, key := range []string{
		"export HTTPS_PROXY=", "export HTTP_PROXY=",
		"export https_proxy=", "export http_proxy=",
		"export ALL_PROXY=", "export all_proxy=",
		"export NO_PROXY=", "export no_proxy=",
	} {
		if !strings.Contains(body, key) {
			t.Fatalf("profile missing %s\n%s", key, body)
		}
	}
	if !strings.Contains(body, spec.HTTPURL) {
		t.Fatalf("HTTP_PROXY must equal unified HTTP URL:\n%s", body)
	}
	if !strings.Contains(body, "ALL_PROXY=") || !strings.Contains(body, spec.HTTPURL) {
		t.Fatalf("ALL_PROXY must be the http mixed URL (shell quoting is optional for safe URLs):\n%s", body)
	}
	if !strings.Contains(body, "localhost,127.0.0.1,::1") {
		t.Fatal("NO_PROXY missing loopback bypass")
	}
	// 旧的单 URL 入口仍写 HTTP(S)_PROXY，且现在附带 ALL_PROXY（兼容只认 http 的工具）。
	old := ClaudeProxyProfileScript(spec.HTTPURL)
	if !strings.Contains(old, "export HTTP_PROXY=") || !strings.Contains(old, "export ALL_PROXY=") {
		t.Fatalf("legacy profile script should keep HTTP_PROXY and add ALL_PROXY:\n%s", old)
	}
	if ClaudeProxyProfileScript("") != "" {
		t.Fatal("empty proxy URL must render empty profile")
	}
}

// ---------- 3. 真实 HTTP CONNECT + Basic 认证 ----------

// startTestAuthCONNECTProxy 起一个最小 HTTP CONNECT 代理：无/错凭据返回 407，
// 正确凭据放行到目标 TCP。
func startTestAuthCONNECTProxy(t *testing.T, user, pass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTestCONNECT(conn, user, pass)
		}
	}()
	return ln.Addr().String()
}

func handleTestCONNECT(conn net.Conn, wantUser, wantPass string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) < 2 || !strings.EqualFold(parts[0], "CONNECT") {
		_, _ = conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	// 读掉剩余请求头（含 Proxy-Authorization）。
	var auth string
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(h), "proxy-authorization:") {
			auth = strings.TrimSpace(h[strings.Index(h, ":")+1:])
		}
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
	if auth != want {
		_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"lee-test\"\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	hostPort := parts[1]
	up, err := net.DialTimeout("tcp", hostPort, 3*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	defer up.Close()
	_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	go io.Copy(up, br)
	_, _ = io.Copy(conn, up)
}

func TestP001LocalAuthenticatedHTTPConnect(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "hello-via-connect")
	}))
	defer upstream.Close()

	addr := startTestAuthCONNECTProxy(t, "sbx", "secret")

	clientFor := func(userinfo string) *http.Client {
		var proxyURL string
		if userinfo == "" {
			proxyURL = "http://" + addr
		} else {
			proxyURL = "http://" + userinfo + "@" + addr
		}
		u, _ := url.Parse(proxyURL)
		return &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(u),
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			Timeout: 5 * time.Second,
		}
	}

	// 无认证：必须被 407 拒绝（Go 把代理 CONNECT 失败包成 "Proxy Authentication Required"）。
	if _, err := clientFor("").Get(upstream.URL); err == nil ||
		!(strings.Contains(err.Error(), "407") || strings.Contains(err.Error(), "Proxy Authentication Required")) {
		t.Fatalf("anonymous CONNECT should fail with 407, got err=%v", err)
	}
	// 错误密码：同样 407。
	if _, err := clientFor("sbx:wrong").Get(upstream.URL); err == nil ||
		!(strings.Contains(err.Error(), "407") || strings.Contains(err.Error(), "Proxy Authentication Required")) {
		t.Fatalf("wrong-password CONNECT should fail with 407, got err=%v", err)
	}
	// 正确认证：经 CONNECT 隧道拿到上游 200 正文。
	resp, err := clientFor("sbx:secret").Get(upstream.URL)
	if err != nil {
		t.Fatalf("authenticated CONNECT GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "hello-via-connect" {
		t.Fatalf("authenticated response = %d %q", resp.StatusCode, string(body))
	}
}

// ---------- 4. 错误分类 ----------

func TestP001GuestCurlClassifier(t *testing.T) {
	cases := []struct {
		name          string
		noCode, noErr string
		auCode, auRC  string
		auErr         string
		wantState     string
		wantClass     string
	}{
		{"auth-407", "407", "", "407", "0", "Proxy Authentication Required", "proxy_auth_failed", ErrClassAuth},
		{"ok", "407", "", "200", "0", "", "proxy_ok", ""},
		{"proxy-absent", "000", "connection refused", "000", "7", "Failed to connect", "proxy_absent", ErrClassProxyAbsent},
		{"dns", "000", "", "000", "6", "Could not resolve host: api.example.com", "dns_failed", ErrClassDNS},
		{"tls", "000", "", "000", "35", "SSL connect error", "tls_failed", ErrClassTLS},
		{"cert", "000", "", "000", "60", "SSL certificate problem: self signed certificate", "tls_failed", ErrClassTLS},
		{"protocol", "000", "", "000", "56", "Received HTTP/0.9 when not allowed", "protocol_error", ErrClassProtocol},
		{"timeout", "000", "", "000", "28", "Operation timed out", "upstream_unreachable", ErrClassTimeout},
		{"upstream-502", "000", "", "502", "0", "Bad Gateway", "upstream_unreachable", ErrClassUpstream},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, class, _, _, _ := classifyGuestCurl(c.noCode, c.noErr, c.auCode, c.auRC, c.auErr)
			if state != c.wantState {
				t.Fatalf("state = %q, want %q", state, c.wantState)
			}
			if class != c.wantClass {
				t.Fatalf("class = %q, want %q", class, c.wantClass)
			}
		})
	}
}

func TestP001TransportClassifierChineseText(t *testing.T) {
	cases := map[string]string{
		"代理认证失败，HTTP 407": ErrClassAuth,
		"节点 TLS 证书校验失败":   ErrClassTLS,
		"域名解析失败":          ErrClassDNS,
		"连接被拒绝，端口未监听":     ErrClassProxyAbsent,
		"请求超时":            ErrClassTimeout,
		"代理协议应答异常":        ErrClassProtocol,
		"上游返回 502":        ErrClassUpstream,
	}
	for text, want := range cases {
		if got := classifyProxyTransportError(nil, text); got != want {
			t.Fatalf("classify(%q) = %q, want %q", text, got, want)
		}
	}
}

// ---------- 5. SetKernel 数据面校验与恢复 ----------

func p001KernelService(t *testing.T) (*Service, *Sandbox) {
	t.Helper()
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, true)
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	return svc, sb
}

func p001InstallHook(svc *Service) *[]GuestProxySpec {
	var installs []GuestProxySpec
	var mu sync.Mutex
	svc.installGuestProxyEnvHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) error {
		mu.Lock()
		defer mu.Unlock()
		installs = append(installs, spec)
		return nil
	}
	return &installs
}

// 候选控制面启动成功但 guest 数据面认证失败：不提交，恢复旧内核并幂等重写环境。
func TestP001SetKernelDataPlaneFailureRollsBack(t *testing.T) {
	svc, sb := p001KernelService(t)
	var started []string
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		started = append(started, kernel)
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		return GuestDataPlaneResult{
			Status:     GuestDataPlaneFailed,
			ErrorClass: ErrClassAuth,
			State:      "proxy_auth_failed",
			Detail:     "HTTP 407",
			ProxyURL:   spec.SanitizedURL(),
		}
	}
	installs := p001InstallHook(svc)

	_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err == nil {
		t.Fatal("expected data-plane failure to block commit")
	}
	if !strings.Contains(err.Error(), "guest 数据面验证失败") ||
		!strings.Contains(err.Error(), ErrClassAuth) ||
		!strings.Contains(err.Error(), "已恢复旧内核代理") {
		t.Fatalf("error should mention auth class and rollback: %v", err)
	}
	if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelClash {
		t.Fatalf("persisted kernel = %q, want clash", got)
	}
	if len(started) != 2 || started[0] != KernelSingbox || started[1] != KernelClash {
		t.Fatalf("start sequence = %v, want [singbox clash]", started)
	}
	if len(*installs) == 0 {
		t.Fatal("guest proxy env must be idempotently rewritten after rollback")
	}
	last := (*installs)[len(*installs)-1]
	if last.Kernel != KernelClash || last.Port <= 0 || last.HTTPURL == "" {
		t.Fatalf("rollback env spec wrong: %+v", last)
	}
}

// 请求 ctx 在候选失败后已取消：恢复仍用独立 context，旧内核启动与环境重写完成。
func TestP001SetKernelCanceledRequestCtxRecoveryCompletes(t *testing.T) {
	svc, sb := p001KernelService(t)
	var oldStartErr error
	var oldStartCalled bool
	var mu sync.Mutex
	svc.startKernelProxyHook = func(ctx context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		if kernel == KernelClash {
			mu.Lock()
			oldStartCalled = true
			// 在钩子执行当下记录：SetKernel 返回后 recoverCtx 会被 defer cancel。
			oldStartErr = ctx.Err()
			mu.Unlock()
		}
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassUpstream, Detail: "x"}
	}
	installs := p001InstallHook(svc)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 请求已取消
	_, err := svc.SetKernel(ctx, sb.ID, KernelSingbox, nil)
	if err == nil || !strings.Contains(err.Error(), "已恢复旧内核代理") {
		t.Fatalf("expected rollback error even with canceled request ctx, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !oldStartCalled {
		t.Fatal("old kernel start hook was not invoked")
	}
	if oldStartErr != nil {
		t.Fatalf("recovery must use independent ctx alive during hook, got %v", oldStartErr)
	}
	if len(*installs) == 0 {
		t.Fatal("guest env rewrite must run under recovery ctx")
	}
}

// 旧内核也恢复失败：明确 degraded，沙箱置 error。
func TestP001SetKernelDataPlaneFailureOldRecoveryDegraded(t *testing.T) {
	svc, sb := p001KernelService(t)
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		if kernel == KernelClash {
			return errors.New("old kernel crash")
		}
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassTLS, Detail: "cert"}
	}

	_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err == nil || !strings.Contains(err.Error(), "degraded") {
		t.Fatalf("expected degraded error, got %v", err)
	}
	got, gerr := svc.get(sb.ID)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if got.Status != StatusError {
		t.Fatalf("status = %q, want error", got.Status)
	}
}

// Guest 不可探测（unavailable）：默认 best-effort 提交但结果显式未验证；
// strict 模式下不提交并回滚。
func TestP001SetKernelUnavailablePolicy(t *testing.T) {
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%v", strict), func(t *testing.T) {
			if !strict {
				// R07 默认严格；显式关闭必须通过环境变量（字段 false
				// 不再等于“用户选择非严格”）。
				t.Setenv("LEE_SANDBOX_KERNEL_GUEST_STRICT", "0")
			}
			svc, sb := p001KernelService(t)
			svc.guestDataPlaneStrict = strict
			var started []string
			svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
				started = append(started, kernel)
				return nil
			}
			svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
				return GuestDataPlaneResult{
					Status:     GuestDataPlaneUnavailable,
					ErrorClass: ErrClassUnavailable,
					Detail:     "guest not running",
				}
			}
			p001InstallHook(svc)

			report, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
			if strict {
				if err == nil || !strings.Contains(err.Error(), "无法验证") {
					t.Fatalf("strict mode must block unavailable probe, got %v", err)
				}
				if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelClash {
					t.Fatalf("strict rollback persisted %q, want clash", got)
				}
				if len(started) != 2 {
					t.Fatalf("strict rollback start seq = %v", started)
				}
				return
			}
			if err != nil {
				t.Fatalf("best-effort unavailable should commit with report, got %v", err)
			}
			if report.GuestDataPlane == nil || report.GuestDataPlane.Status != GuestDataPlaneUnavailable {
				t.Fatalf("report must carry unavailable verification: %+v", report.GuestDataPlane)
			}
			if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelSingbox {
				t.Fatalf("best-effort commit persisted %q, want singbox", got)
			}
			if len(started) != 1 {
				t.Fatalf("successful commit start seq = %v, want [singbox]", started)
			}
		})
	}
}

// 数据面 ok 时正常提交，且按新内核契约重写一次环境。
func TestP001SetKernelDataPlaneOKCommitsAndRewritesEnv(t *testing.T) {
	svc, sb := p001KernelService(t)
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, _ string, _ func(string)) error { return nil }
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		dp := GuestDataPlaneResult{
			Status:             GuestDataPlaneOK,
			ProxyURL:           spec.SanitizedURL(),
			AnonymousRejected:  true,
			WrongCredsRejected: true,
			ResponseMatched:    true,
		}
		dp.SetWrongCredsProbed()
		return dp
	}
	installs := p001InstallHook(svc)

	report, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.GuestDataPlane == nil || !report.GuestDataPlane.Verified() {
		t.Fatalf("report dp = %+v, want verified", report.GuestDataPlane)
	}
	if len(*installs) != 1 || (*installs)[0].Kernel != KernelSingbox {
		t.Fatalf("expected one singbox env rewrite, got %+v", *installs)
	}
}
