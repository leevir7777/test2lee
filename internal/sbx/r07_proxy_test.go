package sbx

// R07/N15 真实本地受控网络测试：Go 自建 HTTP CONNECT 代理与 SOCKS5 代理、
// 本地 TLS httptest 服务、随机 nonce；不依赖公网/WSL。
// 同时覆盖凭据脱敏序列化与严格分类器。

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const r07TestNonce = "r07-nonce-9f3c2a"

// newR07TLSServer 起一个自签 TLS 服务，任意路径都回显固定 nonce。
func newR07TLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-R07-Nonce", r07TestNonce)
		_, _ = io.WriteString(w, r07TestNonce)
	})
	return httptest.NewTLSServer(mux)
}

// r07CertPool 从 httptest 自签证书构造信任池（模拟生产 CA 校验通过）。
func r07CertPool(t *testing.T, srv *httptest.Server) *tls.Config {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &tls.Config{RootCAs: pool}
}

func r07TLSClient(t *testing.T, proxyAddr, user, pass string, ca *tls.Config) *http.Client {
	t.Helper()
	var proxyURL string
	if user != "" {
		proxyURL = "http://" + user + ":" + pass + "@" + proxyAddr
	} else {
		proxyURL = "http://" + proxyAddr
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: ca,
		},
	}
}

// TestR07RealHTTPConnectAuthAndTLSNonce 覆盖：
// 匿名 407、错误凭据 407、正确凭据 CONNECT 到本地 TLS 服务、证书校验通过、
// 响应体含随机 nonce；不可达上游经 502 归类 upstream_unreachable。
func TestR07RealHTTPConnectAuthAndTLSNonce(t *testing.T) {
	up := newR07TLSServer(t)
	defer up.Close()
	addr := startTestAuthCONNECTProxy(t, "sbx", "secret-pass")

	ca := r07CertPool(t, up)

	// 匿名必须被拒。
	if _, err := r07TLSClient(t, addr, "", "", ca).Get(up.URL); err == nil ||
		!(strings.Contains(err.Error(), "407") || strings.Contains(err.Error(), "Proxy Authentication Required")) {
		t.Fatalf("anonymous CONNECT must be rejected with 407, got %v", err)
	}
	// 错误凭据必须被拒。
	if _, err := r07TLSClient(t, addr, "sbx", "wrong-pass", ca).Get(up.URL); err == nil ||
		!(strings.Contains(err.Error(), "407") || strings.Contains(err.Error(), "Proxy Authentication Required")) {
		t.Fatalf("wrong credentials must be rejected with 407, got %v", err)
	}
	// 正确凭据 + 证书校验 + nonce。
	resp, err := r07TLSClient(t, addr, "sbx", "secret-pass", ca).Get(up.URL)
	if err != nil {
		t.Fatalf("authenticated TLS CONNECT failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), r07TestNonce) {
		t.Fatalf("response = %d %q, want nonce %q", resp.StatusCode, body, r07TestNonce)
	}

	// 不可达上游：CONNECT 到一个无监听端口，代理回 502，归类上游不可达。
	closed := "127.0.0.1:1"
	u, _ := url.Parse("https://" + closed + "/")
	pu, _ := url.Parse("http://sbx:secret-pass@" + addr)
	tr := &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: ca}
	c := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	_, err = c.Get(u.String())
	if err == nil {
		t.Fatal("expected error for unreachable upstream")
	}
	class := classifyProxyTransportError(err, "")
	if class != ErrClassUpstream {
		t.Fatalf("unreachable upstream class = %q, want %q (err=%v)", class, ErrClassUpstream, err)
	}
}

// TestR07TLSBadCertificateClassified 证书无效必须归 tls_failed，
// 而不是被当成上游不可达或成功。
func TestR07TLSBadCertificateClassified(t *testing.T) {
	up := newR07TLSServer(t)
	defer up.Close()
	addr := startTestAuthCONNECTProxy(t, "sbx", "secret-pass")
	// 不信任自签 CA：默认证书校验。
	client := r07TLSClient(t, addr, "sbx", "secret-pass", &tls.Config{MinVersion: tls.VersionTLS12})
	_, err := client.Get(up.URL)
	if err == nil {
		t.Fatal("expected TLS certificate error")
	}
	if class := classifyProxyTransportError(err, ""); class != ErrClassTLS {
		t.Fatalf("class = %q, want tls_failed (err=%v)", class, err)
	}
}

// TestR07SOCKS5BrowserDataPlane 用真实 SOCKS5 服务验证浏览器入口：
// 无认证成功、错误用户名/密码被拒、TLS+nonce 成功、坏证书 tls_failed。
func TestR07SOCKS5BrowserDataPlane(t *testing.T) {
	up := newR07TLSServer(t)
	defer up.Close()
	socksAddr := startR07SOCKS5(t, "", "")
	ca := r07CertPool(t, up)

	// 正确 TLS（信任 CA）。
	dp := probeSOCKS5HTTPS(context.Background(), socksAddr, "", "", up.URL, r07TestNonce,
		ca, 6*time.Second)
	if dp.Status != GuestDataPlaneOK || !dp.ResponseMatched {
		t.Fatalf("SOCKS5 OK result = %+v", dp)
	}

	// 坏证书。
	bad := probeSOCKS5HTTPS(context.Background(), socksAddr, "", "", up.URL, "",
		&tls.Config{}, 6*time.Second)
	if bad.Status != GuestDataPlaneFailed || bad.ErrorClass != ErrClassTLS {
		t.Fatalf("bad cert result = %+v, want tls_failed", bad)
	}

	// 需要认证的 SOCKS5：错误凭据被拒。
	authAddr := startR07SOCKS5(t, "browser", "browser-pass")
	wrong := probeSOCKS5HTTPS(context.Background(), authAddr, "browser", "nope", up.URL, "",
		ca, 6*time.Second)
	if wrong.Status != GuestDataPlaneFailed || wrong.ErrorClass != ErrClassAuth {
		t.Fatalf("wrong SOCKS creds = %+v, want auth_failed", wrong)
	}
	ok := probeSOCKS5HTTPS(context.Background(), authAddr, "browser", "browser-pass", up.URL,
		r07TestNonce, ca, 6*time.Second)
	if ok.Status != GuestDataPlaneOK {
		t.Fatalf("correct SOCKS creds = %+v", ok)
	}
}

// TestR07StrictClassifierAuthMatrix 覆盖 N15 分类矩阵与“过宽 OK”修复：
// 匿名/错凭据被接受不能判 proxy_ok；nonce 不匹配判 response_mismatch。
func TestR07StrictClassifierAuthMatrix(t *testing.T) {
	cases := []struct {
		name           string
		in             guestProbeInput
		wantState      string
		wantClass      string
		wantAnonReject bool
		wantWrongRej   bool
		wantMatched    bool
		wantOK         bool
	}{
		{
			name: "all rejected + correct nonce",
			in: guestProbeInput{
				NoCode: "407", NoRC: "0", NoErr: "Proxy Authentication Required",
				WrongProbeRan: true, WrongCode: "407", WrongRC: "0", WrongErr: "407",
				AuthCode: "200", AuthRC: "0", AuthErr: "", AuthBody: r07TestNonce, ExpectedNonce: r07TestNonce,
			},
			wantState: "proxy_ok", wantClass: "", wantAnonReject: true, wantWrongRej: true, wantMatched: true, wantOK: true,
		},
		{
			name: "anonymous accepted is auth_open",
			in: guestProbeInput{
				NoCode: "200", NoRC: "0", NoErr: "",
				WrongProbeRan: true, WrongCode: "407", WrongRC: "0",
				AuthCode: "200", AuthRC: "0", AuthBody: r07TestNonce, ExpectedNonce: r07TestNonce,
			},
			wantState: "proxy_auth_open", wantClass: ErrClassAuthOpen,
			wantAnonReject: false, wantWrongRej: true, wantMatched: false, wantOK: false,
		},
		{
			name: "wrong creds accepted is auth_open",
			in: guestProbeInput{
				NoCode: "407", NoRC: "0",
				WrongProbeRan: true, WrongCode: "200", WrongRC: "0",
				AuthCode: "200", AuthRC: "0", AuthBody: r07TestNonce, ExpectedNonce: r07TestNonce,
			},
			wantState: "proxy_auth_open", wantClass: ErrClassAuthOpen,
			wantAnonReject: true, wantWrongRej: false, wantMatched: false, wantOK: false,
		},
		{
			name: "correct creds but wrong nonce",
			in: guestProbeInput{
				NoCode: "407", NoRC: "0", WrongProbeRan: true, WrongCode: "407", WrongRC: "0",
				AuthCode: "200", AuthRC: "0", AuthBody: "something-else", ExpectedNonce: r07TestNonce,
			},
			wantState: "response_mismatch", wantClass: ErrClassResponseMismatch,
			wantAnonReject: true, wantWrongRej: true, wantMatched: false, wantOK: false,
		},
		{
			name: "correct creds TLS error",
			in: guestProbeInput{
				NoCode: "407", NoRC: "0", WrongProbeRan: true, WrongCode: "407", WrongRC: "0",
				AuthCode: "000", AuthRC: "60", AuthErr: "SSL certificate problem: self signed certificate",
			},
			wantState: "tls_failed", wantClass: ErrClassTLS,
			wantAnonReject: true, wantWrongRej: true, wantMatched: false, wantOK: false,
		},
		{
			name: "correct creds upstream 502",
			in: guestProbeInput{
				NoCode: "407", NoRC: "0", WrongProbeRan: true, WrongCode: "407", WrongRC: "0",
				AuthCode: "502", AuthRC: "0", AuthErr: "Bad Gateway",
			},
			wantState: "upstream_unreachable", wantClass: ErrClassUpstream,
			wantAnonReject: true, wantWrongRej: true, wantMatched: false, wantOK: false,
		},
		{
			name: "correct creds timeout",
			in: guestProbeInput{
				NoCode: "407", NoRC: "0", WrongProbeRan: true, WrongCode: "407", WrongRC: "0",
				AuthCode: "000", AuthRC: "28", AuthErr: "Operation timed out",
			},
			wantState: "upstream_unreachable", wantClass: ErrClassTimeout,
			wantAnonReject: true, wantWrongRej: true, wantMatched: false, wantOK: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := classifyGuestProbe(c.in)
			if v.State != c.wantState || v.Class != c.wantClass {
				t.Fatalf("state/class = %q/%q, want %q/%q", v.State, v.Class, c.wantState, c.wantClass)
			}
			if v.AnonymousRejected != c.wantAnonReject {
				t.Fatalf("AnonymousRejected = %v, want %v", v.AnonymousRejected, c.wantAnonReject)
			}
			if v.WrongCredsRejected != c.wantWrongRej {
				t.Fatalf("WrongCredsRejected = %v, want %v", v.WrongCredsRejected, c.wantWrongRej)
			}
			if v.ResponseMatched != c.wantMatched {
				t.Fatalf("ResponseMatched = %v, want %v", v.ResponseMatched, c.wantMatched)
			}
			if v.AuthOK != c.wantOK {
				t.Fatalf("AuthOK = %v, want %v", v.AuthOK, c.wantOK)
			}
		})
	}
}

// TestR07CredentialMasking 确保含密码 URL 的结构在 JSON、%v/%+v/%#v、
// 错误文本与公开脱敏结构中都不泄漏明文密码。
func TestR07CredentialMasking(t *testing.T) {
	const secret = "r07-super-secret-pw"
	spec := NewGuestProxySpec(KernelClash, "172.17.0.1", 21001, "sbx", secret)
	rawHTTP := spec.HTTPURL
	if !strings.Contains(rawHTTP, secret) {
		t.Fatal("test setup: raw URL should contain password")
	}

	for name, got := range map[string]string{
		"json":     mustJSONMarshal(t, spec),
		"%%v":      fmt.Sprintf("%v", spec),
		"%%+v":     fmt.Sprintf("%+v", spec),
		"%%#v":     fmt.Sprintf("%#v", spec),
		"masked":   mustJSONMarshal(t, spec.Masked()),
		"sanitize": spec.SanitizeText("curl error " + rawHTTP + " and " + secret),
	} {
		if strings.Contains(got, secret) {
			t.Fatalf("%s leaked password: %s", name, got)
		}
		if !strings.Contains(got, "***") && name != "sanitize" {
			t.Fatalf("%s should mask with ***, got %q", name, got)
		}
	}

	// 错误包装也脱敏。
	err := spec.SanitizedError(fmt.Errorf("dial %s failed", rawHTTP))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("SanitizedError leaked: %v", err)
	}

	// 序列化 GuestDataPlaneResult（ProxyURL 已脱敏）。
	dp := GuestDataPlaneResult{Status: GuestDataPlaneOK, ProxyURL: spec.SanitizedURL(), Detail: "ok"}
	if b, err := json.Marshal(dp); err != nil || strings.Contains(string(b), secret) {
		t.Fatalf("GuestDataPlaneResult JSON leaked: %s err=%v", b, err)
	}
}

func mustJSONMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// startR07SOCKS5 启动最小 SOCKS5 服务（支持无认证与用户名/密码认证），
// 仅用于本地受控测试。
func startR07SOCKS5(t *testing.T, wantUser, wantPass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleR07SOCKS5(conn, wantUser, wantPass)
		}
	}()
	return ln.Addr().String()
}

func handleR07SOCKS5(conn net.Conn, wantUser, wantPass string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	// 握手：VER NMETHODS METHODS。
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	method := byte(0x00)
	if wantUser != "" {
		method = 0x02
	}
	if _, err := conn.Write([]byte{0x05, method}); err != nil {
		return
	}
	if method == 0x02 {
		// RFC1929: VER(1) ULEN(1) UNAME ULEN PLEN(1) PASSWD.
		authHdr := make([]byte, 2)
		if _, err := io.ReadFull(br, authHdr); err != nil {
			return
		}
		user := make([]byte, authHdr[1])
		if _, err := io.ReadFull(br, user); err != nil {
			return
		}
		plen := make([]byte, 1)
		if _, err := io.ReadFull(br, plen); err != nil {
			return
		}
		pass := make([]byte, plen[0])
		if _, err := io.ReadFull(br, pass); err != nil {
			return
		}
		if string(user) != wantUser || string(pass) != wantPass {
			_, _ = conn.Write([]byte{0x01, 0x01}) // 认证失败
			return
		}
		_, _ = conn.Write([]byte{0x01, 0x00})
	}
	// 请求：VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		addr := make([]byte, 4)
		_, _ = io.ReadFull(br, addr)
		host = net.IP(addr).String()
	case 0x03:
		l := make([]byte, 1)
		_, _ = io.ReadFull(br, l)
		name := make([]byte, l[0])
		_, _ = io.ReadFull(br, name)
		host = string(name)
	case 0x04:
		addr := make([]byte, 16)
		_, _ = io.ReadFull(br, addr)
		host = net.IP(addr).String()
	default:
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(br, portB); err != nil {
		return
	}
	port := int(portB[0])<<8 | int(portB[1])
	if req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), 3*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	go io.Copy(up, br)
	_, _ = io.Copy(conn, up)
}
