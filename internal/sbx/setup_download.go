package sbx

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Separate from localized log text. Written includes a resumed prefix,
// Speed counts only the bytes received during the most recent interval.
type setupProgress struct {
	Phase   string `json:"phase"`
	Attempt int    `json:"attempt,omitempty"`
	Written int64  `json:"written"`
	Total   int64  `json:"total"`
	Speed   int64  `json:"speed"`
}
type setupProgressKey struct{}

func reportSetup(ctx context.Context, p setupProgress) bool {
	if send, ok := ctx.Value(setupProgressKey{}).(func(setupProgress)); ok {
		send(p)
		return true
	}
	return false
}

func downloadConnectionError(err error) error {
	// Do not format the underlying error. It may include signed URLs, proxy
	// credentials or untrusted text from the remote endpoint.
	var dns *net.DNSError
	var verify *tls.CertificateVerificationError
	var netErr net.Error
	var op *net.OpError
	switch {
	case errors.As(err, &dns):
		return errors.New("DNS 解析失败，请检查下载线路或 DNS 设置")
	case errors.As(err, &verify):
		return errors.New("下载服务器 TLS 证书校验失败，请检查系统时间和证书")
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
		return errors.New("连接或等待下载服务器响应超时，请检查下载线路")
	case errors.As(err, &op) && (strings.Contains(op.Op, "proxy") || strings.Contains(op.Op, "socks")):
		return errors.New("代理连接失败，请检查下载线路或更换节点")
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("连接在收到响应前被关闭，请检查下载线路")
	default:
		return errors.New("无法建立下载连接，请检查网络或切换下载线路")
	}
}

// Match the node diagnostic and runtime core selection. Config is transmitted
// via stdin only. No WSL distro, running sandbox or saved listener is needed.
func setupNodeConfig(paths Paths, node *Egress, dir string, port int) (string, []string, []byte, error) {
	if isVLESSLink(node.NodeLink) {
		core, err := XrayCore(paths)
		if err != nil {
			return "", nil, nil, errors.New("找不到 Xray 内核，请修复安装后重试")
		}
		outbound, err := vlessOutbound(node.NodeLink)
		if err != nil {
			return "", nil, nil, errors.New("所选 VLESS 节点配置无效，请重新导入")
		}
		return core, []string{"run", "-c", "stdin:"}, renderXrayConfig(port, outbound), nil
	}
	if cfg, ok := egressClashProxy(node); ok {
		if core, err := ClashCore(paths); err == nil {
			data, err := temporaryMihomoConfig(port, cfg)
			if err != nil {
				return "", nil, nil, errors.New("无法生成节点配置，请检查下载线路")
			}
			return core, []string{"-d", dir, "-f", "-"}, data, nil
		}
	}
	var outbound map[string]any
	if json.Unmarshal([]byte(node.ProxyConfigJSON), &outbound) != nil || len(outbound) == 0 || outbound["type"] == "direct" {
		return "", nil, nil, errors.New("所选节点缺少有效的代理配置，请检查线路与内核")
	}
	core, err := ProxyCore(paths)
	if err != nil {
		return "", nil, nil, errors.New("找不到代理内核，请修复安装后重试")
	}
	return core, []string{"run", "-c", "stdin"}, renderCheckConfig(port, outbound), nil
}

// The explicitly selected route also applies to redirects and range retries.
// Never use a system proxy, NO_PROXY, or a direct request when a node fails.
func setupNodeClient(proc *egressProcess, port int) *http.Client {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: address}),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != address {
				return nil, errors.New("下载代理地址不匹配")
			}
			select {
			case <-proc.done:
				return nil, errors.New("下载代理已退出")
			default:
			}
			c, err := dialer.DialContext(ctx, "tcp4", address)
			if err != nil {
				return nil, err
			}
			if runtime.GOOS == "windows" && debugPortOwnerPID(port) != proc.pid {
				c.Close()
				return nil, errors.New("下载代理端口已变更")
			}
			return c, nil
		},
		TLSHandshakeTimeout: 40 * time.Second, ResponseHeaderTimeout: 40 * time.Second,
		IdleConnTimeout: 60 * time.Second, ForceAttemptHTTP2: true,
	}}
}

func (s *Server) setupClient(ctx context.Context, id string, log func(string)) (*http.Client, func(), error) {
	if id == "" {
		log("下载线路：本机网络（跟随系统代理设置）")
		c := downloadClient()
		return c, c.CloseIdleConnections, nil
	}
	svc, ok := s.backend.(*Service)
	if !ok || svc.Store == nil {
		return nil, nil, errors.New("无法读取所选下载线路")
	}
	node, err := svc.Store.GetEgress(id)
	if err != nil || node == nil {
		return nil, nil, errors.New("找不到所选下载线路，请重新选择")
	}
	log("正在连接所选出口，仅用于本次下载…")
	port, err := freeProxyPort()
	if err != nil {
		return nil, nil, errors.New("无法分配下载代理端口")
	}
	dir, err := os.MkdirTemp("", "lee-setup-node-*")
	if err != nil {
		return nil, nil, errors.New("无法创建下载代理临时目录")
	}
	core, args, data, err := setupNodeConfig(svc.Paths, node, dir, port)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, err
	}
	life, cancel := context.WithCancel(ctx)
	proc, err := startBoundEgressProcess(life, cancel, core, dir, args, data, io.Discard)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, errors.New("无法启动下载代理，请检查代理内核")
	}
	clean := func() { proc.stop(); _ = os.RemoveAll(dir) }
	if err = proc.ready(ctx, port, nodeCoreReadyBudget); err != nil {
		clean()
		return nil, nil, errors.New("下载代理未就绪，请检查所选节点与内核")
	}
	client := setupNodeClient(proc, port)
	return client, func() { client.CloseIdleConnections(); clean() }, nil
}

type setupInstaller func(context.Context, Paths, *http.Client, func(string)) (EnvStatus, error)

func setupDownloadID(w http.ResponseWriter, r *http.Request) (string, bool) {
	var id string
	if r.ContentLength != 0 {
		var body map[string]json.RawMessage
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		if err := dec.Decode(&body); err != nil || body == nil || dec.Decode(new(any)) != io.EOF || len(body) > 1 {
			writeError(w, http.StatusBadRequest, "下载线路参数无效")
			return "", false
		}
		if len(body) == 1 {
			raw := body["egress_id"]
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &id) != nil || strings.TrimSpace(id) != id {
				writeError(w, http.StatusBadRequest, "下载线路参数无效")
				return "", false
			}
		}
	}
	return id, true
}

func (s *Server) runSetupDownload(w http.ResponseWriter, r *http.Request, install setupInstaller) {
	id, ok := setupDownloadID(w, r)
	if !ok {
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		c, closeClient, err := s.setupClient(ctx, id, log)
		if err != nil {
			return nil, err
		}
		defer closeClient()
		env, err := install(ctx, s.backend.SetupPaths(), c, log)
		return map[string]any{"environment": env}, err
	})
}
