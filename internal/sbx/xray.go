package sbx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/managedproxy"
)

// 为什么需要 Xray：2026-07 之后新版 Xray-core 的 REALITY 服务端默认要求客户端
// 版本 >= 26.3.27，而 mihomo 固定上报 1.8.2、sing-box 旧版也不满足，服务端会
// 静默回落到真实站点——表现就是握手挂起 / EOF / 超时，本地新版客户端却正常。
// 所以 VLESS 节点（尤其 REALITY + xtls-rprx-vision）的探测和运行时出口都交给
// 随包分发的 Xray-core。

// XrayCore 找宿主上的 xray 可执行文件。
func XrayCore(p Paths) (string, error) {
	if c, err := hostCoreFile(p, "xray", "LEE_SANDBOX_XRAY"); err != nil || c != "" {
		return c, err
	}
	if c := bundledAsset("xray.exe", "xray-windows-amd64.exe", "xray"); c != "" {
		return c, nil
	}
	return "", errors.New("sbx: xray core is not installed; put xray.exe beside the program or in host-tools/xray")
}

func isVLESSLink(link string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(link)), "vless://")
}

// vlessOutbound 把一条 vless:// 分享链接翻成 Xray 的 outbound。只认 vless；
// 其它协议仍由 mihomo / sing-box 处理。
func vlessOutbound(link string) (map[string]any, error) {
	link = strings.TrimSpace(link)
	u, err := url.Parse(link)
	if err != nil || u.User == nil {
		return nil, errors.New("vless 链接解析失败，请检查格式")
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return nil, errors.New("不是 vless 链接")
	}
	id := u.User.Username()
	host := u.Hostname()
	portStr := u.Port()
	if id == "" || host == "" || portStr == "" {
		return nil, errors.New("vless 链接缺少 id / 地址 / 端口")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, errors.New("vless 链接端口无效")
	}
	q, parseErr := managedproxy.VLESSQuery(u)
	if parseErr != nil {
		return nil, parseErr
	}
	if enc := q.Get("encryption"); enc != "" && enc != "none" {
		return nil, errors.New("VLESS 链接的 encryption 暂不支持")
	}
	if hdr := q.Get("headerType"); hdr != "" && hdr != "none" {
		return nil, errors.New("VLESS 传输头类型暂不支持")
	}
	switch q.Get("type") {
	case "", "tcp", "ws", "grpc", "httpupgrade":
	case "h2", "http":
		return nil, errors.New("随附 Xray 已不支持旧版 HTTP/2 传输，请提供当前服务端支持的链接")
	default:
		return nil, errors.New("VLESS 链接的传输方式暂不支持")
	}
	switch q.Get("security") {
	case "", "none", "tls", "reality":
	default:
		return nil, errors.New("VLESS 链接的安全层暂不支持")
	}
	if q.Get("pqv") != "" && q.Get("security") != "reality" {
		return nil, errors.New("pqv 仅适用于 REALITY")
	}
	flow := strings.TrimSpace(q.Get("flow"))
	user := map[string]any{"id": id, "encryption": q.Get("encryption")}
	if user["encryption"] == "" || user["encryption"] == nil {
		user["encryption"] = "none"
	}
	if flow != "" {
		user["flow"] = flow
	}
	network := strings.TrimSpace(q.Get("type"))
	if network == "" {
		network = "tcp"
	}
	security := strings.TrimSpace(q.Get("security"))
	if security == "" {
		security = "none"
		if q.Get("pbk") != "" {
			security = "reality"
		}
	}
	fp := strings.TrimSpace(q.Get("fp"))
	if fp == "" {
		fp = "chrome"
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = strings.TrimSpace(q.Get("peer"))
	}
	// 节点地址可能是域名；必须强制走 Xray 自己的 DoH 解析成真实 IP，
	// 否则会落到系统 DNS 返回的 198.18.x.x fake-IP 上，表现就是握手挂起。
	stream := map[string]any{"network": network, "security": security, "sockopt": map[string]any{"domainStrategy": "UseIP"}}
	switch security {
	case "reality":
		if sni == "" {
			sni = host
		}
		if strings.TrimSpace(q.Get("pbk")) == "" {
			return nil, errors.New("REALITY 缺少公钥，请检查原始节点")
		}
		rs := map[string]any{
			"show":        false,
			"fingerprint": fp,
			"serverName":  sni,
			"publicKey":   strings.TrimSpace(q.Get("pbk")),
			"shortId":     strings.TrimSpace(q.Get("sid")),
			"spiderX":     strings.TrimSpace(q.Get("spx")),
		}
		if q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true") {
			// REALITY 不支持 allowInsecure，忽略即可。
		}
		if v := strings.TrimSpace(q.Get("pqv")); v != "" {
			raw, e := base64.RawURLEncoding.DecodeString(v)
			if e != nil || len(raw) != 1952 {
				return nil, errors.New("REALITY pqv 公钥格式错误，请重新复制完整节点链接")
			}
			rs["mldsa65Verify"] = v
		}
		stream["realitySettings"] = rs
	case "tls":
		ts := map[string]any{"fingerprint": fp, "allowInsecure": q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")}
		if sni != "" {
			ts["serverName"] = sni
		}
		if a := q.Get("alpn"); a != "" {
			var alpn []string
			for _, item := range strings.Split(a, ",") {
				if v := strings.TrimSpace(item); v != "" {
					alpn = append(alpn, v)
				}
			}
			if len(alpn) > 0 {
				ts["alpn"] = alpn
			}
		}
		stream["tlsSettings"] = ts
	}
	if network == "ws" || network == "httpupgrade" {
		ws := map[string]any{"path": q.Get("path")}
		if h := strings.TrimSpace(q.Get("host")); h != "" {
			ws["headers"] = map[string]any{"Host": h}
		}
		if network == "ws" {
			stream["wsSettings"] = ws
		} else {
			delete(ws, "headers")
			if h := strings.TrimSpace(q.Get("host")); h != "" {
				ws["host"] = h
			}
			stream["httpupgradeSettings"] = ws
		}
	}
	if network == "grpc" {
		stream["grpcSettings"] = map[string]any{"serviceName": q.Get("serviceName")}
	}
	// Both the bundled core and 26.12.22 accept a flat VLESS outbound.
	// Later releases reject the previous settings.vnext schema at startup.
	user["address"] = host
	user["port"] = port
	return map[string]any{
		"tag": "proxy-out", "protocol": "vless", "settings": user, "streamSettings": stream,
	}, nil
}

// Construct the legacy shape only to identify a live pre-upgrade instance.
// Never send this representation to a new core.
func previousVlessSettings(ob map[string]any) map[string]any {
	settings, ok := ob["settings"].(map[string]any)
	if !ok || ob["protocol"] != "vless" {
		return nil
	}
	old := make(map[string]any, len(ob))
	for k, v := range ob {
		old[k] = v
	}
	user := map[string]any{}
	for k, v := range settings {
		if k != "address" && k != "port" {
			user[k] = v
		}
	}
	old["settings"] = map[string]any{"vnext": []any{map[string]any{"address": settings["address"], "port": settings["port"], "users": []any{user}}}}
	return old
}

// renderXrayConfig 渲染单出口探测配置：本地 socks 入站 + 一个 vless 出站。
// DNS 必须走 DoH：节点域名在路由器/网关 DNS 下常被劫持成 198.18.x.x fake-IP，
// 直连那个地址永远握不上手。
func renderXrayConfig(socksPort int, outbound map[string]any) []byte {
	return renderXrayWithLogLevel(socksPort, outbound, "warning")
}

func renderXrayWithLogLevel(socksPort int, outbound map[string]any, level string) []byte {
	cfg := map[string]any{
		"log": map[string]any{"loglevel": level, "access": "none"},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"address": "https+local://1.1.1.1/dns-query"},
			},
			"queryStrategy": "UseIP",
		},
		"inbounds": []any{map[string]any{
			"tag":      "socks-in",
			"listen":   "127.0.0.1",
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": false},
		}},
		"outbounds": []any{outbound},
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	return data
}

// probeEgressXray 用随包 Xray-core 起一个临时 socks 探测一个 vless 出站。
// Only retry transient read-only probes, within the caller's deadline.
func retryNodeProbe(class string) bool { return class == ErrClassTimeout || class == ErrClassUpstream }

func probeEgressXray(ctx context.Context, core, link string, schedule nodeExitSchedule) EgressResult {
	result := EgressResult{CheckedAt: now()}
	outbound, err := vlessOutbound(link)
	if err != nil {
		result.ErrorClass = ErrClassProtocol
		result.Error = err.Error()
		return result
	}
	port, err := FreePort()
	if err != nil {
		result.Error = "无法分配本地端口：" + err.Error()
		return result
	}
	events := &xrayProbeEvents{start: time.Now()}
	log := &events.warnings
	proc, err := startEgressProcess(ctx, core, "", []string{"run", "-c", "stdin:"}, renderXrayWithLogLevel(port, outbound, "info"), events)
	if err != nil {
		result.Error = "Xray 内核启动失败：" + err.Error()
		return result
	}
	defer proc.stop()
	if err := proc.ready(ctx, port, 6*time.Second); err != nil {
		result.ErrorClass = ErrClassProxyAbsent
		result.Error = "Xray 内核没有就绪：" + friendlyProxyFailure(log.String(), err)
		return result
	}
	info, lastErr := schedule.inspectCore(ctx, port, &result, events.sampleTCP(proc.nodeSample(link)))
	events.annotate(result.Diagnostics)
	if lastErr == nil {
		applyExitInfo(&result, info)
		if !result.OK {
			result.Error = "出口未返回有效的公网地址"
			result.ErrorClass = ErrClassUpstream
		}
		return result
	}
	result.ErrorClass = classifyProxyTransportError(lastErr, log.String())
	result.Error = friendlyProxyFailure(log.String(), lastErr)
	return result
}

// The child may still be writing when a timeout is reported.
type proxyDiagnosticBuffer struct {
	mu   sync.Mutex
	tail []byte
}

func (b *proxyDiagnosticBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const max = 8192
	n := len(p)
	if n >= max {
		b.tail = append(b.tail[:0], p[n-max:]...)
	} else {
		if extra := len(b.tail) + n - max; extra > 0 {
			b.tail = b.tail[extra:]
		}
		b.tail = append(b.tail, p...)
	}
	return n, nil
}
func (b *proxyDiagnosticBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.tail)
}

type xrayRoute struct {
	name     string
	outbound map[string]any
}

func planXrayRoutes(pool []*Egress) ([]xrayRoute, error) {
	_, _, byID, _ := clashNodes(pool)
	var plan []xrayRoute
	seen := map[string]bool{}
	for _, e := range pool {
		if e == nil {
			continue
		}
		if e.ID == "" || seen[e.ID] {
			return nil, errors.New("线路池存在空或重复的出口标识")
		}
		seen[e.ID] = true
		if !isVLESSLink(e.NodeLink) {
			continue
		}
		name := byID[e.ID]
		if name == "" {
			return nil, errors.New("无法解析 VLESS 节点，已停止启动以防使用错误出口")
		}
		ob, err := vlessOutbound(e.NodeLink)
		if err != nil {
			return nil, err
		}
		plan = append(plan, xrayRoute{name, ob})
	}
	return plan, nil
}

// WriteXraySidecar 为一个沙箱写并启动所有 VLESS 节点的 Xray 本地 socks 入口。
// 返回 节点名 -> 本地 socks 端口；mihomo 把这些节点改成 socks5 出口即可，名字、
// 线路选择与分流规则都不变，但握手由 Xray-core 完成。
func WriteXraySidecar(p Paths, sb *Sandbox, pool []*Egress) (ports map[string]int, started []*exec.Cmd, err error) {
	plan, err := planXrayRoutes(pool)
	if err != nil {
		return nil, nil, err
	}
	dir := p.BrowserDir(sb.ID)
	var core string
	if len(plan) > 0 {
		core, err = XrayCore(p)
		if err != nil {
			return nil, nil, errors.New("VLESS 需要随附的 Xray 内核，请修复组件后重试")
		}
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, err
	}
	if err = stopXraySidecars(dir); err != nil {
		return nil, nil, err
	}
	ports = map[string]int{}
	defer func() {
		if err != nil {
			err = errors.Join(err, stopXraySidecars(dir))
		}
	}()
	for i, route := range plan {
		idx := i + 1
		name, outbound := route.name, route.outbound
		port, perr := FreePort()
		if perr != nil {
			return nil, nil, perr
		}
		cfgPath := filepath.Join(dir, fmt.Sprintf("host-xray-%d.json", idx))
		pidPath := filepath.Join(dir, fmt.Sprintf("host-xray-%d.pid", idx))
		// 已有 Own/Unknown 的 PID 文件时不覆盖、不抢同一序号；Exited/Other
		// 的过期记录由启动前检查清掉。
		if err := ensureProxyPIDWritable(pidPath); err != nil {
			return nil, nil, fmt.Errorf("Xray 节点 %d 启动失败（进程记录）: %w", idx, err)
		}
		cfg := renderXrayConfig(port, outbound)
		if werr := os.WriteFile(cfgPath, cfg, 0o600); werr != nil {
			return nil, nil, fmt.Errorf("Xray 节点 %d 启动失败（配置写入）: %w", idx, werr)
		}
		logPath := filepath.Join(dir, fmt.Sprintf("host-xray-%d.log", idx))
		logf, lerr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if lerr != nil {
			return nil, nil, fmt.Errorf("Xray 节点 %d 启动失败（日志目录）: %w", idx, lerr)
		}
		cmd := exec.Command(core, "run", "-c", cfgPath)
		cmd.Dir = dir
		cmd.Stdout, cmd.Stderr = logf, logf
		cmd.SysProcAttr = hideWindow()
		startErr := cmd.Start()
		logf.Close()
		if startErr != nil {
			return nil, nil, fmt.Errorf("Xray 节点 %d 启动失败（启动进程）: %w", idx, startErr)
		}
		rec := &ProxyPIDRecord{
			Version:            proxyRecordVersion,
			SandboxID:          sb.ID,
			Generation:         proxyGeneration(sb),
			PID:                cmd.Process.Pid,
			ProcessCreatedAtMS: processCreationMS(cmd.Process.Pid),
			ExePath:            core,
			ConfigPath:         cfgPath,
			ConfigSHA256:       fmt.Sprintf("%x", sha256.Sum256(cfg)),
			Role:               proxyRoleXray,
			StartedAt:          now(),
		}
		// 记录写失败：终止刚启动的 sidecar，避免留下无身份的活进程。
		if werr := writeProxyPIDRecordAtomic(pidPath, rec); werr != nil {
			_ = killPID(cmd.Process.Pid)
			_ = cmd.Wait()
			return nil, nil, fmt.Errorf("Xray 节点 %d 启动失败（记录进程）: %w", idx, werr)
		}
		go func(c *exec.Cmd) { _ = c.Wait() }(cmd)
		started = append(started, cmd)
		ports[name] = port
	}
	if len(ports) > 0 {
		// 先等 socks 口开起来，mihomo 起来后选这些节点就能直接通。
		dctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		waitList := make([]int, 0, len(ports))
		for _, pt := range ports {
			waitList = append(waitList, pt)
		}
		waitErr := waitForPorts(dctx, "", waitList...)
		cancel()
		if waitErr != nil {
			return nil, nil, errors.New("Xray 节点代理没有就绪，请检查节点参数和内核版本")
		}
		for i, c := range started {
			if runtime.GOOS == "windows" && debugPortOwnerPID(ports[plan[i].name]) != c.Process.Pid {
				return nil, nil, errors.New("Xray 监听端口与子进程身份不一致")
			}
		}
	}
	return ports, started, nil
}

// xraySidecarsHealthy reports whether every VLESS node in the pool still has
// a live recorded sidecar. If any died, mihomo would keep forwarding to a
// dead 127.0.0.1 port, so the caller restarts mihomo with fresh sidecars.
func xraySidecarsHealthy(dir string, pool []*Egress) bool {
	matching, legacy, oldSchema := inspectXraySidecars(dir, pool)
	return matching && !legacy && !oldSchema
}

// A running earlier build can still route traffic with access logging enabled.
// Report only known historical formats to the UI. Never relax the startup checks.
func inspectXraySidecars(dir string, pool []*Egress) (matching, legacyLog, oldSchema bool) {
	plan, err := planXrayRoutes(pool)
	if err != nil {
		return false, false, false
	}
	matches, err := filepath.Glob(filepath.Join(dir, "host-xray-*.pid"))
	if err != nil || len(matches) != len(plan) {
		return false, false, false
	}
	for i, r := range plan {
		prefix := filepath.Join(dir, fmt.Sprintf("host-xray-%d", i+1))
		rec, e := readProxyPIDRecord(prefix + ".pid")
		if e != nil || rec == nil || rec.Role != proxyRoleXray || rec.SandboxID != filepath.Base(dir) || !strings.EqualFold(filepath.Clean(rec.ConfigPath), prefix+".json") {
			return false, false, false
		}
		if state, _ := classifyProxyPIDBasic(rec, prefix+".pid"); state != proxyStateOwn {
			return false, false, false
		}
		data, e := os.ReadFile(rec.ConfigPath)
		if rec.ConfigSHA256 != "" && rec.ConfigSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
			return false, false, false
		}
		var image struct{ Inbounds []struct{ Port int } }
		if e != nil || json.Unmarshal(data, &image) != nil || len(image.Inbounds) != 1 {
			return false, false, false
		}
		port := image.Inbounds[0].Port
		if port < 1 {
			return false, false, false
		}
		current := renderXrayConfig(port, r.outbound)
		if !bytes.Equal(data, current) {
			previous := renderXrayConfig(port, previousVlessSettings(r.outbound))
			noAccessField := func(b []byte) []byte { return bytes.Replace(b, []byte("\n    \"access\": \"none\","), nil, 1) }
			switch {
			case bytes.Equal(data, previous):
				oldSchema = true
			case bytes.Equal(data, noAccessField(current)):
				legacyLog = true
			case bytes.Equal(data, noAccessField(previous)):
				legacyLog, oldSchema = true, true
			default:
				return false, false, false
			}
		}
		if runtime.GOOS == "windows" && debugPortOwnerPID(port) != rec.PID {
			return false, false, false
		}
	}
	return true, legacyLog, oldSchema
}

// stopXraySidecars 停掉一个沙箱目录下所有 xray sidecar。Unknown 身份的记录会
// 保留并通过返回错误上报，绝不误杀。
func stopXraySidecars(dir string) error {
	matches, _ := filepath.Glob(filepath.Join(dir, "host-xray-*.pid"))
	return stopProxyPIDFiles(matches)
}
