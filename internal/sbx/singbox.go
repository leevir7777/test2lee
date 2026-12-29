package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Ports are the TCP ports one sandbox owns on the host. They are allocated
// once when the sandbox is created and then stay with it.
type Ports struct {
	BrowserSocks int `json:"browser_socks"` // loopback SOCKS inbound for the sandbox's browser
	VMSocks      int `json:"vm_socks"`      // authenticated mixed inbound (HTTP CONNECT + SOCKS5) for the guest
	ClashAPI     int `json:"clash_api"`     // sing-box control API
	SSH          int `json:"ssh"`           // guest sshd, forwarded by WSL to localhost
	Debug        int `json:"debug"`         // legacy reservation only, never used to open or connect a debugger
}

func (p Ports) list() []int {
	return []int{p.BrowserSocks, p.VMSocks, p.ClashAPI, p.SSH, p.Debug}
}

// allocateFreePort is a test seam around FreePort.
var allocateFreePort = FreePort

// ErrPortsNotAllocated means no valid ports.json record exists. Read-only
// LookupPorts returns it without allocating or writing anything.
var ErrPortsNotAllocated = errors.New("沙箱尚未分配端口（ports.json 不存在）")

// ErrPortsRecordInvalid means a ports record exists but is unreadable or
// incomplete; callers must not silently allocate a replacement over it.
var ErrPortsRecordInvalid = errors.New("沙箱端口记录损坏或不完整")

// Both the mixed and SOCKS listeners may bind the same port on TCP and UDP.
// On Windows the two exclusion ranges can differ. Probe the actual loopback
// sockets before persisting a number. Keep the ordinary TCP allocation path
// for SSH, API and debugging and never renumber a running instance.
func freeProxyPort() (int, error) {
	return chooseProxyPort(FreePort)
}

func chooseProxyPort(next func() (int, error)) (int, error) {
	port, err := next()
	if err != nil {
		return 0, err
	}
	// Windows may hand out sequential UDP numbers in a long TCP exclusion,
	// or vice versa. Walk the dynamic range with an odd stride so successive
	// probes are far apart, never repeating a candidate in the fallback.
	const base, size, stride = 49152, 16384, 7919
	start := rand.IntN(size)
	for i := 0; i <= 128; i++ {
		if i > 0 {
			port = base + (start+(i-1)*stride)%size
		}
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		tcp, e := net.Listen("tcp4", addr)
		if e != nil {
			err = e
			continue
		}
		udp, e := net.ListenPacket("udp4", addr)
		tcp.Close()
		if e == nil {
			udp.Close()
			return port, nil
		}
		err = e
	}
	return 0, fmt.Errorf("无法找到 TCP 和 UDP 均可用的代理端口: %w", err)
}

// AllocatePorts reserves the five ports of a new sandbox as one all-or-nothing
// operation. Each port is recorded with an O_EXCL lock file under
// browsers/ports so it is not handed out twice. If a later slot fails, locks
// already taken in this call are released (best effort) so no half allocation
// remains. Cross-process mutual exclusion is provided by O_EXCL; the lease
// sidecars are written by the Service layer after the lock files.
func (p Paths) AllocatePorts() (Ports, error) {
	var ports Ports
	if err := os.MkdirAll(p.PortsDir(), 0o755); err != nil {
		return ports, err
	}
	allocated := []int{}
	rollback := func() {
		for _, port := range allocated {
			_ = os.Remove(filepath.Join(p.PortsDir(), fmt.Sprintf("%d.lock", port)))
		}
	}
	for _, slot := range []*int{&ports.BrowserSocks, &ports.VMSocks, &ports.ClashAPI, &ports.SSH, &ports.Debug} {
		reserved := false
		for attempt := 0; attempt < 20 && !reserved; attempt++ {
			var port int
			var err error
			if slot == &ports.BrowserSocks || slot == &ports.VMSocks {
				port, err = chooseProxyPort(allocateFreePort)
			} else {
				port, err = allocateFreePort()
			}
			if err != nil {
				rollback()
				return ports, err
			}
			lock := filepath.Join(p.PortsDir(), fmt.Sprintf("%d.lock", port))
			f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if errors.Is(err, os.ErrExist) {
				continue // owned by another sandbox
			}
			if err != nil {
				rollback()
				return ports, err
			}
			fmt.Fprintln(f, time.Now().UTC().Format(time.RFC3339))
			f.Close()
			*slot, reserved = port, true
			allocated = append(allocated, port)
		}
		if !reserved {
			rollback()
			return ports, errors.New("sbx: could not reserve a free port")
		}
	}
	return ports, nil
}

// ReleasePorts removes the port lock files of a deleted sandbox.
func (p Paths) ReleasePorts(ports Ports) {
	for _, port := range ports.list() {
		if port != 0 {
			os.Remove(filepath.Join(p.PortsDir(), fmt.Sprintf("%d.lock", port)))
		}
	}
}

func (p Paths) portsPath(id string) string { return filepath.Join(p.BrowserDir(id), "ports.json") }

// LookupPorts is the read-only port accessor. It never creates directories,
// writes ports.json, touches locks or allocates a port. A missing record
// returns ErrPortsNotAllocated; an existing-but-unreadable/incomplete record
// returns ErrPortsRecordInvalid. The first valid copy (profile then runtime
// mirror) wins.
func (p Paths) LookupPorts(id string) (Ports, error) {
	var existed bool
	for _, path := range []string{p.portsPath(id), p.portsMirrorPath(id)} {
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return Ports{}, fmt.Errorf("读取端口记录 %s 失败：%w", path, err)
		}
		existed = true
		var ports Ports
		if json.Unmarshal(data, &ports) == nil && ports.SSH != 0 {
			return ports, nil
		}
	}
	if existed {
		return Ports{}, ErrPortsRecordInvalid
	}
	return Ports{}, ErrPortsNotAllocated
}

// readStoredPorts reads a valid port record from either copy without
// allocating new ports or writing anything. It returns false when neither
// copy is present or valid.
func (p Paths) readStoredPorts(id string) (Ports, bool) {
	ports, err := p.LookupPorts(id)
	if err != nil {
		return Ports{}, false
	}
	return ports, true
}

// EnsurePorts returns the persisted ports, repairing a missing mirror copy,
// or allocates and persists a fresh five-port reservation only when no record
// exists. It is the write/allocation entry point for Create/start/repair;
// status queries, deletion and UI must use LookupPorts instead.
func (p Paths) EnsurePorts(id string) (Ports, error) {
	ports, err := p.LookupPorts(id)
	if err == nil {
		// Best-effort mirror repair (the profile copy may have been cleared).
		_ = p.savePorts(id, ports)
		return ports, nil
	}
	if !errors.Is(err, ErrPortsNotAllocated) {
		return Ports{}, err
	}
	ports, err = p.AllocatePorts()
	if err != nil {
		return ports, err
	}
	if err := p.savePorts(id, ports); err != nil {
		// Persistence failed: roll the lock files back so no half allocation
		// is left without a ports record.
		p.ReleasePorts(ports)
		return Ports{}, err
	}
	return ports, nil
}

// LoadPorts is retained only as a legacy read-only compatibility name. It
// must not allocate or repair a missing/corrupt record: explicit Create,
// start/repair and rebuild paths use EnsurePorts/AllocatePorts, while status,
// diagnostics, probes and delete preflight use LookupPorts.
//
// Deprecated: use LookupPorts for reads and EnsurePorts only for an explicit
// allocation/repair action.
func (p Paths) LoadPorts(id string) (Ports, error) {
	return p.LookupPorts(id)
}

// portsMirrorPath 是端口记录的耐久副本：浏览器目录被清掉也还在。
func (p Paths) portsMirrorPath(id string) string {
	return filepath.Join(p.RuntimeDir(id), "ports.json")
}

func (p Paths) savePorts(id string, ports Ports) error {
	if err := os.MkdirAll(p.BrowserDir(id), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(p.RuntimeDir(id), 0o755); err != nil {
		return err
	}
	data := []byte(jsonText(ports) + "\n")
	// 两份：一份给浏览器/profile 用，一份放运行目录当耐久记录。
	if err := os.WriteFile(p.portsMirrorPath(id), data, 0o600); err != nil {
		return err
	}
	return os.WriteFile(p.portsPath(id), data, 0o600)
}

// singboxConfig is the shape of host-singbox.json, field for field.
type singboxConfig struct {
	DNS struct {
		CacheCapacity int              `json:"cache_capacity"`
		Final         string           `json:"final"`
		Rules         []singboxDNSRule `json:"rules"`
		Servers       []map[string]any `json:"servers"`
		Strategy      string           `json:"strategy"`
	} `json:"dns"`
	Experimental struct {
		ClashAPI struct {
			ExternalController string `json:"external_controller"`
			Secret             string `json:"secret"`
		} `json:"clash_api"`
	} `json:"experimental"`
	Inbounds []singboxInbound `json:"inbounds"`
	Log      struct {
		Level string `json:"level"`
	} `json:"log"`
	Outbounds []map[string]any `json:"outbounds"`
	Route     struct {
		DefaultDomainResolver map[string]string `json:"default_domain_resolver"`
		Final                 string            `json:"final"`
		RuleSet               []singboxRuleSet  `json:"rule_set"`
		Rules                 []singboxRule     `json:"rules"`
	} `json:"route"`
}

type singboxDNSRule struct {
	Action       string   `json:"action"`
	DomainSuffix []string `json:"domain_suffix"`
	Server       string   `json:"server"`
}

type singboxInbound struct {
	Type       string           `json:"type"`
	Tag        string           `json:"tag"`
	Listen     string           `json:"listen"`
	ListenPort int              `json:"listen_port"`
	Users      []map[string]any `json:"users,omitempty"`
}

type singboxRuleSet struct {
	Type   string `json:"type"`
	Tag    string `json:"tag"`
	Format string `json:"format"`
	Path   string `json:"path"`
}

// singboxRule is one route rule. Only the matchers a rule uses are written,
// so the unused ones carry omitempty.
type singboxRule struct {
	Action       string   `json:"action"`
	Sniffer      []string `json:"sniffer,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	Protocol     string   `json:"protocol,omitempty"`
	Outbound     string   `json:"outbound,omitempty"`
	IPCidr       []string `json:"ip_cidr,omitempty"`
	IPIsPrivate  bool     `json:"ip_is_private,omitempty"`
	RuleSet      []string `json:"rule_set,omitempty"`
}

// renderSingboxConfig writes the host proxy of a sandbox: a loopback SOCKS
// inbound for the browser, and an authenticated mixed inbound for the guest
// (sing-box 1.11+ "mixed" type speaks both HTTP CONNECT and SOCKS5 on one
// port, matching mihomo's guest listener so Claude CLI HTTP(S)_PROXY works),
// DNS resolved through the proxy, the telemetry blocks, and the bypass lists.
// outbound is the proxy node the egress resolved to.
func renderSingboxConfig(ports Ports, outbound map[string]any, vmUser, vmPassword, controlSecret, bypassDir string, telemetry []string) []byte {
	var c singboxConfig
	c.DNS.CacheCapacity = 256
	c.DNS.Final = "dns-proxy"
	c.DNS.Rules = []singboxDNSRule{{Action: "route", DomainSuffix: []string{".lan", ".local", ".internal"}, Server: "dns-local"}}
	c.DNS.Servers = []map[string]any{
		{"tag": "dns-local", "type": "local"},
		{"tag": "dns-proxy", "type": "https", "server": "1.1.1.1", "detour": "proxy-out", "domain_resolver": "dns-local"},
	}
	c.DNS.Strategy = "ipv4_only"
	c.Experimental.ClashAPI.ExternalController = fmt.Sprintf("127.0.0.1:%d", ports.ClashAPI)
	c.Experimental.ClashAPI.Secret = controlSecret
	c.Inbounds = []singboxInbound{
		// 浏览器入口保持 loopback 纯 SOCKS（仅本机浏览器/测试使用，无认证）。
		{Type: "socks", Tag: "browser-socks-in", Listen: "127.0.0.1", ListenPort: ports.BrowserSocks},
		// Guest 入口是带认证的 mixed：同一端口同时支持 HTTP CONNECT 与 SOCKS5，
		// 与 mihomo 的 guest listeners 契约一致（P0-01）。
	}
	for i, host := range guestBindAddresses() {
		tag := GuestInboundTag
		if i > 0 {
			tag = fmt.Sprintf("%s-wsl-%d", GuestInboundTag, i)
		}
		c.Inbounds = append(c.Inbounds, singboxInbound{Type: "mixed", Tag: tag, Listen: host, ListenPort: ports.VMSocks, Users: []map[string]any{{"username": vmUser, "password": vmPassword}}})
	}
	c.Log.Level = "info"
	proxy := make(map[string]any, len(outbound)+1)
	for k, v := range outbound {
		proxy[k] = v
	}
	proxy["tag"] = "proxy-out"
	c.Outbounds = []map[string]any{proxy, {"type": "direct", "tag": "direct"}}
	c.Route.DefaultDomainResolver = map[string]string{"server": "dns-local"}
	c.Route.Final = "proxy-out"
	c.Route.RuleSet = []singboxRuleSet{
		{Type: "local", Tag: "bypass-cidrs", Format: "source", Path: filepath.ToSlash(filepath.Join(bypassDir, "whitelist-cidrs.json"))},
		{Type: "local", Tag: "bypass-domains", Format: "source", Path: filepath.ToSlash(filepath.Join(bypassDir, "whitelist-domains.json"))},
	}
	c.Route.Rules = []singboxRule{
		{Action: "sniff", Sniffer: []string{"tls", "http", "quic", "dns"}},
	}
	// With omitempty an empty domain list would serialize as a reject
	// action with no matching condition, ahead of every service route.
	if len(telemetry) > 0 {
		c.Route.Rules = append(c.Route.Rules, singboxRule{Action: "reject", DomainSuffix: telemetry})
	}
	c.Route.Rules = append(c.Route.Rules,
		singboxRule{Action: "hijack-dns", Protocol: "dns"},
		singboxRule{Action: "reject", Protocol: "dns"},
		singboxRule{Action: "route", DomainSuffix: LockedProxyDomains, Outbound: "proxy-out"},
	)
	// The proxy server is reached directly: wrapping the tunnel in itself
	// would never connect.
	if server, ok := outbound["server"].(string); ok {
		if addr, err := netip.ParseAddr(server); err == nil {
			c.Route.Rules = append(c.Route.Rules, singboxRule{Action: "route", IPCidr: []string{netip.PrefixFrom(addr, addr.BitLen()).String()}, Outbound: "direct"})
		}
	}
	c.Route.Rules = append(c.Route.Rules,
		singboxRule{Action: "route", IPIsPrivate: true, Outbound: "direct"},
		singboxRule{Action: "route", RuleSet: []string{"bypass-cidrs"}, Outbound: "direct"},
		singboxRule{Action: "route", RuleSet: []string{"bypass-domains"}, Outbound: "direct"},
	)
	data, _ := json.MarshalIndent(c, "", "  ")
	return append(data, '\n')
}

// writeBypassLists writes the two whitelist rule-sets of a sandbox from its
// bypass rules: an entry with a slash is a CIDR, any other a domain suffix.
func writeBypassLists(dir string, rules []string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var domains, cidrs []map[string]any
	for _, r := range rules {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if strings.Contains(r, "/") {
			cidrs = append(cidrs, map[string]any{"ip_cidr": r})
		} else {
			domains = append(domains, map[string]any{"domain_suffix": r})
		}
	}
	for name, body := range map[string]any{
		"whitelist-domains.json": map[string]any{"rules": domains, "version": 3},
		"whitelist-cidrs.json":   map[string]any{"rules": cidrs, "version": 3},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(jsonText(body)+"\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ProxyCore returns the sing-box executable on the host.
func ProxyCore(p Paths) (string, error) {
	if c, err := hostCoreFile(p, "sing-box", "LEE_SANDBOX_SINGBOX"); err != nil || c != "" {
		return c, err
	}
	// A release build ships the proxy core next to the program instead.
	if c := bundledAsset("sing-box-windows-amd64.exe", "sing-box.exe", "sing-box"); c != "" {
		return c, nil
	}
	return "", errors.New("sbx: sing-box is not installed under host-tools/sing-box; set LEE_SANDBOX_SINGBOX to its path")
}

// Proxy is a running host sing-box of one sandbox.
type Proxy struct {
	cmd    *exec.Cmd
	Ports  Ports
	Config string
}

// WriteProxyConfig renders host-singbox.json for a sandbox. The guest uses the
// credentials it returns on the mixed vm-socks-in inbound.
func WriteProxyConfig(p Paths, sb *Sandbox, egress *Egress) (Ports, string, error) {
	return writeProxyConfigWithRelay(p, sb, egress, func() (map[string]int, func() error, error) {
		routes, children, err := WriteXraySidecar(p, sb, []*Egress{egress})
		// The starter already owns Wait. Use only the original child handles
		// here, never a directory scan that could target a replacement relay.
		cleanup := func() error {
			var failures []error
			for _, child := range children {
				if e := child.Process.Kill(); e != nil && !errors.Is(e, os.ErrProcessDone) {
					failures = append(failures, fmt.Errorf("停止本次创建的转发进程失败: %w", e))
				}
			}
			return errors.Join(failures...)
		}
		return routes, cleanup, err
	})
}

func writeProxyConfigWithRelay(p Paths, sb *Sandbox, egress *Egress, launch func() (map[string]int, func() error, error)) (ports Ports, path string, err error) {
	ports, err = p.LookupPorts(sb.ID)
	if err != nil {
		return ports, "", err
	}
	var outbound map[string]any
	if egress != nil {
		json.Unmarshal([]byte(egress.ProxyConfigJSON), &outbound)
	}
	if len(outbound) == 0 {
		return ports, "", errors.New("sbx: the sandbox has no egress; add a share link first")
	}
	if err := validateBypassRulesJSON(sb.BypassRulesJSON); err != nil {
		return ports, "", fmt.Errorf("sbx: bypass 规则非法: %w", err)
	}
	var rules []string
	json.Unmarshal([]byte(sb.BypassRulesJSON), &rules)
	dir := p.BrowserDir(sb.ID)
	if err := writeBypassLists(filepath.Join(dir, "bypass"), rules); err != nil {
		return ports, "", err
	}
	// Use the same VLESS conversion as the check and Mihomo paths. In
	// particular, the legacy sing-box projection cannot carry every link parameter.
	if isVLESSLink(egress.NodeLink) {
		routes, cleanup, launchErr := launch()
		if launchErr != nil {
			return ports, "", launchErr
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, cleanup())
			}
		}()
		if len(routes) != 1 {
			return ports, "", errors.New("VLESS 出口未就绪")
		}
		for _, pt := range routes {
			outbound = map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": pt, "version": "5"}
		}
	}
	user, password := vmSocksCredential(sb)
	config := renderSingboxConfig(ports, outbound, user, password, clashSecret(sb), filepath.Join(dir, "bypass"), sb.TelemetryDomains())
	configPath := filepath.Join(dir, "host-singbox.json")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ports, "", err
	}
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		return ports, "", err
	}
	return ports, configPath, nil
}

// vmSocksCredential returns the username and password the guest uses on the
// mixed vm-socks-in inbound (HTTP CONNECT and SOCKS5 share these credentials).
// New sandboxes use a per-sandbox credential persisted under
// guest_proxy_credential:<id>; legacy sandboxes fall back to the root password
// only until their first start migrates the credential.
func vmSocksCredential(sb *Sandbox) (user, password string) {
	if sb != nil && strings.TrimSpace(sb.GuestProxyPassword) != "" {
		return "sbx", sb.GuestProxyPassword
	}
	// Legacy sandboxes created before independent proxy credentials were
	// persisted retain the old root-derived value until their first start.
	// New starts rotate/persist a separate credential via ensureGuestProxyCredential.
	return "sbx", sb.RootPassword
}

// ProxyStartIdentity carries the sandbox/runtime identity persisted with the
// proxy PID record. It is optional: existing 4-argument StartProxy callers keep
// working and the record falls back to role/config inference.
type ProxyStartIdentity struct {
	SandboxID  string
	Generation string
	Role       string
}

// ProxyStartOption configures optional StartProxy/StartClash identity fields.
type ProxyStartOption func(*ProxyStartIdentity)

// WithProxyIdentity sets sandboxID/runtime generation/role for the PID record.
func WithProxyIdentity(sandboxID, generation, role string) ProxyStartOption {
	return func(id *ProxyStartIdentity) {
		id.SandboxID = sandboxID
		id.Generation = generation
		if role != "" {
			id.Role = role
		}
	}
}

// StartProxy starts sing-box on an already rendered configuration and waits
// until both inbounds accept connections. The structured PID record is only
// written after the process is up and the port owners are verified; a failed
// start kills the candidate and leaves no PID file behind.
func StartProxy(ctx context.Context, core, configPath string, ports Ports, opts ...ProxyStartOption) (*Proxy, error) {
	loaded, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	id := ProxyStartIdentity{Role: proxyRoleSingbox}
	for _, o := range opts {
		o(&id)
	}
	dir := filepath.Dir(configPath)
	pidPath := proxyPIDPath(dir)
	// 启动前若旧 PID 记录是 Own/Unknown（活文件/身份不明），拒绝覆盖或重复启动。
	if err := ensureProxyPIDWritable(pidPath); err != nil {
		return nil, err
	}
	logf, err := os.OpenFile(filepath.Join(dir, "host-singbox.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer logf.Close()
	cmd := exec.Command(core, "run", "-c", configPath)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = hideWindow()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("sbx: start sing-box: %w", err)
	}
	px := &Proxy{cmd: cmd, Ports: ports, Config: configPath}
	if err := waitForPorts(ctx, filepath.Join(dir, "host-singbox.log"), ports.BrowserSocks, ports.VMSocks, ports.ClashAPI); err != nil {
		px.Stop()
		return nil, err
	}
	if !proxyPortOwnersMatch(cmd.Process.Pid, ports.BrowserSocks, ports.VMSocks, ports.ClashAPI) {
		px.Stop()
		return nil, errors.New("sbx: 代理端口被其他进程占用（不是本次启动的 sing-box），已停止候选进程")
	}
	rec := &ProxyPIDRecord{
		Version:            proxyRecordVersion,
		SandboxID:          id.SandboxID,
		Generation:         id.Generation,
		PID:                cmd.Process.Pid,
		ProcessCreatedAtMS: processCreationMS(cmd.Process.Pid),
		ExePath:            core,
		ConfigPath:         configPath,
		ConfigSHA256:       fmt.Sprintf("%x", sha256.Sum256(loaded)),
		Role:               id.Role,
		StartedAt:          now(),
	}
	if err := writeProxyPIDRecordAtomic(pidPath, rec); err != nil {
		px.Stop()
		return nil, fmt.Errorf("sbx: 写入 sing-box PID 身份记录失败：%w", err)
	}
	return px, nil
}

func proxyPIDPath(browserDir string) string { return filepath.Join(browserDir, "host-singbox.pid") }

// StopProxyAt stops the host proxy of the sandbox whose browser directory is
// browserDir, whether this process started it or not and whichever kernel it
// is: sing-box and mihomo keep their own pid files. Xray sidecars live in
// host-xray-*.pid. Unknown identity records are preserved and reported as an
// error instead of being killed or deleted; Exited/Other records are cleared.
func StopProxyAt(browserDir string) error {
	// 先停 Xray sidecar（VLESS 节点的真实出口），再停 mihomo / sing-box。
	xrayPIDs, _ := filepath.Glob(filepath.Join(browserDir, "host-xray-*.pid"))
	proxyPIDs := []string{
		filepath.Join(browserDir, "host-singbox.pid"),
		filepath.Join(browserDir, "host-clash.pid"),
	}
	return stopProxyPIDFiles(append(xrayPIDs, proxyPIDs...))
}

// proxyPIDExpected maps a proxy pid file name to the executable name fragment
// it must belong to. A recorded PID whose live image is something else has been
// reused by an unrelated process and must never be killed.
func proxyPIDExpected(pidPath string) string {
	base := strings.ToLower(filepath.Base(pidPath))
	switch {
	case strings.HasPrefix(base, "host-singbox"):
		return "singbox"
	case strings.HasPrefix(base, "host-clash"), strings.HasPrefix(base, "host-mihomo"):
		return "mihomo"
	case strings.HasPrefix(base, "host-xray"):
		return "xray"
	}
	return ""
}

// proxyPortOwnerMatches verifies the process that started (pid) is the one
// actually listening on every given port; a foreign listener that happened to
// grab the port first is rejected.
var portOwnerPID = debugPortOwnerPID

func proxyPortOwnersMatch(pid int, ports ...int) bool {
	if pid <= 0 {
		return false
	}
	for _, port := range ports {
		if port <= 0 {
			continue
		}
		owner := portOwnerPID(port)
		if owner <= 0 {
			return false
		}
		if owner != pid {
			return false
		}
	}
	return true
}

// stopProxyPID 的严格四态实现见 proxy_identity.go。

func readFile(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func waitForPorts(ctx context.Context, logPath string, ports ...int) error {
	deadline := time.Now().Add(20 * time.Second)
	for {
		if portsOpen(ports...) {
			return nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			// sing-box says why it gave up in its log; its last line is the reason.
			last := ""
			if lines := strings.Split(strings.TrimSpace(readFile(logPath)), "\n"); len(lines) > 0 {
				last = lines[len(lines)-1]
			}
			if last != "" {
				return fmt.Errorf("sbx: 宿主代理没有起来：%s", last)
			}
			return errors.New("sbx: 宿主代理没有起来（端口一直没打开）")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func portsOpen(ports ...int) bool {
	for _, port := range ports {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
		if err != nil {
			return false
		}
		c.Close()
	}
	return true
}

// Stop ends the proxy process.
func (px *Proxy) Stop() error {
	if px == nil || px.cmd == nil || px.cmd.Process == nil {
		return nil
	}
	done := make(chan struct{})
	go func() { px.cmd.Wait(); close(done) }()
	px.cmd.Process.Kill()
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("sbx: sing-box did not exit")
	}
}

// ProxyRunning reports whether a host proxy answers on the sandbox's control
// API. mihomo with a secret answers 401 to an unauthenticated probe, which
// still proves it is up.
func ProxyRunning(ports Ports) bool {
	resp, err := controllerClient(3 * time.Second).Get(fmt.Sprintf("http://127.0.0.1:%d/version", ports.ClashAPI))
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized
}
