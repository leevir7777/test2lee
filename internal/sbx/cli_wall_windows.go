package sbx

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/paths"
	"golang.org/x/sys/windows"
)

func openCLIWall() error {
	d, e := windows.GetSystemDirectory()
	if e != nil {
		return e
	}
	cmd := exec.Command(filepath.Join(d, "mmc.exe"), filepath.Join(d, "wf.msc"))
	cmd.Dir = d
	if e = cmd.Start(); e != nil {
		return e
	}
	go cmd.Wait()
	return nil
}

func (g cliGrant) policy(ctx context.Context) string {
	return nativeCLIPolicy(ctx, g)
}

func cliWSLPeer(host, guest string) bool {
	local, remote := net.ParseIP(host), net.ParseIP(guest)
	if remote.To4() == nil || !remote.IsPrivate() || remote.Equal(local) || remote.String() != guest {
		return false
	}
	nics, _ := net.Interfaces()
	for _, n := range nics {
		if n.Flags&net.FlagUp == 0 || !wslAdapterIP(n.Name, local) {
			continue
		}
		ips, _ := n.Addrs()
		for _, ip := range ips {
			a, sub, e := net.ParseCIDR(ip.String())
			if e == nil && a.Equal(local) && sub.Contains(remote) {
				return true
			}
		}
	}
	return false
}

// QueryFullProcessImageName and os.Executable may use different 8.3
// spellings. Expand names without accepting junctions or alternate links.
func cliCorePath(path string) string {
	if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 || path != filepath.Clean(path) ||
		strings.ContainsAny(path, "\r\n\"%*?") || strings.Contains(path[2:], ":") {
		return ""
	}
	input, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetLongPathName(input, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || n >= uint32(len(buf)) {
		return ""
	}
	long := windows.UTF16ToString(buf[:n])
	canonical, err := paths.Resolve(path)
	if err != nil || !strings.EqualFold(long, canonical) || strings.ContainsAny(canonical, "\r\n\"%*?") || !strings.EqualFold(filepath.Ext(canonical), ".exe") {
		return ""
	}
	return canonical
}

// Check the process creation time and image on a single handle. A recycled
// PID, a truncated path or a different install must not authorize a rule.
func cliProcessPath(proc trafficInstance) string {
	if proc.PID <= 0 || uint64(proc.PID) > 1<<32-1 || proc.StartedMS <= 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(proc.PID))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil || created.Nanoseconds()/int64(time.Millisecond) != proc.StartedMS {
		return ""
	}
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) != nil || size == 0 || size >= uint32(len(buf)) {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func (s *Service) firewallCandidate(ctx context.Context, sb *Sandbox, p *claudeGuestPin, source string) (*cliGrant, string) {
	spec := p.spec
	if !cliWSLPeer(spec.Host, source) {
		return nil, "源地址与 Windows 的 WSL 虚拟网卡不在同一子网，未修改防火墙。请重启沙箱以刷新网关。"
	}
	if p.verify(spec) != nil {
		return nil, "沙箱代理进程或监听端口已变化，请重新检测。"
	}
	cfg, e := s.runtime.readGuestConfigContext(ctx, sb)
	if e != nil || cfg.ProxyHost != spec.Host || cfg.ProxyPort != spec.Port || cfg.ProxyUsername != spec.Username || cfg.ProxyPassword != spec.Password {
		return nil, "WSL 当前代理配置与宿主不一致，请重启该沙箱。"
	}
	rules, e := s.runtime.guestAgentRead(ctx, sb, "nft list chain inet lee_sandbox output")
	if _, safe := guestRuleRelation(rules, cfg); e != nil || !safe {
		return nil, "WSL 出站规则复核未通过，请重新检测。"
	}
	chains, e := s.runtime.guestAgentRead(ctx, sb, cliOtherOutputChains)
	if e != nil || strings.TrimSpace(chains) != "clear" {
		if strings.TrimSpace(chains) == "additional" {
			return nil, "WSL 另有 IPv4 出站链，仍需核实其策略。未修改系统规则。"
		}
		return nil, "无法完整核实 WSL 出站链，未修改系统规则。"
	}
	if os.Getenv("LEE_SANDBOX_MIHOMO") != "" || os.Getenv("LEE_SANDBOX_SINGBOX") != "" {
		return nil, "检测到代理内核路径覆盖，无法为外部程序添加防火墙规则。"
	}
	exe := cliProcessPath(p.process)
	var expected string
	if spec.Kernel == KernelClash {
		expected, e = ClashCore(s.Paths)
	} else if spec.Kernel == KernelSingbox {
		expected, e = ProxyCore(s.Paths)
	}
	if exe == "" {
		return nil, "Windows 未返回当前代理进程的程序路径，无法限定入站规则。请用启动沙箱的 Windows 账户重试。"
	}
	actualFile, actualErr := os.Stat(exe)
	expectedFile, fileErr := os.Stat(expected)
	exe = cliCorePath(exe)
	expected = cliCorePath(expected)
	if e != nil || actualErr != nil || fileErr != nil || exe == "" || expected == "" || !actualFile.Mode().IsRegular() || !expectedFile.Mode().IsRegular() {
		return nil, "无法确认本机代理程序的实际路径，请检查程序安装目录和访问权限。"
	}
	if !strings.EqualFold(exe, expected) || !os.SameFile(actualFile, expectedFile) {
		return nil, "正在监听的代理来自其他安装目录。请保存工作，停止此沙箱，再由当前版本启动。未修改防火墙。"
	}
	g := cliRuleScope(sb.ID, spec, source, exe, p.process)
	decision := g.policy(ctx)
	offer, msg := cliRepairOffer(g, decision, isElevated())
	if decision == "block" || decision == "block-scoped" || offer != nil && offer.inspect {
		extra, public := cliCOMRules(ctx, g)
		if public && (decision == "block" || decision == "block-scoped") {
			g.inspect = true
			offer = &g
			msg = "可以核对本程序的公用网络规则。尚未修改。"
		}
		msg += extra
	}
	// A filtered desktop may not see a complete WMI/COM inventory. The
	// approved service can read it independently. An incomplete result on
	// the service side never authorizes a write.
	if offer == nil && ctx.Err() == nil && !isElevated() && cliServiceReviewable(decision) && cliNetworkStatus().State == "ready" {
		g.inspect = true
		return &g, "正在由网络服务复核 Windows 入站策略。"
	}
	return offer, msg
}

func cliRepairOffer(g cliGrant, decision string, elevated bool) (*cliGrant, string) {
	// A failed read never authorizes writing. The helper must repeat
	// every policy check in its own token before even offering a change.
	switch decision {
	case "denied", "inventory:ActiveStore:denied", "inventory:PersistentStore:denied",
		"inventory:blocks:denied", "inventory:ProtocolPort:denied",
		"inventory:Application:denied", "inventory:Address:denied":
		if !elevated {
			g.inspect = true
			return &g, "Windows 拒绝当前账户读取入站规则。可授权检查，尚未添加规则。"
		}
	}
	return cliEvaluatePolicy(g, decision)
}

// A WSL reboot or an upgrade can change the source, port or program.
// The standalone report can look this scope up, but cannot authorize it.
func cliRuleScope(id string, spec GuestProxySpec, source, exe string, process trafficInstance) cliGrant {
	key := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d|%s", id, spec.Host, source, spec.Port, strings.ToLower(exe))))
	return cliGrant{host: spec.Host, guest: source, port: spec.Port, program: exe, process: process, name: fmt.Sprintf("LeeSandbox-WSL-%x", key[:8]), profiles: "domain,private,public"}
}

func cliEvaluatePolicy(g cliGrant, decision string) (*cliGrant, string) {
	if reason := cliInventoryMessage(decision); reason != "" {
		return nil, reason
	}
	switch decision {
	case "eligible:domain", "eligible:private", "eligible:public":
		g.profiles = strings.TrimPrefix(decision, "eligible:")
		decision = "eligible"
	}
	switch decision {
	case "eligible":
		return &g, "Windows 默认阻止未允许的入站连接，允许合并本地规则。尚未证明拦截原因，可授权添加限定规则后复测。"
	case "off":
		return nil, "相关 Windows 防火墙配置文件未开启。请检查 Hyper-V、WSL 网络或安全软件日志。"
	case "block":
		return nil, "存在可能匹配的显式阻止规则，不能用允许规则覆盖。请联系管理员核对。"
	case "policy":
		return nil, "防火墙配置不一致或策略不允许本地例外，未修改。"
	case "exists":
		return nil, "已有此入口的规则，请在高级防火墙中按前缀 " + g.name + " 查询，核对规则状态及其他阻止策略。"
	case "inventory":
		return nil, "Windows 未返回完整的入站规则，无法判断是否存在阻止规则，未添加规则。"
	case "profiles-unreadable":
		return nil, "无法读取 Windows 防火墙的有效配置文件，请确认防火墙服务和策略读取权限。未添加规则。"
	case "profile-values":
		return nil, "Windows 未返回完整的入站默认策略与本地规则合并设置，未添加规则。"
	case "denied":
		return nil, "Windows 拒绝当前账户读取 WMI 网络策略，请联系管理员检查读取权限。未添加规则。"
	case "provider":
		return nil, "无法连接 Windows 防火墙策略提供程序，请检查 WMI 与防火墙服务是否可用。未添加规则。"
	}
	if decision == "" {
		return nil, "Windows 有效策略查询超时或已取消，请稍后重新检测。未添加规则。"
	}
	return nil, "Windows 未能确认入站策略，未添加规则。"
}

func (g cliGrant) args() string {
	return windows.ComposeCommandLine([]string{"advfirewall", "firewall", "add", "rule", "name=" + g.name, "dir=in", "action=allow", "protocol=TCP", "localip=" + g.host, "localport=" + strconv.Itoa(g.port), "remoteip=" + g.guest, "program=" + g.program, "profile=" + g.profiles, "edge=no", "enable=yes"})
}

func (s *Service) allowCLI(ctx context.Context, sb *Sandbox, c *cliCheck) error {
	grant := *c.grant
	rule := grant
	rule.name += "-" + randomHex(16)
	title, _ := windows.UTF16PtrFromString("Lee Sandbox · Windows 防火墙")
	message := grant.scope() + "\n本次规则名 " + rule.name + "\n\nWSL 中的其他发行版可能共享此源地址，仍需沙箱代理认证。若新规则未生效，将在确认归属后请求撤销该条规则，Windows 可能再次要求授权。是否继续？"
	if grant.inspect {
		message = grant.scope() + "\n\n请使用当前 Windows 账户确认系统授权。是否继续检查？"
	}
	prompt, _ := windows.UTF16PtrFromString(message)
	choice, e := windows.MessageBox(0, prompt, title, windows.MB_ICONWARNING|windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_SETFOREGROUND)
	if e != nil || choice != 6 /* IDYES */ {
		return errors.New("已取消授权，未添加规则")
	}
	release, e := s.acquireSandboxOpLock(sb.ID, "cli-firewall", "")
	if e != nil {
		return e
	}
	defer release()
	if current, ok := s.cliChecks.Load(sb.ID); !ok || current != c || c.proof.source == "" || time.Now().After(c.until.Add(5*time.Minute)) {
		return ErrLineRevisionConflict
	}
	var proof cliProof
	_, now := s.inspectCLI(ctx, sb.ID, c.route, &proof)
	if now == nil || *now != grant || ctx.Err() != nil || proof != c.proof || time.Now().After(c.until.Add(5*time.Minute)) {
		return errors.New("入口、策略或探测结果已变化，请重新检测")
	}
	if !s.cliChecks.CompareAndDelete(sb.ID, c) {
		return ErrLineRevisionConflict
	}
	if grant.inspect {
		return s.runInspectorCheck(ctx, sb, c, grant)
	}
	return runCLIWallTransaction(ctx, rule, cliWallOps{
		read:  readCLIWall,
		apply: runCLIWallTool,
		probe: func(ctx context.Context) error {
			spec, err := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
			pin := &claudeGuestPin{spec, grant.process}
			if err != nil || spec.Host != grant.host || spec.Port != grant.port || pin.verify(spec) != nil ||
				!cliWSLPeer(grant.host, grant.guest) || s.cliProofFor(ctx, sb, c.proof.route, c.proof.owner, spec) != c.proof {
				return errCLIRepairChanged
			}
			source, status := s.localChallenge(ctx, sb, pin)
			if source != grant.guest || status != "407" {
				return errCLIProbe
			}
			if pin.verify(spec) != nil || !strings.EqualFold(cliCorePath(cliProcessPath(grant.process)), grant.program) {
				return errCLIRepairChanged
			}
			return nil
		},
	})
}

// Only a fixed System32 executable and typed, freshly revalidated
// parameters cross the elevation boundary. Never elevate a shell.
func runCLIWallTool(g cliGrant, rollback bool) error {
	if g.inspect {
		return errors.New("只读检查不能修改入站规则")
	}
	if !rollback && (!cliWSLPeer(g.host, g.guest) || !claudeGuestListener(g.host, g.port, g.process) ||
		!strings.EqualFold(cliCorePath(cliProcessPath(g.process)), g.program)) {
		return errors.New("代理进程或 WSL 入口已变化，已取消授权")
	}
	d, e := windows.GetSystemDirectory()
	if e != nil {
		return e
	}
	file, _ := windows.UTF16PtrFromString(filepath.Join(d, "netsh.exe"))
	args, e := windows.UTF16PtrFromString(g.wallArgs(rollback))
	if e != nil {
		return e
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	cwd, _ := windows.UTF16PtrFromString(d)
	info := installShellInfo{mask: 0x40 | 0x100, verb: verb, file: file, parameters: args, directory: cwd, show: windows.SW_SHOWNORMAL}
	info.size = uint32(unsafe.Sizeof(info))
	ok, _, _ := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(&info)
	if ok == 0 || info.process == 0 {
		return errors.New("未获得 Windows 授权或未能启动系统防火墙工具")
	}
	defer windows.CloseHandle(info.process)
	w, e := windows.WaitForSingleObject(info.process, 30000)
	var code uint32
	if e != nil || w != 0 || windows.GetExitCodeProcess(info.process, &code) != nil || code != 0 {
		return errors.New("未能确认 Windows 已完成规则操作，请在高级防火墙中核对")
	}
	return nil
}

// Return only a verdict, never another application's firewall contents.
const cliOtherOutputChains = `set -eo pipefail
export PATH=/usr/sbin:/usr/bin:/bin
nft -j list chains | jq -er '
[.nftables[].chain? | select(.hook?=="output" and (.family=="ip" or .family=="inet"))] as $chains |
if ($chains|length)>1 then "additional"
elif ($chains|length)==1 and $chains[0].family=="inet" and $chains[0].table=="lee_sandbox" and $chains[0].name=="output" and $chains[0].policy=="drop" then "clear"
else "unknown" end'`
