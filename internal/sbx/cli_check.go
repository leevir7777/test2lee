package sbx

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// A result can paint the dashboard only. Terminal handoff always takes a
// new credential, process and route snapshot under the lifecycle lock.
type cliCheck struct {
	route     liveExitRoute
	key       [32]byte
	proof     cliProof
	done      chan struct{}
	cancel    context.CancelFunc
	start     time.Time
	until     time.Time
	result    ClaudeNetworkProbe
	grant     *cliGrant
	automatic *cliCheckReply
}
type cliGrant struct {
	host, guest, program, profiles, name string
	port                                 int
	process                              trafficInstance
	inspect                              bool   // consent to inspect only, never permission to add
	prior                                string // computed by the elevated policy reader, never supplied through IPC
}

func (s *Service) scheduleCLI(ctx context.Context, sb *Sandbox, fresh bool) *cliCheck {
	route, ok := s.liveRoute(ctx, sb)
	if !ok || sb.Status != StatusRunning || s.launchDisabled {
		return nil
	}
	key, e := s.cliKey(ctx, sb)
	if e != nil {
		return nil
	}
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	if s.samplingClosed {
		return nil
	}
	if raw, ok := s.cliChecks.Load(sb.ID); ok {
		old := raw.(*cliCheck)
		if old.route == route && old.key == key {
			select {
			case <-old.done:
				if !fresh && time.Now().Before(old.until) {
					return old
				}
			default:
				return old
			}
		}
		old.cancel()
	}
	run, cancel := context.WithTimeout(context.Background(), cliServiceWaitBudget)
	c := &cliCheck{key: key, route: route, done: make(chan struct{}), cancel: cancel, start: time.Now()}
	s.cliChecks.Store(sb.ID, c)
	s.desktopSampling.Add(1)
	go func(id string) {
		defer s.desktopSampling.Done()
		defer cancel()
		defer close(c.done)
		first, finish := context.WithTimeout(run, 110*time.Second)
		c.result, c.grant = s.inspectCLI(first, id, route, &c.proof)
		finish()
		if c.grant != nil && c.result.OpenFirewall && run.Err() == nil {
			s.autoCLIService(run, id, c)
		}
		c.until = time.Now().Add(20 * time.Second)
	}(sb.ID)
	return c
}

func cliFailure(detail string) ClaudeNetworkProbe {
	return ClaudeNetworkProbe{State: "guest_proxy_unverified", LoginState: "unknown", ErrorClass: ErrClassUnavailable, Detail: detail}
}

func (s *Service) inspectCLI(ctx context.Context, id string, live liveExitRoute, proof *cliProof) (ClaudeNetworkProbe, *cliGrant) {
	fail := func(msg string) (ClaudeNetworkProbe, *cliGrant) { return cliFailure(msg), nil }
	sb, e := s.Store.GetSandbox(id)
	if e != nil {
		return fail("沙箱已变化")
	}
	owner, e := s.runningWorkspace(ctx, sb)
	if e != nil {
		return fail("无法确认 WSL 沙箱正在运行")
	}
	ports, e := s.Paths.LookupPorts(id)
	if e != nil {
		return fail("无法确认代理端口")
	}
	route, e := s.readClaudeTerminalRoute(ctx, sb, ports)
	if e != nil || route.live != live {
		return fail("无法确认当前代理进程和线路")
	}
	spec, e := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
	pin := &claudeGuestPin{spec, live.Proxy.Process}
	valid := func() bool {
		return ctx.Err() == nil && pin.verify(spec) == nil && s.confirmRunningWorkspace(ctx, sb, owner) == nil && s.confirmClaudeTerminalRoute(ctx, sb, ports, route) == nil
	}
	if e != nil || !valid() {
		return fail("无法确认 WSL 网关和本沙箱代理监听。请重新启动此沙箱以刷新入口")
	}
	refreshed := false
	if proof != nil {
		*proof = s.cliProofFor(ctx, sb, route, owner, spec)
		if proof.source != "" && !s.Store.writeBlocked.Load() && s.staleCLIEnv(ctx, sb, spec) {
			// Never queue a background writer behind a launch. The foreground
			// launcher publishes the managed environment itself under the same lock.
			done := make(chan struct{})
			if _, busy := s.cliWriting.LoadOrStore(sb.ID, done); !busy {
				if release, err := s.acquireSandboxOpLock(sb.ID, "cli-env-refresh", ""); err == nil {
					if valid() {
						refreshed = s.refreshLocalTerminalProxy(ctx, sb, owner)
					}
					_ = release()
				}
				close(done)
				s.cliWriting.Delete(sb.ID)
			}
		}
	}
	p := s.checkClaudeRoutePinned(ctx, sb, false, pin)
	var g *cliGrant
	if p.State == "guest_proxy_unreachable" && p.ErrorClass == ErrClassTimeout && valid() {
		// A separate system-shell TCP check avoids curl configuration,
		// proxy environment and user-installed binaries.
		before, haveBefore := s.cliAllowSample(ctx, sb, spec)
		started := time.Now()
		source, status := s.localChallenge(ctx, sb, pin)
		finished := time.Now()
		if status == "407" && valid() {
			p = s.checkClaudeRoutePinned(ctx, sb, false, pin)
			if p.State == "guest_proxy_unreachable" {
				p.Detail += "。独立连接收到 HTTP 407，请检查沙箱内 curl 及本机名解析"
			}
		} else if status == "timeout" && source != "" && valid() {
			after, haveAfter := s.cliAllowSample(ctx, sb, spec)
			path := fmt.Sprintf("WSL 虚拟网络 %s → Windows 代理 %s:%d。", source, spec.Host, spec.Port)
			p.Detail = path + "沙箱内两种连接测试均超时，未切换直连。"
			var msg string
			switch {
			case !valid():
				return fail("检查期间沙箱或代理已变化，请重试")
			case !cliHostChallenge(ctx, spec):
				msg = "Windows 本机也未从此端口收到代理认证要求。请先重启该沙箱的网络组件。"
			case haveBefore && haveAfter && after <= before:
				msg = "Windows 本机收到 HTTP 407，但探测期间该端口的 WSL 放行计数未增加。请先检查沙箱网络。"
			case proof != nil && proof.source != "":
				p.Detail += "Windows 本机收到代理认证要求（HTTP 407）。"
				if haveBefore && haveAfter {
					p.Detail += "该端口的 WSL 放行计数已增加。"
				}
				p.OpenFirewall = true
				g, msg = s.firewallCandidate(ctx, sb, pin, source)
			default:
				msg = "未核实 WSL 网络服务的配置代际，未修改系统规则。"
			}
			p.Detail += msg
			if evidence := cliDropEvidence(ctx, source, spec, started, finished); evidence.matched {
				p.Detail += evidence.text
			}
			if g != nil && s.cliProofFor(ctx, sb, route, owner, spec) != *proof {
				return fail("探测期间 WSL 网络配置已变化，请重新检测")
			}
			if g != nil {
				p.FirewallScope = g.scope()
			}
		} else {
			p.Detail += "。独立探测未能确认 WSL 到主机的路由和认证响应，未修改防火墙"
		}
	}
	if !valid() {
		return fail("检查期间沙箱或代理已变化，请重试")
	}
	if p.Detail == "" {
		p.Detail = p.summary()
	}
	if p.State == "proxy_ok" && p.Transport != nil && (p.Attempts > 1 || p.Transport.TotalMS >= 8000) {
		p.Detail += "。本次 API 探测有重试或等待较久，Claude 启动时的新连接仍可能超时"
	}
	if refreshed {
		p.Detail += "。已刷新此沙箱过期的终端代理环境"
	}
	return p, g
}

func (g cliGrant) scope() string {
	if g.inspect {
		return fmt.Sprintf("先授权检查 WSL %s → %s:%d。若需更改此程序的入站规则，将单独显示范围并再次征求同意。", g.guest, g.host, g.port)
	}
	return fmt.Sprintf("仅允许 WSL %s → %s:%d 入站 TCP，程序 %s，配置文件 %s。Windows 会保留生效规则，可在高级防火墙中按名称前缀 %s 查找。", g.guest, g.host, g.port, g.program, g.profiles, g.name)
}

func localChallengeScript(host string, port int) string {
	return `set -eu
export PATH=/usr/sbin:/usr/bin:/bin
runuser -u workspace -- env -i PATH=/usr/sbin:/usr/bin:/bin /bin/bash --noprofile --norc -s <<'LEE_LOCAL'
host=` + shQuote(host) + "\nport=" + strconv.Itoa(port) + `
ip -4 route get "$host" | head -n1
timeout 3 /bin/bash --noprofile --norc -c 'exec 3<>"/dev/tcp/$1/$2" || exit 2
echo connected
printf "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n" >&3
read -r protocol code rest <&3 || exit 3
[[ "$protocol" == HTTP/1.* && "$code" == 407 ]] && echo 407' -- "$host" "$port" 2>/dev/null
if [ "$?" = 124 ]; then echo timeout; fi
LEE_LOCAL
`
}

func (s *Service) localChallenge(ctx context.Context, sb *Sandbox, p *claudeGuestPin) (string, string) {
	out, e := s.rootExecGuest(ctx, sb, localChallengeScript(p.spec.Host, p.spec.Port))
	if e != nil {
		return "", ""
	}
	return challengeResult(p.spec.Host, out)
}

func challengeResult(host, out string) (string, string) {
	line, status, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if status != "connected\n407" && status != "timeout" {
		return "", ""
	}
	if status == "connected\n407" {
		if host == "127.0.0.1" {
			// Mirrored networking has no NAT peer to authorize.
			return "", "407"
		}
		status = "407"
	}
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != host || f[1] != "dev" || f[3] != "src" {
		return "", ""
	}
	ip := net.ParseIP(f[4])
	if ip.To4() == nil || !ip.IsPrivate() || ip.String() != f[4] || ip.String() == host {
		return "", ""
	}
	return ip.String(), status
}

// A successful allowCLI includes an anonymous 407 from the actual guest.
// Keep that evidence on this response only. A concurrent check may have
// started before the repair, or the route or the WSL instance may have
// changed. Neither a 407 nor this annotation can authorize a CLI launch.
type cliCheckReply struct {
	ClaudeNetworkProbe
	WSLProxyChallenge int  `json:"wsl_proxy_challenge,omitempty"`
	RepairError       bool `json:"repair_error,omitempty"`
}

func cliRepairReply(before, after *cliCheck, repairedAt time.Time) cliCheckReply {
	reply := cliCheckReply{ClaudeNetworkProbe: after.result}
	if before == nil || before.grant == nil || repairedAt.IsZero() || after.start.Before(repairedAt) ||
		before.key != after.key || before.route != after.route || before.proof != after.proof ||
		after.proof.source == "" || after.proof.route.live != after.route || after.grant != nil ||
		after.result.OpenFirewall || !after.result.ProxyReachable {
		return reply
	}
	g := before.grant
	if g.host != after.proof.host || g.port != after.proof.port || g.process != after.route.Proxy.Process {
		return reply
	}
	switch after.result.State {
	case "proxy_ok", "origin_rejected", "proxy_auth_failed", "proxy_auth_open", "response_mismatch",
		"dns_failed", "tls_failed", "protocol_error", "upstream_unreachable":
		reply.WSLProxyChallenge = http.StatusProxyAuthRequired
	}
	return reply
}

func (s *Server) handleCLICheck(w http.ResponseWriter, r *http.Request) {
	svc, ok := s.backend.(*Service)
	if !ok || svc.launchDisabled || s.desktop == nil {
		writeError(w, 403, "需要桌面服务")
		return
	}
	ctx := r.Context()
	sb, e := svc.Store.GetSandbox(r.PathValue("id"))
	if e != nil {
		adminErr(w, e)
		return
	}
	action := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	fresh := r.URL.Query().Get("retry") == "1"
	var repaired *cliCheck
	var repairedAt time.Time
	if action != "claude-network-check" {
		v, found := svc.cliChecks.Load(sb.ID)
		if !found {
			adminErr(w, ErrInvalid)
			return
		}
		old := v.(*cliCheck)
		select {
		case <-old.done:
		default:
			adminErr(w, ErrSandboxOpBusy)
			return
		}
		if !old.result.OpenFirewall || time.Now().After(old.until.Add(5*time.Minute)) {
			adminErr(w, errors.New("请重新检测 WSL 入口"))
			return
		}
		if action == "claude-firewall" {
			if e := openCLIWall(); e != nil {
				adminErr(w, e)
				return
			}
			writeJSON(w, 200, map[string]bool{"opened": true})
			return
		}
		if old.grant == nil {
			adminErr(w, ErrInvalid)
			return
		}
		if e := svc.allowCLI(ctx, sb, old); e != nil {
			adminErr(w, e)
			return
		}
		repaired, repairedAt = old, time.Now()
		fresh = true
	}
	c := svc.scheduleCLI(ctx, sb, fresh)
	if c == nil {
		writeJSON(w, 200, cliFailure("未确认运行中的沙箱"))
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-c.done:
		if c.automatic != nil {
			if current, ok := svc.cliChecks.Load(sb.ID); ok && current == c {
				writeJSON(w, 200, c.automatic)
				return
			}
		}
		if repaired != nil {
			if current, ok := svc.cliChecks.Load(sb.ID); ok && current == c {
				writeJSON(w, 200, cliRepairReply(repaired, c, repairedAt))
				return
			}
		}
		writeJSON(w, 200, c.result)
	}
}

type cliProof struct {
	route                       claudeTerminalRoute
	owner                       wslPlacement
	source, boot, started, host string
	pid, port                   int
}

func (s *Service) cliKey(ctx context.Context, sb *Sandbox) ([32]byte, error) {
	p, e := s.Paths.LookupPorts(sb.ID)
	if e != nil {
		return [32]byte{}, e
	}
	k, e := s.networkSelection(ctx, sb, p)
	return sha256.Sum256([]byte(fmt.Sprintf("%x|%v|%q|%q|%q", k, p, sb.Locale, sb.Timezone, sb.ClaudeConfigJSON))), e
}

func (s *Service) cliProofFor(ctx context.Context, sb *Sandbox, route claudeTerminalRoute, owner wslPlacement, spec GuestProxySpec) cliProof {
	st, e := s.runtime.guestAgentStateContext(ctx, sb)
	if e != nil || st.BootID == "" || !validGuestSourceID(st.ConfigSourceID) || guestAgentReady(sb, st, time.Now()) != "" || st.ProxyHost != spec.Host || st.ProxyPort != spec.Port {
		return cliProof{}
	}
	return cliProof{route, owner, st.ConfigSourceID, st.BootID, st.StartedAt, spec.Host, st.PID, st.ProxyPort}
}

func (s *Service) joinCLI(ctx context.Context, sb *Sandbox, pin *claudeGuestPin) (ClaudeNetworkProbe, bool) {
	raw, ok := s.cliChecks.Load(sb.ID)
	if !ok {
		return ClaudeNetworkProbe{}, false
	}
	c := raw.(*cliCheck)
	key, e := s.cliKey(ctx, sb)
	if e != nil || key != c.key || c.route.Proxy.Process != pin.process {
		return ClaudeNetworkProbe{}, false
	}
	joined, err := cliWaitJoin(ctx, c)
	if err != nil {
		return cliFailure("检查已取消"), true
	}
	if !joined {
		return ClaudeNetworkProbe{}, false
	}
	if c.proof.source == "" || time.Now().After(c.until.Add(-5*time.Second)) {
		return ClaudeNetworkProbe{}, false
	}
	current, e := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
	ports, pe := s.Paths.LookupPorts(sb.ID)
	if e != nil || pe != nil || pin.verify(current) != nil || s.confirmRunningWorkspace(ctx, sb, c.proof.owner) != nil || s.confirmClaudeTerminalRoute(ctx, sb, ports, c.proof.route) != nil || s.cliProofFor(ctx, sb, c.proof.route, c.proof.owner, current) != c.proof {
		return cliFailure("预检后 WSL、线路或代理身份已变化，请重试"), true
	}
	if v, _ := s.cliChecks.Load(sb.ID); v != c || ctx.Err() != nil {
		return cliFailure("预检已取消或已失效，请重试"), true
	}
	if c.result.State != "proxy_ok" && time.Now().After(c.until.Add(-17*time.Second)) {
		return ClaudeNetworkProbe{}, false
	}
	return c.result, true
}

// Compare only root-owned managed files. Do not source or return shell
// variables, command output or credentials to the host.
func (s *Service) staleCLIEnv(ctx context.Context, sb *Sandbox, spec GuestProxySpec) bool {
	script := `set -eu
export PATH=/usr/bin:/bin
f=` + guestProxyEnvFile + `
test ! -L "$f"
if ! test -e "$f";then echo stale;exit;fi
test -f "$f"
test "$(stat -Lc '%u:%h' "$f")" = 0:1
grep -Fxq '# Lee Sandbox: network path of the Claude Code CLI.' "$f"
if ! cmp -s -n ` + strconv.Itoa(len(ClaudeProxyProfileScriptForSpec(spec))) + ` "$f" - <<'LEE_CLI_COMPARE'
` + ClaudeProxyProfileScriptForSpec(spec) + `LEE_CLI_COMPARE
then echo stale;fi`
	out, e := s.runtime.guestAgentRead(ctx, sb, script)
	return e == nil && strings.TrimSpace(out) == "stale"
}
