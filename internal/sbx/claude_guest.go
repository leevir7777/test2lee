package sbx

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

type claudeGuestPin struct {
	spec    GuestProxySpec
	process trafficInstance
}

// OpenTerminal holds the sandbox lock. The ordinary repair shell must remain
// available when the network is down. Only check local state, never request
// a remote API or modify ports, package manager settings or system services.
func (s *Service) refreshLocalTerminalProxy(parent context.Context, sb *Sandbox, owner wslPlacement) bool {
	ctx, cancel := context.WithTimeout(parent, guestQueryBudget)
	defer cancel()
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return false
	}
	route, err := s.readClaudeTerminalRoute(ctx, sb, ports)
	if err != nil {
		return false
	}
	spec, err := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
	if err != nil || spec.Port != ports.VMSocks {
		return false
	}
	pin := claudeGuestPin{spec, route.live.Proxy.Process}
	if pin.verify(spec) != nil {
		return false
	}
	return s.runtime.refreshTerminalEnv(ctx, sb, spec, func() bool {
		current, err := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
		return err == nil && current == spec && s.confirmClaudeTerminalRoute(ctx, sb, ports, route) == nil &&
			pin.verify(current) == nil && s.confirmRunningWorkspace(ctx, sb, owner) == nil
	})
}

// Do not write a global profile for a routine terminal open. Reuse the
// atomic credential file writer, with the live config inode pinned until
// publication. No root script output can be included in a user-facing error.
func (r *Runtime) refreshTerminalEnv(ctx context.Context, sb *Sandbox, spec GuestProxySpec, confirm func() bool) bool {
	if spec.Password == "" || spec.Password != sb.GuestProxyPassword || spec.Password == sb.RootPassword ||
		spec.Username == "" || strings.ContainsAny(spec.Username+spec.Password+spec.Host, "\r\n\x00") ||
		spec != NewGuestProxySpec(spec.Kernel, spec.Host, spec.Port, spec.Username, spec.Password) {
		return false
	}
	cfg, err := r.readGuestConfigContext(ctx, sb)
	if err != nil || !validGuestSourceID(cfg.SourceID) || cfg.ProxyHost != spec.Host || cfg.ProxyPort != spec.Port ||
		cfg.ProxyUsername != spec.Username || cfg.ProxyPassword != spec.Password {
		return false
	}
	state, err := r.liveGuestStateContext(ctx, sb, cfg)
	if err != nil || guestAgentReady(sb, state, time.Now()) != "" || !confirm() || ctx.Err() != nil {
		return false
	}
	script := "set -euo pipefail\numask 077\n" +
		"test ! -L /etc/lee-sandbox\ntest \"$(stat -Lc '%u:%a' /etc/lee-sandbox)\" = 0:755\n" +
		"test ! -L " + guestProxyEnvFile + "\n" +
		"if test -e " + guestProxyEnvFile + "; then\n" +
		" test -f " + guestProxyEnvFile + "\n test \"$(stat -Lc '%u:%h' " + guestProxyEnvFile + ")\" = 0:1\n" +
		" grep -Fxq '# Lee Sandbox: network path of the Claude Code CLI.' " + guestProxyEnvFile + "\nfi\n" +
		"test \"$(stat -Lc '%d:%i' " + GuestRuntimeConfigPath + ")\" = " + shQuote(cfg.SourceID) + "\n" +
		renderGuestProxyEnvFile(spec, ClaudeProxyProfileScriptForSpec(spec))
	_, err = r.RootExecContext(ctx, sb, script)
	return err == nil && ctx.Err() == nil
}

// The browser listener on loopback is not evidence that this VM listener
// exists. Never send a credential to an arbitrary default gateway.
func (p *claudeGuestPin) verify(current GuestProxySpec) error {
	if p == nil || current != p.spec {
		return fmt.Errorf("%w: WSL 主机代理地址、端口或凭据已变化，请重试", ErrInvalid)
	}
	if usesLima {
		if current.Host != limaGateway || p.process.PID <= 0 || p.process.StartedMS <= 0 || !proxyPortOwnersMatch(p.process.PID, current.Port) || processCreationMS(p.process.PID) != p.process.StartedMS {
			return fmt.Errorf("%w: 无法确认本沙箱的代理进程和本机监听地址", ErrInvalid)
		}
		return nil
	}
	if !slices.Contains(guestBindAddresses(), current.Host) {
		return fmt.Errorf("%w: WSL 网关与 Windows 的 WSL 网卡不匹配。请检查 WSL 网络模式后重新启动沙箱", ErrInvalid)
	}
	if !claudeGuestListener(current.Host, current.Port, p.process) {
		return fmt.Errorf("%w: 无法确认此沙箱的 Windows 代理正监听 WSL 入口。请重新启动此沙箱后重试", ErrInvalid)
	}
	return nil
}

// Give a local connect one second and allow up to three seconds per read.
// Retry only an unestablished TCP connection. No CONNECT response, HTTP
// status, certificate error or successful control may trigger another read.
func claudeLaunchControls(anon, wrong, target string) string {
	const options = "--max-time 3 --connect-timeout 1 -o /dev/null -w '%{http_code} CONNECT=%{http_connect} %{time_connect}'"
	step := func(name, proxy string) string {
		// Match classifyGuestProbe's CONNECT controls before the real
		// credential can reach the listener. Mihomo rejects bad auth with 403.
		expected := "'56:000 CONNECT=407'"
		if name == "WRONG" {
			expected += "|'56:000 CONNECT=403'"
		}
		cmd := "for attempt in 1 2 3; do\n  status=0\n  line=$(" + guestProbeCurl(proxy, target, options) + ") || status=$?\n" + `  case "$status:$line" in
    '28:000 CONNECT=000 0.000000'|'7:000 CONNECT=000 0.000000')
      if [ "$attempt" -lt 3 ]; then
        if [ "$status" = 7 ]; then sleep 0.2; fi
        continue
      fi
      printf '@@LOCAL_TCP@@\n000 CONNECT=000'
      exit "$status"
      ;;
  esac
  case "$status:${line% *}" in
    ` + expected + `) ;;
    *) printf '@@LOCAL_CONTROL@@\nunverified'; exit 125 ;;
  esac
  printf '%s' "${line% *}"
  exit "$status"
done`
		return guestProbeStep(name, cmd) + "if [ \"$rc\" != 56 ]; then exit 0; fi\n"
	}
	return guestProbePrelude + step("NOAUTH", anon) + step("WRONG", wrong)
}

// Inspect only the managed config and rules, never send anything to
// another address or change the policy to make a failed probe pass.
func (s *Service) explainClaudeGuestTCP(ctx context.Context, sb *Sandbox, p *claudeGuestPin) string {
	if ctx.Err() != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	if err := p.verify(p.spec); err != nil {
		return "。" + err.Error()
	}
	cfg, err := s.runtime.readGuestConfigContext(ctx, sb)
	if err != nil {
		return "。无法核实 WSL 内的代理配置，请检查沙箱网络"
	}
	if cfg.ProxyHost != p.spec.Host || cfg.ProxyPort != p.spec.Port {
		return "。WSL 内的代理配置已过期，请保存工作后重启此沙箱"
	}
	rules, err := s.runtime.guestAgentRead(ctx, sb, "nft list chain inet lee_sandbox output")
	if err != nil || strings.TrimSpace(rules) == "" {
		return "。无法核实 WSL 出站规则，请检查沙箱网络"
	}
	if _, safe := guestRuleRelation(rules, cfg); !safe {
		return "。WSL 出站规则与代理配置不一致，请检查沙箱网络"
	}
	return fmt.Sprintf("。主机代理 %s:%d 正在监听，沙箱出站规则已核对。请检查 WSL 网络及 Windows 或 Hyper-V 防火墙对该入口的访问限制", p.spec.Host, p.spec.Port)
}
