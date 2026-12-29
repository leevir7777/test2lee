package sbx

// verify.go 是「一条命令看清代理有没有真的走通」：内核、节点、guest 防火墙、
// guest 到代理口的连通性、端口映射、目录映射、浏览器连接，逐项给结论。
// 所有结论都来自现查现测（控制口、guest 里的 state.json、真连端口），
// 不读缓存，也不把「进程在」当成「代理通」。

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Probe results are three-state on purpose: a failed command or unparseable
// output is Unknown, never a silent success.
const (
	ProbeOK      = "ok"
	ProbeFail    = "fail"
	ProbeUnknown = "unknown"
)

// VerifyCheck 是自检里的一项。Status 为三态：ok / fail / unknown。
type VerifyCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// ErrorClass 是 P0-01 统一分类（仅代理相关检查项填写），如 proxy_absent。
	ErrorClass string `json:"error_class,omitempty"`
}

// Lima usernet forwards the pinned guest gateway to the host's loopback.
// Keep the listener check on the Mac and the TCP probe inside the VM.
func verifyGuestProxyHost(hosts []string, host string, armLima bool) bool {
	if armLima {
		return host == limaGateway && slices.Contains(hosts, "127.0.0.1")
	}
	return slices.Contains(hosts, host)
}

// reachability parses the guest probe output strictly. The old code used
// strings.Contains(out, "reachable"), which also matched "unreachable" and
// reported a broken link as healthy. Anything other than exactly one known
// marker is unknown.
func reachability(output string, err error) string {
	if err != nil {
		return ProbeUnknown
	}
	switch strings.TrimSpace(output) {
	case "reachable":
		return ProbeOK
	case "unreachable":
		return ProbeFail
	default:
		return ProbeUnknown
	}
}

// VerifyReport 是 GetVerify 返回的全部检查项。
type VerifyReport struct {
	SandboxID string        `json:"sandbox_id"`
	OK        bool          `json:"ok"`
	Checks    []VerifyCheck `json:"checks"`
}

// Verify 对沙箱做一次代理链路自检。
func (s *Service) Verify(id string) (VerifyReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return VerifyReport{}, err
	}
	report := VerifyReport{SandboxID: sb.ID}
	add := func(name string, ok bool, detail string) {
		status := ProbeFail
		if ok {
			status = ProbeOK
		}
		report.Checks = append(report.Checks, VerifyCheck{Name: name, OK: ok, Status: status, Detail: detail})
	}
	addStatus := func(name string, ok bool, status, detail string) {
		report.Checks = append(report.Checks, VerifyCheck{Name: name, OK: ok, Status: status, Detail: detail})
	}
	running := s.runtime.Running(sb)
	if !running {
		add("sandbox", false, "沙箱没在运行，先启动")
		report.OK = false
		return report, nil
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		add("ports", false, "读不到端口记录："+err.Error())
		report.OK = false
		return report, nil
	}

	kernel := s.kernel(sb)
	// 1) 内核在跑，且是沙箱选的那个
	version, ok := proxyVersion(ports, clashSecret(sb))
	switch {
	case !ok:
		add("kernel", false, fmt.Sprintf("控制口 127.0.0.1:%d 没有响应", ports.ClashAPI))
	case kernel == KernelClash && isSingboxVersion(version):
		add("kernel", false, "端口上跑的是 sing-box，不是选的 mihomo："+version)
	default:
		add("kernel", true, fmt.Sprintf("%s · %s", kernel, version))
	}

	// 2) 节点：mihomo 的 selector 里当前选的是谁
	if kernel == KernelClash && ok {
		selected, err := ClashSelected(ports, clashSecret(sb))
		if err != nil {
			add("node", false, "读不到线路选择："+err.Error())
		} else if strings.TrimSpace(selected) == "" || strings.EqualFold(selected, "DIRECT") {
			add("node", false, "线路组还没有选中的节点")
		} else {
			pool, _ := s.poolEgresses(sb)
			_, _, nameByID, _ := clashNodes(pool)
			inPool := false
			for _, name := range nameByID {
				if name == selected {
					inPool = true
					break
				}
			}
			if inPool {
				add("node", true, "当前节点："+selected)
			} else {
				add("node", false, "选中的节点不在线路池里："+selected)
			}
		}
	}

	// 3) 升级后即使旧代理仍占用同一端口，其监听配置和凭据也可能已过期。
	hosts := guestBindAddresses()
	binding := guestBindingStatus(s.Paths.BrowserDir(sb.ID), kernel, ports.VMSocks, sb, hosts)
	switch binding {
	case ProbeOK:
		add("guest-bindings", true, "宿主代理的来宾监听地址、端口和凭据配置与沙箱一致")
	case ProbeFail:
		add("guest-bindings", false, "宿主代理的来宾监听或凭据配置已不匹配，请重新启动沙箱")
	default:
		addStatus("guest-bindings", false, ProbeUnknown, "无法核实宿主代理的来宾监听和凭据配置")
	}

	// 只接受当前 systemd 主进程和这次启动产生的心跳。
	cfg, cfgErr := s.runtime.readGuestConfig(sb)
	hostMatches := verifyGuestProxyHost(hosts, cfg.ProxyHost, usesArmLima)
	switch {
	case errors.Is(cfgErr, errGuestConfigMismatch):
		add("guest-agent", false, "来宾配置中的沙箱标识或代理凭据与当前沙箱不一致，请重新启动沙箱")
	case cfgErr != nil:
		addStatus("guest-agent", false, ProbeUnknown, "无法确认当前沙箱的来宾配置")
	case cfg.ProxyPort != ports.VMSocks:
		add("guest-agent", false, "来宾配置与当前沙箱的代理端口不一致")
	case !hostMatches:
		add("guest-agent", false, "来宾配置中的代理地址不属于当前宿主的来宾监听地址")
	default:
		st, stateErr := s.runtime.liveGuestState(sb, cfg)
		if errors.Is(stateErr, errGuestConfigReplaced) {
			add("guest-agent", false, "来宾服务仍在使用上次配置。请重启沙箱，加载当前配置和随包提供的来宾服务。")
		} else if errors.Is(stateErr, errGuestHeartbeatStale) {
			add("guest-agent", false, "来宾心跳已过期或时间异常，请稍后重试。若未恢复，请重启沙箱。")
		} else if stateErr != nil {
			addStatus("guest-agent", false, ProbeUnknown, "无法核实来宾服务与当前心跳的归属")
		} else if reason := guestAgentReady(sb, st, time.Now()); reason != "" {
			add("guest-agent", false, "guest agent 未就绪："+reason)
		} else {
			detail := fmt.Sprintf("防火墙 %s，代理出口 %s:%d", st.Firewall, st.ProxyHost, st.ProxyPort)
			if st.ConfigSourceID == "" {
				detail += "。旧版来宾服务未报告配置文件身份。重启沙箱后会加载随包版本。"
			}
			add("guest-agent", true, detail)
		}
	}

	// 4) guest 真的能连到宿主代理口（不是只听配置说）
	if cfgErr == nil && cfg.ProxyPort == ports.VMSocks && hostMatches && binding == ProbeOK {
		addr := net.JoinHostPort(cfg.ProxyHost, strconv.Itoa(cfg.ProxyPort))
		script := fmt.Sprintf("timeout 3 bash -c 'exec 3<>/dev/tcp/%s/%s' >/dev/null 2>&1 && echo reachable || { rc=$?; if [ \"$rc\" = \"124\" ]; then echo timeout; else echo unreachable; fi; }\n", cfg.ProxyHost, strconv.Itoa(cfg.ProxyPort))
		out, err := s.runtime.Script(sb, script)
		trimmed := strings.TrimSpace(out)
		status := reachability(out, err)
		switch {
		case status == ProbeOK:
			addStatus("guest-to-proxy", true, ProbeOK, "guest 能连到 "+addr+"（vm socks 口）")
		case trimmed == "timeout":
			addStatus("guest-to-proxy", false, ProbeFail, "guest 连接 "+addr+" 超时（分类："+ErrClassTimeout+"）")
			if c := report.Checks; len(c) > 0 {
				c[len(c)-1].ErrorClass = ErrClassTimeout
			}
		case status == ProbeFail:
			addStatus("guest-to-proxy", false, ProbeFail, "guest 连不到 "+addr+"：宿主代理口没开或被防火墙拦了（分类："+ErrClassProxyAbsent+"）")
			if c := report.Checks; len(c) > 0 {
				c[len(c)-1].ErrorClass = ErrClassProxyAbsent
			}
		default:
			// A guest shell may include profile data or proxy URLs in its diagnostics.
			detail := "无法解析来宾连通性探测结果"
			if err != nil {
				detail = "来宾连通性探测未能执行"
			}
			addStatus("guest-to-proxy", false, ProbeUnknown, detail)
		}
	}

	// 5) 端口映射：逐条真的连一下宿主的监听口
	if maps := s.loadPortMaps(sb.ID); len(maps) > 0 {
		for _, m := range maps {
			conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(m.HostPort), 2*time.Second)
			if err != nil {
				add("portmap-"+strconv.Itoa(m.HostPort), false, fmt.Sprintf("宿主 127.0.0.1:%d 连不上：%v", m.HostPort, err))
				continue
			}
			conn.Close()
			up, err := net.DialTimeout("tcp", net.JoinHostPort(mustGuestIP(s, sb), strconv.Itoa(m.GuestPort)), 2*time.Second)
			if err != nil {
				add("portmap-"+strconv.Itoa(m.HostPort), false, fmt.Sprintf("宿主口在听，但沙箱 %d 端口没有服务：%v", m.GuestPort, err))
				continue
			}
			up.Close()
			add("portmap-"+strconv.Itoa(m.HostPort), true, fmt.Sprintf("127.0.0.1:%d → 沙箱 %d 两边都通", m.HostPort, m.GuestPort))
		}
	}

	// 6) 目录映射：逐条看是不是真挂上了
	for _, m := range s.loadMounts(sb.ID) {
		mounted, err := s.mountState(sb, m)
		switch {
		case err != nil:
			add("mount-"+m.GuestPath, false, "查挂载状态失败："+err.Error())
		case mounted:
			if m.ReadOnly {
				ro, roErr := s.mountIsReadOnly(sb, m.GuestPath)
				if roErr != nil {
					add("mount-"+m.GuestPath, false, "查只读属性失败："+roErr.Error())
				} else if !ro {
					add("mount-"+m.GuestPath, false, m.GuestPath+" 挂载了，但不是只读，已拒绝视为成功")
				} else {
					add("mount-"+m.GuestPath, true, m.HostPath+" → "+m.GuestPath+" 已只读挂载")
				}
			} else {
				add("mount-"+m.GuestPath, true, m.HostPath+" → "+m.GuestPath+" 已挂载")
			}
		default:
			add("mount-"+m.GuestPath, false, m.GuestPath+" 没挂上")
		}
	}

	// The private controller is the only readiness authority.
	if browserLocaleReady(s.Paths.BrowserDir(sb.ID), browserPID(s.Paths.BrowserDir(sb.ID)), ports.Debug) {
		add("browser", true, "浏览器已连接工作台")
	} else {
		add("browser", false, "浏览器未连接工作台")
	}

	report.OK = len(report.Checks) > 0
	for _, c := range report.Checks {
		if !c.OK {
			report.OK = false
			break
		}
	}
	return report, nil
}

// mustGuestIP 取沙箱地址，取不到就返回 127.0.0.1（端口映射那项会因此判失败，符合事实）。
func mustGuestIP(s *Service, sb *Sandbox) string {
	ip, err := s.guestIP(sb)
	if err != nil {
		return "127.0.0.1"
	}
	return ip
}
