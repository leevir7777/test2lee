package sbx

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

// DiagnoseCLI is deliberately separate from launch and repair. No application
// token, WSL login, network node, account, path or raw Windows rule goes into
// this report. All guest commands are fixed, read-only probes of live boxes.
func DiagnoseCLI(ctx context.Context, write func(string)) error {
	fail := func(msg string) error { write(msg); return errors.New(msg) }
	write("Lee Sandbox · CLI 本地链路诊断 68")
	write("只读检查已运行的沙箱和 Windows 入站策略。仅发送本地匿名代理探测，不请求 Claude 服务，不新增规则。")
	write(fmt.Sprintf("检查时间 %s · 当前进程已提升权限 %s", time.Now().Format("2006-01-02 15:04:05 -0700"), cliYes(windows.GetCurrentProcessToken().IsElevated())))
	write("Windows 防火墙原生接口  " + cliPolicy2Summary(ctx))
	write("WSL 专用 Hyper-V 策略  " + cliHyperVSummary(ctx))
	s, err := OpenForCompletion()
	if err != nil || s == nil || s.Store == nil || !s.launchDisabled || !s.Store.writeBlocked.Load() {
		return fail("无法以只读方式打开当前账户的 Lee 数据。请使用启动 Lee 的 Windows 账户运行诊断。")
	}
	defer s.Close()
	s.runtime = &Runtime{Paths: s.Paths}
	// A stale login from a stopped box cannot suppress diagnostics for a
	// running one. Only open rows for the currently active workspaces.
	rows, err := s.Store.db.QueryContext(ctx, "SELECT id FROM sandboxes WHERE status=? ORDER BY id", StatusRunning)
	if err != nil {
		return fail("无法读取运行中的沙箱列表，未进行连接测试。")
	}
	var ids []string
	for rows.Next() {
		var id string
		if e := rows.Scan(&id); e != nil {
			rows.Close()
			return fail("读取沙箱状态失败。")
		}
		ids = append(ids, id)
	}
	if rows.Close() != nil || rows.Err() != nil {
		return fail("沙箱列表不完整，请稍后重试。")
	}
	var count int
	for _, id := range ids {
		if ctx.Err() != nil {
			return fail("诊断中止，后续沙箱未检查。")
		}
		count++
		write(fmt.Sprintf("\n运行中的沙箱 #%d", count))
		sb, e := s.Store.GetSandbox(id)
		if e != nil || sb == nil || sb.Status != StatusRunning {
			write("本沙箱状态已变化或当前账户无法读取，已跳过。")
			continue
		}
		run, cancel := context.WithTimeout(ctx, 46*time.Second)
		s.diagnoseOneCLI(run, sb, write)
		cancel()
	}
	if count == 0 {
		return fail("没有运行中的沙箱。请先在 Lee 中启动有问题的沙箱并保持运行。")
	}
	write("\n报告仅反映本次本机连接和策略状态，不代表公网节点或 API 可用。未启动或停止沙箱。")
	return nil
}

func cliYes(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

func (s *Service) diagnoseOneCLI(ctx context.Context, sb *Sandbox, write func(string)) {
	owner, e := s.runningWorkspace(ctx, sb)
	if e != nil || !s.runtime.holdSessionOwned(sb) {
		write("WSL 未运行或无法核实归属，已跳过。")
		return
	}
	ports, e := s.Paths.LookupPorts(sb.ID)
	if e != nil {
		write("无法核实代理端口。")
		return
	}
	route, e := s.readClaudeTerminalRoute(ctx, sb, ports)
	if e != nil {
		write("无法核对本沙箱的运行线路和代理进程。")
		return
	}
	spec, e := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
	if e != nil || spec.Port != ports.VMSocks {
		write("WSL 网关或端口未通过归属校验。")
		return
	}
	pin := &claudeGuestPin{spec, route.live.Proxy.Process}
	valid := func() bool {
		return ctx.Err() == nil && pin.verify(spec) == nil && s.confirmRunningWorkspace(ctx, sb, owner) == nil &&
			s.confirmClaudeTerminalRoute(ctx, sb, ports, route) == nil
	}
	if !valid() {
		write("未确认 Windows 代理监听、进程或线路归属，未继续探测。")
		return
	}
	write(fmt.Sprintf("已核实代理入口 %s:%d", spec.Host, spec.Port))
	cfg, e := s.runtime.readGuestConfigContext(ctx, sb)
	if e != nil || cfg.ProxyHost != spec.Host || cfg.ProxyPort != spec.Port || cfg.ProxyUsername != spec.Username || cfg.ProxyPassword != spec.Password {
		write("WSL 内代理配置无法核对或与在用入口不一致。")
		return
	}
	rules, e := s.runtime.guestAgentRead(ctx, sb, "nft list chain inet lee_sandbox output")
	if _, safe := guestRuleRelation(rules, cfg); e != nil || !safe {
		write("WSL 受管出站规则未通过核对。")
		return
	}
	before, known := cliAllowPackets(rules, spec)
	chains, e := s.runtime.guestAgentRead(ctx, sb, cliOtherOutputChains)
	write("WSL 受管规则已核实 · 仅有预期 IPv4 出站链 " + cliYes(e == nil && strings.TrimSpace(chains) == "clear"))
	if !valid() {
		write("探测前沙箱状态发生变化。")
		return
	}
	hostOK := cliHostChallenge(ctx, spec)
	write("Windows 本机同端口收到匿名认证挑战 HTTP 407  " + cliYes(hostOK))
	start := time.Now()
	source, status := s.localChallenge(ctx, sb, pin)
	end := time.Now()
	after, available := s.cliAllowSample(ctx, sb, spec)
	if !valid() {
		write("探测期间沙箱状态发生变化，本次结果作废。")
		return
	}
	write(fmt.Sprintf("WSL 连接结果 %s · 耗时 %d ms", cliProbeLabel(status), end.Sub(start).Milliseconds()))
	if known && available && after >= before {
		write(fmt.Sprintf("共享出站链中该端口的 TCP 放行计数增加 %d", after-before))
	} else {
		write("未取得可比的出站计数。")
	}
	if spec.Host == "127.0.0.1" {
		write("回环入口，不适用 NAT 入站授权。")
		return
	}
	if !cliWSLPeer(spec.Host, source) {
		write("未核实 WSL 源地址与虚拟网卡子网。")
		return
	}
	write("已确认 WSL 虚拟网卡和同网段源地址 " + source)
	if status == "timeout" {
		write(cliDropEvidence(ctx, source, spec, start, end).text)
	}
	exe := cliCorePath(cliProcessPath(pin.process))
	if exe == "" {
		write("无法确认监听进程对应的程序文件。")
		return
	}
	g := cliRuleScope(sb.ID, spec, source, exe, pin.process)
	decision := g.policy(ctx)
	scope, detail := cliEvaluatePolicy(g, decision)
	if scope != nil {
		g.profiles = scope.profiles
	}
	if status == "timeout" && hostOK {
		write("入站策略判断  " + detail)
	} else if status == "407" {
		write("本次已从 WSL 连接代理入口，未复现本地 TCP 超时。")
	}
	write("策略状态  " + decision)
	if observed, _ := cliCOMRules(ctx, g); observed != "" {
		write("Windows 程序规则复核  " + observed)
	}
	write("规则查询明细（block 仅表示存在候选阻止规则，不证明实际拦截）  " + cliInventoryTrace(ctx, g))
	if !valid() {
		write("检查结束时沙箱或代理已变化，请重新检查。")
	}
}

// Report the WSL creator only, not all VMs. These are defaults, not proof
// of a block. Older Windows versions can lack this optional WMI class.
func cliHyperVSummary(parent context.Context) string {
	const creator = "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}"
	result := cliPolicyRead(parent, func(ctx context.Context) string {
		return withActiveStore(ctx, func(store activeStore) string {
			var data string
			issue := store.readRows("SELECT * FROM MSFT_NetFirewallHyperVVMSetting WHERE Name = '"+creator+"'", 1, 1, func(row *ole.IDispatch) bool {
				if !strings.EqualFold(policyString(row, "Name"), creator) {
					return false
				}
				flag := func(field string) string {
					switch policyInt(row, field) {
					case 0:
						return "否"
					case 1:
						return "是"
					default:
						return "未确定"
					}
				}
				action := "未确定"
				switch policyInt(row, "DefaultOutboundAction") {
				case 2:
					action = "允许"
				case 4:
					action = "阻止"
				}
				data = fmt.Sprintf("启用 %s · 宿主回环 %s · 默认出站 %s · 合并宿主规则 %s", flag("Enabled"), flag("LoopbackEnabled"), action, flag("AllowHostPolicyMerge"))
				return true
			})
			if issue != "" {
				return "未取得 WSL 专用策略（" + issue + "）"
			}
			return data
		})
	})
	if result == "" {
		return "未获取，无法判断"
	}
	return result
}

func cliProbeLabel(status string) string {
	switch status {
	case "407":
		return "已建立连接并收到 HTTP 407"
	case "timeout":
		return "TCP 建连超时"
	}
	return "未取得可核实的路由或认证应答"
}

// This COM view is a diagnostic cross-check only. It does not prove
// ActiveStore enforcement or the network category of the WSL virtual NIC.
func cliPolicy2Summary(parent context.Context) string {
	result := cliPolicyRead(parent, func(ctx context.Context) (value string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer func() {
			if recover() != nil {
				value = "不可读取"
			}
		}()
		if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil && cliOLECode(err) != 1 {
			return "COM 初始化失败"
		}
		defer ole.CoUninitialize()
		p := policyObject("HNetCfg.FwPolicy2")
		if p == nil {
			return "不可读取"
		}
		defer p.Release()
		var state []string
		for _, profile := range []struct {
			label string
			bit   int
		}{{"域", 1}, {"专用", 2}, {"公用", 4}} {
			if ctx.Err() != nil {
				return ""
			}
			v, err := oleutil.GetProperty(p, "FirewallEnabled", profile.bit)
			if err != nil || v.VT != ole.VT_BOOL {
				state = append(state, profile.label+"未知")
			} else {
				status := "关闭"
				if v.Val != 0 {
					status = "开启"
				}
				state = append(state, profile.label+status)
			}
			if v != nil {
				v.Clear()
			}
		}
		return strings.Join(state, " · ")
	})
	if result == "" {
		return "未完成"
	}
	return result
}
