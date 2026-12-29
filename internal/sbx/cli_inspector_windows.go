package sbx

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// One request per authenticated pipe. Never accept a command, profile,
// delete target, rule suffix, credential or serialized guest config.
type cliInspectTarget struct {
	Host, Guest, Program, Prefix string
	Port                         int
	Process                      trafficInstance
}

type cliInspectReply struct {
	Step, Detail string
}

var errInspectIPC = errors.New("授权检查未完成，请核对系统授权、沙箱状态和本次防火墙规则后重试")

// Only the ordinary workbench can query the guest. Repeat the challenge
// after consent (still timed out) and after the exception (must get 407).
func (s *Service) runInspectorCheck(parent context.Context, sb *Sandbox, c *cliCheck, g cliGrant) error {
	if !g.inspect || c.proof.source == "" || c.route.Proxy.Process != g.process {
		return errInspectIPC
	}
	ctx, cancel := context.WithDeadline(parent, c.until.Add(5*time.Minute))
	defer cancel()
	return s.verifyCLIInspection(ctx, sb, c, g, false)
}

func (s *Service) verifyCLIInspection(ctx context.Context, sb *Sandbox, c *cliCheck, g cliGrant, automatic bool) error {
	check := func(after bool) bool {
		ports, e := s.Paths.LookupPorts(sb.ID)
		spec, se := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
		if e != nil || se != nil || spec.Host != g.host || spec.Port != g.port {
			return false
		}
		pin := &claudeGuestPin{spec, g.process}
		valid := func() bool {
			return ctx.Err() == nil && pin.verify(spec) == nil && cliWSLPeer(g.host, g.guest) &&
				s.confirmRunningWorkspace(ctx, sb, c.proof.owner) == nil &&
				s.confirmClaudeTerminalRoute(ctx, sb, ports, c.proof.route) == nil &&
				s.cliProofFor(ctx, sb, c.proof.route, c.proof.owner, spec) == c.proof
		}
		if !valid() || !cliHostChallenge(ctx, spec) {
			return false
		}
		if !after {
			current, _ := s.firewallCandidate(ctx, sb, pin, g.guest)
			if current == nil || *current != g {
				return false
			}
		}
		source, status := s.localChallenge(ctx, sb, pin)
		return source == g.guest && ((!after && status == "timeout") || (after && status == "407")) && valid()
	}
	if automatic {
		if isElevated() {
			return errNetworkBinding
		}
		connect, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, e := dialCLINetworkService(connect)
		cancel()
		if e != nil {
			return e
		}
		defer conn.Close()
		target := g
		target.inspect = true
		return cliInspectClient(ctx, conn, target, check)
	}
	if isElevated() {
		target := g
		target.inspect = false
		return inspectCLIRule(ctx, target, cliNativeInspector(), func(step string) bool { return check(step == "after") })
	}
	conn, err := openCLIInspector(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return cliInspectClient(ctx, conn, g, check)
}

func cliInspectClient(ctx context.Context, conn net.Conn, g cliGrant, check func(bool) bool) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	end, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || !g.inspect || conn.SetDeadline(end) != nil {
		return errInspectIPC
	}
	req := cliInspectTarget{g.host, g.guest, g.program, g.name, g.port, g.process}
	data, err := json.Marshal(req)
	if err != nil || len(data) > 16384 {
		return errInspectIPC
	}
	frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	if n, e := conn.Write(frame); e != nil || n != len(frame) {
		return errInspectIPC
	}
	dec := json.NewDecoder(io.LimitReader(conn, 8192))
	for i, step := range []string{"before", "after", "done"} {
		var reply cliInspectReply
		if dec.Decode(&reply) != nil || ctx.Err() != nil {
			return errInspectIPC
		}
		if reply.Step == "failed" && reply.Detail != "" {
			return errors.New(reply.Detail)
		}
		if reply.Step != step {
			return errInspectIPC
		}
		if i == 2 {
			return nil
		}
		// A disconnected or rejected probe must fail closed in the helper.
		answer := byte(0)
		if check(i == 1) && ctx.Err() == nil {
			answer = 1
		}
		if n, err := conn.Write([]byte{answer}); err != nil || n != 1 {
			return errInspectIPC
		}
	}
	return errInspectIPC
}

type cliInspectorOps struct {
	guard       func(cliGrant) bool
	policy      func(context.Context, cliGrant) string
	confirm     func(cliGrant, cliGrant) bool
	read        func(context.Context, cliGrant) cliWallView
	apply       func(cliGrant, bool) error
	publicID    func(context.Context, cliGrant) string
	prior       func(context.Context, cliGrant) (string, string, bool)
	update      func(context.Context, cliGrant, string, bool) error
	confirmPort func(cliGrant, cliGrant, string) bool
}

// RunCLIInspector is reachable only as a one-shot desktop entry point.
// Reject manual invocations, mismatched users and untrusted pipe peers.
func RunCLIInspector(ticket string) error {
	if !isElevated() || !validTerminalTicket(ticket) {
		return errInspectIPC
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	conn, err := acceptCLIWorkbench(ctx, ticket)
	if err != nil {
		return errInspectIPC
	}
	defer conn.Close()
	return cliServeInspection(ctx, conn, cliNativeInspector())
}

func cliNativeInspector() cliInspectorOps {
	return cliInspectorOps{
		guard:       func(g cliGrant) bool { return cliInspectorGuard(g) && cliWSLBindingsOnly(g) },
		policy:      nativeCLIPolicy,
		confirm:     confirmInspectedRule,
		read:        readCLIWall,
		apply:       applyInspectedRule,
		publicID:    cliAuthorizedPublicBlock,
		prior:       cliPriorGrantPorts,
		update:      cliUpdatePublicPorts,
		confirmPort: confirmPublicPort,
	}
}

func cliServeInspection(ctx context.Context, conn net.Conn, ops cliInspectorOps) error {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || conn.SetDeadline(deadline) != nil {
		return errInspectIPC
	}
	var req cliInspectTarget
	var length uint16
	if binary.Read(conn, binary.BigEndian, &length) != nil || length == 0 || length > 16384 {
		return errInspectIPC
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(conn, data); err != nil || json.Unmarshal(data, &req) != nil {
		return errInspectIPC
	}
	g := cliGrant{host: req.Host, guest: req.Guest, program: req.Program, name: req.Prefix, port: req.Port, process: req.Process, profiles: "domain,private,public"}
	send := func(step, detail string) bool {
		return ctx.Err() == nil && json.NewEncoder(conn).Encode(cliInspectReply{step, detail}) == nil
	}
	verify := func(step string) bool {
		var value [1]byte
		if !send(step, "") {
			return false
		}
		_, e := io.ReadFull(conn, value[:])
		return e == nil && value[0] == 1 && ctx.Err() == nil
	}
	if err := inspectCLIRule(ctx, g, ops, verify); err != nil {
		send("failed", err.Error())
		return err
	}
	if !send("done", "") {
		return errInspectIPC
	}
	return nil
}

func inspectCLIRule(ctx context.Context, g cliGrant, ops cliInspectorOps, verify func(string) bool) error {
	if ctx.Err() != nil || g.inspect || !ops.guard(g) {
		return errors.New("授权检查未能核实本版代理、WSL 地址或进程归属。请用当前版本重新启动该沙箱。")
	}
	decision := ops.policy(ctx, g)
	if (decision == "block" || decision == "block-scoped") && ops.publicID != nil {
		if id := ops.publicID(ctx, g); id != "" {
			return inspectCLIPublic(ctx, g, id, ops, verify)
		}
		if ops.prior != nil {
			if ports, key, ok := ops.prior(ctx, g); ok && ports != "" {
				g.prior = ports
				if id := ops.publicID(ctx, g); id != "" && key == cliPublicKey(id) {
					return inspectCLIPublic(ctx, g, id, ops, verify)
				}
			}
		}
	}
	grant, detail := cliEvaluatePolicy(g, decision)
	if grant == nil {
		return errors.New("授权检查结果 · " + detail)
	}
	rule := *grant
	rule.name += "-" + randomHex(16)
	if ctx.Err() != nil || !ops.confirm(*grant, rule) {
		return errors.New("未同意添加本次规则，系统设置未更改")
	}
	if ctx.Err() != nil || !verify("before") || !ops.guard(g) {
		return errors.New("未复现同一入口超时或沙箱状态已变化，未添加规则，请重新检测")
	}
	return runCLIWallTransaction(ctx, rule, cliWallOps{
		read: ops.read,
		apply: func(r cliGrant, rollback bool) error {
			if !rollback {
				now, _ := cliEvaluatePolicy(g, ops.policy(ctx, g))
				if ctx.Err() != nil || now == nil || *now != *grant || !ops.guard(g) {
					return errors.New("入站策略、程序或网络发生变化，已取消添加")
				}
			}
			return ops.apply(r, rollback)
		},
		probe: func(context.Context) error { return cliVerifyRepair(g, ops.guard, verify) },
	})
}

func cliVerifyRepair(g cliGrant, guard func(cliGrant) bool, verify func(string) bool) error {
	if !guard(g) {
		return errCLIRepairChanged
	}
	if !verify("after") {
		return errCLIProbe
	}
	if !guard(g) {
		return errCLIRepairChanged
	}
	return nil
}

func confirmInspectedRule(grant, rule cliGrant) bool {
	title, _ := windows.UTF16PtrFromString("Lee Sandbox · 确认入站规则")
	prompt, e := windows.UTF16PtrFromString("已取得规则读取权限。Windows 默认阻止未允许的入站连接，尚不能确定超时原因。\n\n" + grant.scope() +
		"\n本次规则名 " + rule.name + "\n\n其他 WSL 发行版可能共享此源地址，仍需代理认证。应用后将从本沙箱复测。若失败且归属明确，将撤销本次规则。\n\n是否添加此规则？")
	if e != nil {
		return false
	}
	choice, e := windows.MessageBox(0, prompt, title, windows.MB_ICONWARNING|windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_SETFOREGROUND)
	return e == nil && choice == 6
}

// No shell, PATH lookup, user-selected executable or second elevation.
// The rollback target is built locally and matched by both policy stores.
func applyInspectedRule(g cliGrant, rollback bool) error {
	sys, err := windows.GetSystemDirectory()
	args, e := windows.DecomposeCommandLine(g.wallArgs(rollback))
	if !isElevated() || g.inspect || err != nil || e != nil || !filepath.IsAbs(sys) || len(args) == 0 ||
		!strings.EqualFold(args[0], "advfirewall") {
		return errInspectIPC
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, "netsh.exe"), args...)
	cmd.Dir = sys
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	if err = cmd.Run(); err != nil {
		return errors.New("Windows 未确认规则操作完成")
	}
	return nil
}
