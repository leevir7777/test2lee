package sbx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// The existing Windows prompt can create an inbound public block and
// private allow for the same executable. An allow alone cannot resolve
// that conflict. Never infer this from a guest timeout or a COM summary.
func cliAuthorizedPublicBlock(ctx context.Context, g cliGrant) string {
	if !isElevated() || !cliInspectorGuard(g) || !cliWSLBindingsOnly(g) {
		return ""
	}
	return cliCheckedPublicBlock(ctx, g)
}

// Only after the caller has pinned the approved app and current WSL listener.
func cliCheckedPublicBlock(ctx context.Context, g cliGrant) string {
	id := cliPublicBlockID(ctx, g, false)
	if !cliPublicValidID(id) {
		return ""
	}
	if g.prior != "" {
		ports, key, ok := cliPriorGrantPorts(ctx, g)
		if !ok || ports != g.prior || key != cliPublicKey(id) {
			return ""
		}
	}
	decision := cliPolicyRead(ctx, func(child context.Context) string {
		return readCLIPolicyExcept(child, g, id)
	})
	if decision != "eligible" && decision != "eligible:public" {
		return ""
	}
	return id
}

func cliWSLBindingsOnly(g cliGrant) bool {
	table := ownerTable{}
	raw, err := table.read()
	if err != nil {
		return false
	}
	rows, err := table.tcpListeners(raw, g.port)
	if err != nil || !claudeGuestListenerOwned(rows, g.host, g.port, g.process.PID) {
		return false
	}
	v6 := ownerTable{ipv6: true}
	raw, err = v6.read()
	if err != nil {
		return false
	}
	more, err := v6.tcpListeners(raw, g.port)
	if err != nil {
		return false
	}
	for _, r := range append(rows, more...) {
		if !r.udp && r.state == tcpListening && int(r.local.Port()) == g.port &&
			!r.local.Addr().IsLoopback() && (r.local.Addr().String() != g.host || r.pid != g.process.PID) {
			return false
		}
	}
	return true
}

func cliPublicKey(id string) string {
	if !cliPublicValidID(id) {
		return ""
	}
	return strings.ToLower(strings.ReplaceAll(id[1:len(id)-1], "-", ""))
}

func confirmPublicPort(g, rule cliGrant, id string) bool {
	title, _ := windows.UTF16PtrFromString("Lee Sandbox · 确认调整公用网络规则")
	prompt, err := windows.UTF16PtrFromString(fmt.Sprintf("此代理程序有一条阻止公用网络 TCP 入站的本地规则。仅添加允许规则仍会被它阻止。\n\n程序  %s\n原阻止规则  %s\n\n1. 为本程序新增允许规则，仅限 WSL %s → %s:%d。\n2. 从原公用网络阻止规则中排除 TCP 端口 %d，其他端口仍阻止。公用网络默认阻止策略保持不变，其他现有允许规则也可能适用于此端口。\n\nWSL 发行版可能共享源地址，代理仍需认证。复测通过后保留这两项更改，失败时将核对归属并尝试撤销。\n新规则  %s\n\n是否同意这两项更改？", g.program, id, g.guest, g.host, g.port, g.port, rule.name))
	if err != nil {
		return false
	}
	choice, err := windows.MessageBox(0, prompt, title, windows.MB_ICONWARNING|windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_SETFOREGROUND)
	return err == nil && choice == 6
}

func inspectCLIPublic(ctx context.Context, g cliGrant, id string, ops cliInspectorOps, verify func(string) bool) error {
	if !cliPublicValidID(id) || g.inspect || ops.confirmPort == nil || ops.update == nil || ctx.Err() != nil {
		return errors.New("无法安全核对现有公用网络规则，未修改")
	}
	grant := g
	grant.profiles = "public"
	rule := grant
	rule.name += "-pub-" + cliPublicKey(id) + "-" + randomHex(16)
	if !ops.confirmPort(grant, rule, id) {
		return errors.New("未同意调整公用网络规则，原设置保留")
	}
	if ctx.Err() != nil || !verify("before") || !ops.guard(g) {
		return errors.New("未复现相同的 WSL 超时或代理已变化，未修改规则")
	}
	// Add and account for the narrow exception before touching the existing
	// block. If verification fails, restore the block before undoing the
	// new allow. Both mutations have independent ownership checks.
	var restoreErr error
	err := runCLIWallTransaction(ctx, rule, cliWallOps{
		read: ops.read,
		apply: func(r cliGrant, remove bool) error {
			if !remove && (ctx.Err() != nil || ops.publicID(ctx, g) != id || !ops.guard(g)) {
				return errors.New("原公用网络规则或监听程序已经变化，已取消修改")
			}
			return ops.apply(r, remove)
		},
		probe: func(ctx context.Context) error {
			if ctx.Err() != nil || !ops.guard(g) {
				return errCLIRepairChanged
			}
			changed := ops.update(ctx, grant, id, true)
			if errors.Is(changed, errCLIPublicTarget) {
				// The setter never ran. Do not undo someone else's change.
				return fmt.Errorf("未调整原公用网络阻止规则。%w", changed)
			}
			reason := changed
			if reason == nil && ctx.Err() == nil {
				reason = cliVerifyRepair(g, ops.guard, verify)
				if reason == nil && ctx.Err() == nil {
					return nil
				}
			}
			if reason == nil {
				reason = errCLIRepairChanged
			}
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
			defer stop()
			restoreErr = ops.update(cleanup, grant, id, false)
			if restoreErr == nil {
				return fmt.Errorf("%w。已恢复原公用网络阻止范围", reason)
			}
			return reason
		},
	})
	if restoreErr != nil {
		return fmt.Errorf("未能确认原公用网络规则 %s 的 TCP 端口已恢复，请在高级防火墙中核对。%w", id, err)
	}
	return err
}
