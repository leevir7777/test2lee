package sbx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

// The fresh random name and description are known before elevation. After
// creation also pin the rule's Windows-assigned InstanceID in both stores.
func (g cliGrant) marker() string { return "LeeSandbox-owned-" + g.name }

func (g cliGrant) wallArgs(remove bool) string {
	if !remove {
		return g.args() + " description=" + g.marker()
	}
	// netsh deletes *all* matches. Never delete by prefix or name alone.
	return windows.ComposeCommandLine([]string{
		"advfirewall", "firewall", "delete", "rule", "name=" + g.name, "dir=in",
		"protocol=TCP", "localip=" + g.host, "localport=" + strconv.Itoa(g.port),
		"remoteip=" + g.guest, "program=" + g.program, "profile=" + g.profiles,
	})
}

type cliWallView struct {
	known, enforced bool
	id              string // empty only if this store has no such rule
}

func cliExactIPv4(values []string, address string) bool {
	addr, err := netip.ParseAddr(address)
	if len(values) != 1 || err != nil || !addr.Is4() {
		return false
	}
	return values[0] == address || values[0] == address+"/32" || values[0] == address+"/255.255.255.255"
}

func cliExactProfiles(profiles string, mask int) bool {
	switch profiles {
	case "domain":
		return mask == 1
	case "private":
		return mask == 2
	case "public":
		return mask == 4
	case "domain,private,public":
		return mask == 7 || mask == 0 // NET_FW_PROFILE2_ALL
	}
	return false
}

// ActiveStore reports "Enforced" (1) as a uint16 CIM array. Automation
// represents a uint16 as a signed 32-bit VARIANT on some hosts.
func cliEnforced(row *ole.IDispatch) bool {
	if policyInt(row, "PrimaryStatus") != 1 {
		return false
	}
	v, err := oleutil.GetProperty(row, "EnforcementStatus")
	if err != nil {
		return false
	}
	defer v.Clear()
	if v.VT&ole.VT_ARRAY == 0 || v.Val == 0 {
		return false
	}
	return cliEnforcementFull(v.ToArray().ToValueArray())
}

// Windows 10 build 19045 returned [1,1] on both a public block and an
// exact WSL allow in ActiveStore. Every reported state must be Full.
func cliEnforcementFull(states []any) bool {
	if len(states) == 0 {
		return false
	}
	for _, status := range states {
		switch status {
		case uint16(1), uint32(1), int32(1), int16(1):
		default:
			return false
		}
	}
	return true
}

func (store activeStore) exactCLIGrant(g cliGrant) cliWallView {
	if !cliSafeRuleName(g.name) {
		return cliWallView{}
	}
	q := "SELECT * FROM MSFT_NetFirewallRule WHERE DisplayName = '" + g.name + "' OR ElementName = '" + g.name + "'"
	var view cliWallView
	ok := store.rows(q, 0, 1, func(rule *ole.IDispatch) bool {
		if policyString(rule, "DisplayName") != g.name || policyString(rule, "ElementName") != g.name ||
			policyString(rule, "Description") != g.marker() || policyInt(rule, "PolicyStoreSourceType") != 1 ||
			policyInt(rule, "Direction") != 1 || policyInt(rule, "Enabled") != 1 || policyInt(rule, "Action") != 2 ||
			policyInt(rule, "EdgeTraversalPolicy") != 0 || !cliExactProfiles(g.profiles, policyInt(rule, "Profiles")) {
			return false
		}
		if !store.cliFilter(rule, "Application", func(filter *ole.IDispatch) bool {
			return cliPositiveFilter(filter) && strings.EqualFold(policyString(filter, "AppPath"), g.program)
		}) || !store.cliFilter(rule, "ProtocolPort", func(filter *ole.IDispatch) bool {
			protocol, ports := policyString(filter, "Protocol"), cliStrings(filter, "LocalPort")
			return cliPositiveFilter(filter) && (protocol == "6" || strings.EqualFold(protocol, "TCP")) &&
				len(ports) == 1 && ports[0] == strconv.Itoa(g.port)
		}) || !store.cliFilter(rule, "Address", func(filter *ole.IDispatch) bool {
			return cliPositiveFilter(filter) && cliExactIPv4(cliStrings(filter, "LocalAddress"), g.host) &&
				cliExactIPv4(cliStrings(filter, "RemoteAddress"), g.guest)
		}) {
			return false
		}
		view.id = policyString(rule, "InstanceID")
		view.enforced = cliEnforced(rule)
		return view.id != ""
	})
	if !ok {
		return cliWallView{}
	}
	view.known = true
	return view
}

func readCLIWall(parent context.Context, g cliGrant) cliWallView {
	return cliPolicyRead(parent, func(ctx context.Context) cliWallView {
		read := func(store string) cliWallView {
			var v cliWallView
			if withCLIStore(ctx, store, func(s activeStore) string {
				v = s.exactCLIGrant(g)
				return "ok"
			}) != "ok" {
				return cliWallView{}
			}
			return v
		}
		return mergeCLIViews(read("PersistentStore"), read("ActiveStore"))
	})
}

func mergeCLIViews(local, active cliWallView) cliWallView {
	if !local.known || !active.known || active.id != "" && local.id != active.id {
		return cliWallView{}
	}
	local.enforced = active.id != "" && active.enforced
	return local
}

type cliWallOps struct {
	read  func(context.Context, cliGrant) cliWallView
	apply func(cliGrant, bool) error
	probe func(context.Context) error
}

var errCLIProbe = errors.New("WSL 未能复核代理认证入口（HTTP 407），请检查沙箱状态和网络策略")
var errCLIRepairChanged = errors.New("代理进程、监听端口或授权状态已变化，已停止修复")

func runCLIWallTransaction(ctx context.Context, g cliGrant, ops cliWallOps) error {
	if g.inspect {
		return errors.New("未获得修改规则的授权")
	}
	if before := ops.read(ctx, g); !before.known || before.id != "" || ctx.Err() != nil {
		return errors.New("无法确认新规则名称在 Windows 中唯一，未添加规则。请重新检测。")
	}
	manual := func(reason string) error {
		return fmt.Errorf("%s。请在高级防火墙中核对本次规则 %s，仅在确认归属后删除。", reason, g.name)
	}
	if err := ops.apply(g, false); err != nil {
		return manual(err.Error())
	}
	// The client may close while UAC is pending. Finish accounting for the
	// approved operation even if the HTTP request has already gone away.
	cleanup := context.WithoutCancel(ctx)
	view := ops.read(cleanup, g)
	if view.known && !view.enforced && ctx.Err() == nil {
		// Give the provider a moment to publish a newly merged rule.
		time.Sleep(300 * time.Millisecond)
		merged := ops.read(cleanup, g)
		if view.id != "" && view.id != merged.id {
			return manual("新规则的 Windows 标识已变化，未自动删除")
		}
		view = merged
	}
	if !view.known || view.id == "" {
		return manual("无法核实新规则的归属和完整范围，未自动删除")
	}
	reason := "Windows 未确认新规则生效"
	if view.enforced {
		// A successful probe is the commit point. The paired public-block
		// change must never be left behind by a late cancellation here.
		reason = "授权检查已取消或超时"
		if ctx.Err() == nil {
			if err := ops.probe(ctx); err != nil {
				reason = err.Error()
			} else {
				return nil
			}
		}
	}
	// A concurrent replacement, duplicate, partial match or unreadable
	// inventory must never authorize removal of an existing rule.
	recheck := ops.read(cleanup, g)
	if !recheck.known || recheck.id != view.id {
		return manual(reason + "，规则状态已变化，未自动删除")
	}
	if err := ops.apply(g, true); err != nil {
		return manual(reason + "，未确认撤销")
	}
	if after := ops.read(cleanup, g); !after.known || after.id != "" {
		return manual(reason + "，无法核实撤销结果")
	}
	return fmt.Errorf("%s。已撤销本次新增的允许规则。", reason)
}
