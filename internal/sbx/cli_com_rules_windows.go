package sbx

import (
	"context"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// INetFwRule uses Action 0=block, 1=allow and profile bits 1,2,4.
// These are not MSFT_NetFirewallRule's CIM enum values. This secondary
// view never decides whether a change may be made.
type cliCOMObservation struct {
	block, allow, active int
	complete             bool
}

type cliCOMRule struct {
	app, ports, remotePorts, local, remote, service, types string
	action, profile, direction, protocol                   int
	enabled, allInterfaces                                 bool
}

// Restrict the observation to an explicit executable, TCP listener and
// unrestricted peer scope. Symbolic ports cannot prove a match.
func cliCOMCoversPort(ports string, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if ports == "*" {
		return true
	}
	match := false
	for _, v := range strings.Split(ports, ",") {
		first, last, ranged := strings.Cut(strings.TrimSpace(v), "-")
		if !ranged {
			last = first
		}
		a, ea := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
		b, eb := strconv.ParseUint(strings.TrimSpace(last), 10, 16)
		if ea != nil || eb != nil || a == 0 || b < a {
			return false
		}
		match = match || int(a) <= port && port <= int(b)
	}
	return match
}

func (obs *cliCOMObservation) add(r cliCOMRule, g cliGrant) {
	if !r.enabled || r.direction != 1 || r.protocol != 6 || r.profile < 1 || (r.profile > 7 && r.profile != 0x7fffffff) ||
		g.program == "" || !strings.EqualFold(r.app, g.program) || !cliCOMCoversPort(r.ports, g.port) ||
		r.local != "*" || r.remote != "*" || r.remotePorts != "*" || r.service != "" ||
		!strings.EqualFold(r.types, "All") || !r.allInterfaces {
		return
	}
	switch r.action {
	case 0:
		obs.block |= r.profile & 7
	case 1:
		obs.allow |= r.profile & 7
	}
}

func (obs cliCOMObservation) message() (string, bool) {
	if !obs.complete {
		return "未能完整读取 Windows 的程序入站规则，无法核对公用网络限制。", false
	}
	var parts []string
	for _, p := range []struct {
		label string
		bit   int
	}{{"公用", 4}, {"专用", 2}, {"域", 1}} {
		if obs.block&p.bit != 0 {
			parts = append(parts, p.label+"网络 TCP 入站阻止规则")
		}
		if obs.allow&p.bit != 0 {
			parts = append(parts, p.label+"网络 TCP 入站允许规则")
		}
	}
	if len(parts) == 0 {
		return "未找到覆盖此代理程序及端口、且不限地址和接口的 TCP 入站规则。仍需核对其他策略。", false
	}
	msg := "同一代理程序有" + strings.Join(parts, "、") + "。"
	if obs.active == 6 {
		msg += "Windows 同时检测到公用和专用网络。"
	}
	return msg + "WSL 虚拟网卡实际归类待确认，尚未证实连接被拦截。", obs.block&4 != 0
}

// Coalesce repeat calls from the same workbench repaint. Never cache
// unrelated programs or Windows rule contents. This expires independently
// of the fresh, uncached checks performed before a native authorization.
var cliCOMRecent struct {
	sync.Mutex
	program string
	port    int
	until   time.Time
	view    cliCOMObservation
}

func cliCOMRules(ctx context.Context, g cliGrant) (string, bool) {
	if ctx.Err() != nil {
		return cliCOMObservation{}.message()
	}
	g.program = cliCorePath(g.program)
	if g.program == "" || g.port < 1 || g.port > 65535 || ctx.Err() != nil {
		return cliCOMObservation{}.message()
	}
	budget, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	view := cliPolicyRead(budget, func(ctx context.Context) cliCOMObservation {
		cliCOMRecent.Lock()
		if cliCOMRecent.program == g.program && cliCOMRecent.port == g.port && time.Now().Before(cliCOMRecent.until) {
			cached := cliCOMRecent.view
			cliCOMRecent.Unlock()
			return cached
		}
		cliCOMRecent.Unlock()
		var obs cliCOMObservation
		obs.active, obs.complete = readCLIProgramRules(ctx, func(row *ole.IDispatch) bool {
			r, ok := cliCOMFields(row, g.program)
			if ok {
				obs.add(r, g)
			}
			return ok
		})
		if obs.complete && ctx.Err() == nil {
			cliCOMRecent.Lock()
			cliCOMRecent.program, cliCOMRecent.port = g.program, g.port
			cliCOMRecent.view, cliCOMRecent.until = obs, time.Now().Add(4*time.Second)
			cliCOMRecent.Unlock()
		}
		return obs
	})
	return view.message()
}

func cliCOMText(row *ole.IDispatch, key string) (string, bool) {
	v, e := oleutil.GetProperty(row, key)
	if e != nil {
		return "", false
	}
	defer v.Clear()
	switch v.VT {
	case ole.VT_NULL, ole.VT_EMPTY:
		return "", true
	case ole.VT_BSTR:
		if v.Val == 0 {
			return "", true
		}
		return v.ToString(), true
	}
	return "", false
}

func cliCOMFields(row *ole.IDispatch, program string) (cliCOMRule, bool) {
	var r cliCOMRule
	var ok bool
	r.app, ok = cliCOMText(row, "ApplicationName")
	if !ok || !strings.EqualFold(r.app, program) {
		return r, ok
	}
	enabled, e := oleutil.GetProperty(row, "Enabled")
	if e != nil {
		return r, false
	}
	defer enabled.Clear()
	if enabled.VT != ole.VT_BOOL {
		return r, false
	}
	r.enabled = uint16(enabled.Val) != 0
	if !r.enabled {
		return r, true
	}
	r.direction, r.protocol = policyInt(row, "Direction"), policyInt(row, "Protocol")
	if r.direction != 1 || r.protocol != 6 {
		return r, r.direction >= 0 && r.protocol >= 0
	}
	r.action, r.profile = policyInt(row, "Action"), policyInt(row, "Profiles")
	if r.action < 0 || r.profile < 0 {
		return r, false
	}
	for _, f := range []struct {
		key   string
		value *string
	}{{"LocalPorts", &r.ports}, {"RemotePorts", &r.remotePorts}, {"LocalAddresses", &r.local}, {"RemoteAddresses", &r.remote}, {"ServiceName", &r.service}, {"InterfaceTypes", &r.types}} {
		*f.value, ok = cliCOMText(row, f.key)
		if !ok {
			return r, false
		}
	}
	interfaces, e := oleutil.GetProperty(row, "Interfaces")
	if e != nil {
		return r, false
	}
	defer interfaces.Clear()
	r.allInterfaces = interfaces.VT == ole.VT_EMPTY || interfaces.VT == ole.VT_NULL
	return r, true
}

// Consume only a complete IEnumVARIANT snapshot. Check Count at both ends
// and distinguish S_FALSE from COM/provider failures. Never log BSTR data.
func readCLIProgramRules(ctx context.Context, visit func(*ole.IDispatch) bool) (mask int, ok bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if recover() != nil {
			mask, ok = 0, false
		}
	}()
	if ctx.Err() != nil {
		return 0, false
	}
	if e := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); e != nil && cliOLECode(e) != 1 {
		return 0, false
	}
	defer ole.CoUninitialize()
	p := policyObject("HNetCfg.FwPolicy2")
	if p == nil {
		return 0, false
	}
	defer p.Release()
	mask = policyInt(p, "CurrentProfileTypes")
	set, e := oleutil.GetProperty(p, "Rules")
	if e != nil {
		return 0, false
	}
	defer set.Clear()
	rules := set.ToIDispatch()
	if rules == nil {
		return 0, false
	}
	count := policyInt(rules, "Count")
	if count < 0 || count > 20000 {
		return 0, false
	}
	items, e := oleutil.GetProperty(rules, "_NewEnum")
	if e != nil {
		return 0, false
	}
	defer items.Clear()
	if items.ToIUnknown() == nil {
		return 0, false
	}
	enum, e := items.ToIUnknown().IEnumVARIANT(ole.IID_IEnumVariant)
	if e != nil {
		return 0, false
	}
	defer enum.Release()
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			return 0, false
		}
		row, n, e := enum.Next(1)
		valid := e == nil && n == 1 && row.ToIDispatch() != nil && visit(row.ToIDispatch())
		row.Clear()
		if !valid {
			return 0, false
		}
	}
	last, n, e := enum.Next(1)
	last.Clear()
	return mask, n == 0 && cliOLECode(e) == 1 && policyInt(rules, "Count") == count && ctx.Err() == nil
}
