package sbx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// COM calls are synchronous. Keep the slot until COM actually returns even
// if the caller times out, so a stalled provider cannot accumulate workers.
var cliPolicySlot = make(chan struct{}, 1)

func nativeCLIPolicy(parent context.Context, g cliGrant) string {
	return cliPolicyRead(parent, func(ctx context.Context) string {
		result := readCLIPolicy(ctx, g)
		if result == "" {
			return "provider"
		}
		return result
	})
}

func cliPolicyRead[T any](parent context.Context, read func(context.Context) T) (empty T) {
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	select {
	case cliPolicySlot <- struct{}{}:
	case <-ctx.Done():
		return empty
	}
	done := make(chan T, 1)
	go func() {
		defer func() { <-cliPolicySlot }()
		done <- read(ctx)
	}()
	select {
	case <-ctx.Done():
		return empty
	case result := <-done:
		if ctx.Err() != nil {
			return empty
		}
		return result
	}
}

type activeStore struct {
	ctx              context.Context
	service, options *ole.IDispatch
	name             string
}

func policyObject(name string) *ole.IDispatch {
	obj, e := oleutil.CreateObject(name)
	if e != nil {
		return nil
	}
	defer obj.Release()
	d, e := obj.QueryInterface(ole.IID_IDispatch)
	if e != nil {
		return nil
	}
	return d
}

// NetSecurity's CDXML declares PolicyStore as a QueryOption. Supply it on
// every query, including associations. A plain SELECT reads PersistentStore.
func withActiveStore(ctx context.Context, inspect func(activeStore) string) (result string) {
	return withCLIStore(ctx, "ActiveStore", inspect)
}

func withCLIStore(ctx context.Context, name string, inspect func(activeStore) string) (result string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if recover() != nil {
			result = ""
		}
	}()
	if ctx.Err() != nil {
		return ""
	}
	if e := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); e != nil {
		var status *ole.OleError
		// S_FALSE means this thread is already initialized.
		if !errors.As(e, &status) || status.Code() != 1 {
			return ""
		}
	}
	defer ole.CoUninitialize()
	locator := policyObject("WbemScripting.SWbemLocator")
	if locator == nil {
		return ""
	}
	defer locator.Release()
	opts := policyObject("WbemScripting.SWbemNamedValueSet")
	if opts == nil {
		return ""
	}
	defer opts.Release()
	item, e := oleutil.CallMethod(opts, "Add", "PolicyStore", name)
	if e != nil {
		return ""
	}
	defer item.Clear()
	connection, e := oleutil.CallMethod(locator, "ConnectServer", ".", "root\\standardcimv2")
	if e != nil {
		if cliOLEIssue(e) == "denied" {
			return "denied"
		}
		return ""
	}
	defer connection.Clear()
	if connection.ToIDispatch() == nil {
		return ""
	}
	return inspect(activeStore{ctx, connection.ToIDispatch(), opts, name})
}

// Reject truncated or unreadable inventories. No application name or rule
// content leaves the WMI worker. ItemIndex requires a rewindable collection.
func (store activeStore) each(query string, limit int, visit func(*ole.IDispatch) bool) bool {
	return store.rows(query, 1, limit, visit)
}

// Zero filtered matches is a valid answer for a rule query, never for a
// required association or an unavailable/truncated inventory.
func (store activeStore) rows(query string, min, limit int, visit func(*ole.IDispatch) bool) bool {
	return store.readRows(query, min, limit, visit) == ""
}

func (store activeStore) readRows(query string, min, limit int, visit func(*ole.IDispatch) bool) string {
	if store.ctx.Err() != nil {
		return "timeout"
	}
	set, e := oleutil.CallMethod(store.service, "ExecQuery", query, "WQL", 0, store.options)
	return store.visitRows(set, e, min, limit, visit)
}

func (store activeStore) visitRows(set *ole.VARIANT, e error, min, limit int, visit func(*ole.IDispatch) bool) string {
	if e != nil {
		return store.oleIssue(e)
	}
	defer set.Clear()
	rows := set.ToIDispatch()
	if rows == nil {
		return "read"
	}
	value, err := oleutil.GetProperty(rows, "Count")
	if err != nil {
		return store.oleIssue(err)
	}
	count := cliInteger(value)
	value.Clear()
	if count < 0 {
		return "read"
	}
	if count < min {
		return "missing"
	}
	if count > limit {
		return "multiple"
	}
	for i := 0; i < count; i++ {
		if store.ctx.Err() != nil {
			return "timeout"
		}
		row, e := oleutil.CallMethod(rows, "ItemIndex", i)
		if e != nil {
			return store.oleIssue(e)
		}
		ok := row.ToIDispatch() != nil && visit(row.ToIDispatch())
		row.Clear()
		if !ok {
			return "entry"
		}
	}
	if store.ctx.Err() != nil {
		return "timeout"
	}
	return ""
}

func policyInt(row *ole.IDispatch, key string) int {
	v, e := oleutil.GetProperty(row, key)
	if e != nil {
		return -1
	}
	defer v.Clear()
	return cliInteger(v)
}

func cliInteger(v *ole.VARIANT) int {
	switch v.VT {
	case ole.VT_I4:
		return int(int32(v.Val))
	case ole.VT_I2:
		return int(int16(v.Val))
	case ole.VT_UI2:
		return int(uint16(v.Val))
	case ole.VT_UI4:
		return int(uint32(v.Val))
	}
	return -1
}

func policyString(row *ole.IDispatch, key string) string {
	v, e := oleutil.GetProperty(row, key)
	if e != nil {
		return ""
	}
	defer v.Clear()
	return v.ToString()
}

// Profile values differ from rule Enabled. ActiveStore returns 0/1 for
// profile Enabled, 4 for inbound Block, 1 for explicitly allowed merge.
type cliProfile struct{ enabled, inbound, allowRules, allowLocal int }

func profileDecision(profiles map[string]cliProfile, scope ...string) string {
	if len(profiles) != 3 {
		return ""
	}
	off, ready := true, true
	for _, name := range []string{"Domain", "Private", "Public"} {
		p, ok := profiles[name]
		if !ok {
			return ""
		}
		if len(scope) == 1 && scope[0] != "" && scope[0] != name {
			continue
		}
		if p.enabled < 0 || p.enabled != 0 && (p.inbound < 0 || p.allowRules < 0 || p.allowLocal < 0) {
			return ""
		}
		off = off && p.enabled == 0
		ready = ready && p == (cliProfile{1, 4, 1, 1})
	}
	if off {
		return "off"
	}
	if !ready {
		return "policy"
	}
	return "eligible"
}

func readCLIPolicy(ctx context.Context, g cliGrant) string {
	return readCLIPolicyExcept(ctx, g, "")
}

func readCLIPolicyExcept(ctx context.Context, g cliGrant, publicID string) string {
	return withActiveStore(ctx, func(store activeStore) string {
		profiles := map[string]cliProfile{}
		if issue := store.readRows("SELECT * FROM MSFT_NetFirewallProfile", 1, 3, func(row *ole.IDispatch) bool {
			profiles[policyString(row, "Name")] = cliProfile{
				enabled:    policyInt(row, "Enabled"),
				inbound:    policyInt(row, "DefaultInboundAction"),
				allowRules: policyInt(row, "AllowInboundRules"),
				allowLocal: policyInt(row, "AllowLocalFirewallRules"),
			}
			return true
		}); issue != "" {
			if issue == "denied" {
				return "denied"
			}
			return "profiles-unreadable"
		}
		scope := store.wslProfile(g.host)
		if status := profileDecision(profiles, scope); status != "eligible" {
			if status == "" {
				return "profile-values"
			}
			return status
		}
		if scope != "" {
			g.profiles = strings.ToLower(scope)
		}
		var decision string
		if publicID != "" {
			// Re-evaluate all policy conditions. Do not infer the WSL profile
			// from the LAN or allow an exception for a different profile.
			if !cliPublicValidID(publicID) || scope != "" && scope != "Public" {
				return "policy"
			}
			g.profiles = "public"
			decision = store.checkPrefix(g)
			if decision == "eligible" {
				decision = store.cliBlocksExcept(g, publicID)
			}
		} else {
			decision = store.inboundPolicy(g)
		}
		if decision == "eligible" {
			decision = withCLIStore(ctx, "PersistentStore", func(local activeStore) string {
				return local.checkPrefix(g)
			})
		}
		if decision == "eligible" && scope != "" {
			return "eligible:" + g.profiles
		}
		return decision
	})
}

func (store activeStore) checkPrefix(g cliGrant) string {
	if !cliSafeRuleName(g.name) {
		return ""
	}
	prefix := "'" + g.name + "%'"
	q := "SELECT * FROM MSFT_NetFirewallRule WHERE DisplayName LIKE " + prefix + " OR ElementName LIKE " + prefix
	exists := false
	issue := store.readRows(q, 0, 1, func(*ole.IDispatch) bool { exists = true; return true })
	store.note("prefix.like", issue)
	// More than one prefix match means a collision, not a broken provider.
	if issue == "multiple" {
		return "exists"
	}
	if issue == "read" {
		// Some providers reject LIKE/OR on localized display properties.
		// Verify all names from the same policy store before claiming absence.
		issue = store.readRows("SELECT * FROM MSFT_NetFirewallRule", 0, 20000, func(row *ole.IDispatch) bool {
			for _, key := range []string{"DisplayName", "ElementName"} {
				v, err := oleutil.GetProperty(row, key)
				if err != nil {
					return false
				}
				valid := v.VT == ole.VT_BSTR || v.VT == ole.VT_NULL
				if v.VT == ole.VT_BSTR && strings.HasPrefix(strings.ToLower(v.ToString()), strings.ToLower(g.name)) {
					exists = true
				}
				v.Clear()
				if !valid {
					return false
				}
			}
			return !exists
		})
		store.note("prefix.scan", issue)
	}
	if exists {
		return "exists"
	}
	if issue != "" {
		return "inventory:" + store.name + ":" + issue
	}
	return "eligible"
}

func cliSafeRuleName(name string) bool {
	if len(name) < 8 || len(name) > 120 {
		return false
	}
	for _, c := range name {
		if c != '-' && !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

func (store activeStore) inboundPolicy(g cliGrant) string {
	if decision := store.checkPrefix(g); decision != "eligible" {
		return decision
	}
	return store.cliBlocks(g)
}

func (store activeStore) cliBlocks(g cliGrant) string {
	return store.cliBlocksExcept(g, "")
}

// Used only for an explicitly confirmed adjustment of one exact local
// public application block. Every other applicable block remains binding.
func (store activeStore) cliBlocksExcept(g cliGrant, except string) string {
	found := false
	// Ask the provider for enabled blocks only. Walking all installed
	// applications with ItemIndex consumed the entire budget on large hosts.
	status := "eligible"
	inspect := func(rule *ole.IDispatch) bool {
		if except != "" && policyString(rule, "InstanceID") == except {
			if found {
				return false
			}
			found = true
			return true
		}
		if !cliProfileApplies(g.profiles, policyInt(rule, "Profiles")) {
			return true
		}
		status = cliBlockFilters(func(kind string) (bool, string) {
			applies := true
			issue := store.readCLIFilter(rule, kind, func(filter *ole.IDispatch) bool {
				if !cliPositiveFilter(filter) {
					return true
				}
				switch kind {
				case "ProtocolPort":
					applies = policyPortMatches(filter, g.port)
				case "Application":
					program := policyString(filter, "AppPath")
					// A wildcard, unresolved variable or indirect path is a possible match.
					applies = !filepath.IsAbs(program) || strings.ContainsAny(program, "%*?~") || strings.EqualFold(filepath.Clean(program), filepath.Clean(g.program))
				case "Address":
					applies = cliAddressApplies(cliStrings(filter, "LocalAddress"), g.host) && cliAddressApplies(cliStrings(filter, "RemoteAddress"), g.guest)
				}
				return true
			})
			return applies, issue
		})
		if status == "block" && store.cliAdditionalScope(rule) {
			status = "block-scoped"
		}
		return status == "eligible"
	}
	issue := store.readRows("SELECT * FROM MSFT_NetFirewallRule WHERE Direction = 1 AND Enabled = 1 AND Action = 4", 0, 20000, func(rule *ole.IDispatch) bool {
		return policyInt(rule, "Direction") == 1 && policyInt(rule, "Enabled") == 1 && policyInt(rule, "Action") == 4 && inspect(rule)
	})
	if status == "block" || status == "block-scoped" {
		store.note("blocks.filtered", "matched")
	} else {
		store.note("blocks.filtered", issue)
	}
	if issue == "read" && status == "eligible" {
		found = false
		// Older providers may not support the combined predicate. Read the
		// complete inbound set and validate every action before filtering.
		issue = store.readRows("SELECT * FROM MSFT_NetFirewallRule WHERE Direction = 1", 0, 20000, func(rule *ole.IDispatch) bool {
			if policyInt(rule, "Direction") != 1 {
				return false
			}
			switch policyInt(rule, "Enabled") {
			case 2:
				return true
			case 1:
			default:
				return false
			}
			switch policyInt(rule, "Action") {
			case 2:
				return true
			case 4:
				return inspect(rule)
			}
			return false
		})
		store.note("blocks.all", issue)
	}
	if issue != "" && status == "eligible" {
		return "inventory:blocks:" + issue
	}
	if except != "" && !found && status == "eligible" {
		return "inventory:blocks:missing"
	}
	return status
}

func cliAssociations(rule *ole.IDispatch) string {
	path, err := oleutil.GetProperty(rule, "Path_")
	if err != nil {
		return ""
	}
	defer path.Clear()
	if path.ToIDispatch() == nil {
		return ""
	}
	rel := policyString(path.ToIDispatch(), "RelPath")
	if !strings.HasPrefix(strings.ToLower(rel), "msft_netfirewallrule.") {
		return ""
	}
	// Only the provider's relative CIM path can enter an association.
	return "ASSOCIATORS OF {" + rel + "} WHERE AssocClass=MSFT_NetFirewallRuleFilterBy"
}

func cliPositiveFilter(filter *ole.IDispatch) bool {
	v, e := oleutil.GetProperty(filter, "IsNegated")
	if e != nil {
		return false
	}
	defer v.Clear()
	return v.VT == ole.VT_NULL || v.VT == ole.VT_BOOL && v.Val == 0
}

func cliStrings(filter *ole.IDispatch, key string) []string {
	v, e := oleutil.GetProperty(filter, key)
	if e != nil {
		return nil
	}
	defer v.Clear()
	if v.Val == 0 {
		return nil
	}
	switch v.VT {
	case ole.VT_ARRAY | ole.VT_BSTR:
		return v.ToArray().ToStringArray()
	case ole.VT_ARRAY | ole.VT_VARIANT:
		// SWbemScripting marshals string[] as a SAFEARRAY of VARIANTs
		// on some Windows builds. Do not coerce malformed members.
		entries := v.ToArray().ToValueArray()
		out := make([]string, len(entries))
		for i, entry := range entries {
			s, ok := entry.(string)
			if !ok || s == "" {
				return nil
			}
			out[i] = s
		}
		return out
	default:
		return nil
	}
}

// Only a fully understood, disjoint address set excludes an explicit block.
// Empty filters mean any. Symbolic addresses are policy-dependent.
func cliAddressApplies(values []string, endpoint string) bool {
	ip, err := netip.ParseAddr(endpoint)
	if err != nil || !ip.Is4() || len(values) == 0 {
		return true
	}
	for _, value := range values {
		if prefix, e := netip.ParsePrefix(value); e == nil {
			if prefix.Contains(ip) || prefix.Addr().Is4In6() || !prefix.Addr().Is4() && prefix.Contains(netip.AddrFrom16(ip.As16())) {
				return true
			}
			continue
		}
		start, end, ranged := strings.Cut(value, "-")
		if !ranged {
			end = start
		}
		lo, e1 := netip.ParseAddr(start)
		hi, e2 := netip.ParseAddr(end)
		if e1 != nil || e2 != nil || lo.BitLen() != hi.BitLen() || lo.Zone() != "" || hi.Zone() != "" || lo.Is4In6() || hi.Is4In6() || hi.Less(lo) {
			return true
		}
		target := ip
		if lo.Is6() {
			target = netip.AddrFrom16(ip.As16())
		}
		if !target.Less(lo) && !hi.Less(target) {
			return true
		}
	}
	return false
}

// Unknown protocols, missing ports, and symbolic groups may include
// our TCP listener. Only exclude an explicitly unrelated filter.
func policyPortMatches(filter *ole.IDispatch, port int) bool {
	switch strings.ToLower(policyString(filter, "Protocol")) {
	case "17", "udp", "1", "icmpv4", "58", "icmpv6":
		return false
	}
	return cliPortApplies(cliStrings(filter, "LocalPort"), port)
}

func cliPortApplies(ports []string, port int) bool {
	for _, p := range ports {
		start, end, has := strings.Cut(p, "-")
		if !has {
			end = start
		}
		lo, e1 := strconv.Atoi(start)
		hi, e2 := strconv.Atoi(end)
		if e1 != nil || e2 != nil || lo <= 0 || hi > 65535 || lo > hi || lo <= port && port <= hi {
			return true
		}
	}
	return len(ports) == 0
}

func cliProfileApplies(profile string, mask int) bool {
	bit := map[string]int{"domain": 1, "private": 2, "public": 4}[profile]
	return bit == 0 || mask <= 0 || mask > 7 || mask&bit != 0
}

// WSL NAT often has no NLA profile. Never infer it from the physical
// uplink. Require one row matching both index and exact WSL alias.
func (store activeStore) wslProfile(host string) string {
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	nics, _ := net.Interfaces()
	for _, nic := range nics {
		if nic.Index <= 0 || nic.Flags&net.FlagUp == 0 || !wslAdapterIP(nic.Name, ip) {
			continue
		}
		addrs, _ := nic.Addrs()
		for _, addr := range addrs {
			a, _, e := net.ParseCIDR(addr.String())
			if e != nil || !ip.Equal(a) {
				continue
			}
			var scope string
			ok := store.each("SELECT * FROM MSFT_NetConnectionProfile WHERE InterfaceIndex = "+strconv.Itoa(nic.Index), 1, func(row *ole.IDispatch) bool {
				if policyInt(row, "InterfaceIndex") != nic.Index || !strings.EqualFold(policyString(row, "InterfaceAlias"), nic.Name) {
					return false
				}
				scope = map[int]string{0: "Public", 1: "Private", 2: "Domain"}[policyInt(row, "NetworkCategory")]
				return scope != ""
			})
			if ok {
				return scope
			}
			return ""
		}
	}
	return ""
}
