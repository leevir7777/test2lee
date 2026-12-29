package sbx

import (
	"context"
	"os"
	"regexp"
	"strconv"
	"strings"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// Only an actual local Windows rule ID is suitable for correlating two
// stores. A display name and an application path are not rule identifiers.
var cliPublicGUID = regexp.MustCompile("^[{][0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}[}]$")

func cliPublicValidID(id string) bool {
	return cliPublicGUID.MatchString(id) && id != "{00000000-0000-0000-0000-000000000000}"
}

// Canonical TCP coverage other than the one approved port. Omit empty
// ranges and emit a singleton without a dash, including the boundaries.
func cliPublicExclusion(port int) string {
	if port < 1 || port > 65535 {
		return ""
	}
	var parts []string
	if port == 2 {
		parts = append(parts, "1")
	} else if port > 2 {
		parts = append(parts, "1-"+strconv.Itoa(port-1))
	}
	if port == 65534 {
		parts = append(parts, "65535")
	} else if port < 65534 {
		parts = append(parts, strconv.Itoa(port+1)+"-65535")
	}
	return strings.Join(parts, ",")
}

func cliPublicAny(values []string) bool {
	return len(values) == 1 && (values[0] == "*" || strings.EqualFold(values[0], "Any"))
}

func cliPublicPortsMatch(ports []string, port int, excluded bool) bool {
	want := cliPublicExclusion(port)
	if want == "" {
		return false
	}
	if !excluded {
		return cliPublicAny(ports)
	}
	if len(ports) < 1 || len(ports) > 2 {
		return false
	}
	items := strings.Split(strings.Join(ports, ","), ",")
	if len(items) > 2 {
		return false
	}
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	if strings.Join(items, ",") == want {
		return true
	}
	return len(items) == 2 && items[1]+","+items[0] == want
}

// MSFT_Net*Filter returns VT_NULL for an unrestricted port/address.
// A failed property read or an empty, malformed or untyped array must
// never be interpreted as that wildcard.
func cliPublicValues(row *ole.IDispatch, key string) ([]string, bool) {
	v, err := oleutil.GetProperty(row, key)
	if err != nil {
		return nil, false
	}
	defer v.Clear()
	if v.VT == ole.VT_NULL {
		return []string{"*"}, true
	}
	if v.Val == 0 || (v.VT != ole.VT_ARRAY|ole.VT_VARIANT && v.VT != ole.VT_ARRAY|ole.VT_BSTR) {
		return nil, false
	}
	items := v.ToArray().ToValueArray()
	if len(items) == 0 {
		return nil, false
	}
	values := make([]string, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok || s == "" {
			return nil, false
		}
		values[i] = s
	}
	return values, true
}

type cliPublicCriteria struct {
	id, program, protocol                                    string
	direction, enabled, action, profiles, source             int
	localPorts, remotePorts, localAddresses, remoteAddresses []string
}

func (c cliPublicCriteria) matches(g cliGrant, excluded bool) bool {
	return c.enabled == 1 && c.direction == 1 && c.action == 4 && c.profiles == 4 && c.source == 1 &&
		cliPublicValidID(c.id) && g.program != "" && strings.EqualFold(g.program, c.program) &&
		(strings.EqualFold(c.protocol, "TCP") || c.protocol == "6") &&
		g.matchesPublicPorts(c.localPorts, excluded) && cliPublicAny(c.remotePorts) &&
		cliPublicAny(c.localAddresses) && cliPublicAny(c.remoteAddresses)
}

// A second rule already in the destination state would make a successful
// change ambiguous to verify or roll back. Reserve both states of this
// selector for one GUID across the entire snapshot.
func (c cliPublicCriteria) claim(id *string, g cliGrant, excluded bool) bool {
	if c.matches(g, !excluded) {
		return false
	}
	if !c.matches(g, excluded) {
		return true
	}
	if *id != "" {
		return false
	}
	*id = c.id
	return true
}

func (store activeStore) cliPublicBlockID(g cliGrant, excluded bool) (string, bool) {
	if store.ctx.Err() != nil || (store.name != "ActiveStore" && store.name != "PersistentStore") ||
		cliPublicExclusion(g.port) == "" || g.program == "" || !strings.EqualFold(cliCorePath(g.program), g.program) {
		return "", false
	}
	target, err := os.Stat(g.program)
	if err != nil || !target.Mode().IsRegular() {
		return "", false
	}
	var id string
	issue := store.readRows("SELECT * FROM MSFT_NetFirewallRule WHERE Direction = 1 AND Enabled = 1 AND Action = 4", 0, 20000, func(rule *ole.IDispatch) bool {
		c := cliPublicCriteria{
			direction: policyInt(rule, "Direction"), enabled: policyInt(rule, "Enabled"), action: policyInt(rule, "Action"),
			profiles: policyInt(rule, "Profiles"), source: policyInt(rule, "PolicyStoreSourceType"),
		}
		if c.enabled != 1 || c.direction != 1 || c.action != 4 || c.profiles < 0 || c.source < 0 {
			return false
		}
		if c.profiles != 4 || c.source != 1 {
			return true
		}
		c.id = policyString(rule, "InstanceID")
		if !store.cliFilter(rule, "Application", func(a *ole.IDispatch) bool {
			var ok bool
			c.program, ok = cliCOMText(a, "AppPath")
			return ok && cliPositiveFilter(a)
		}) {
			return false
		}
		if !strings.EqualFold(c.program, g.program) {
			return true
		}
		if !cliPublicValidID(c.id) || !strings.EqualFold(cliCorePath(c.program), g.program) {
			return false
		}
		program, err := os.Stat(c.program)
		if err != nil || !os.SameFile(target, program) {
			return false
		}
		if !store.cliFilter(rule, "ProtocolPort", func(p *ole.IDispatch) bool {
			if !cliPositiveFilter(p) {
				return false
			}
			c.protocol = policyString(p, "Protocol")
			if c.protocol == "" {
				return false
			}
			if !strings.EqualFold(c.protocol, "TCP") && c.protocol != "6" {
				return true
			}
			var left, right bool
			c.localPorts, left = cliPublicValues(p, "LocalPort")
			c.remotePorts, right = cliPublicValues(p, "RemotePort")
			return left && right
		}) {
			return false
		}
		if !cliPublicAny(c.remotePorts) ||
			(!g.matchesPublicPorts(c.localPorts, false) && !g.matchesPublicPorts(c.localPorts, true)) {
			return true
		}
		if !store.cliFilter(rule, "Address", func(a *ole.IDispatch) bool {
			if !cliPositiveFilter(a) {
				return false
			}
			var local, remote bool
			c.localAddresses, local = cliPublicValues(a, "LocalAddress")
			c.remoteAddresses, remote = cliPublicValues(a, "RemoteAddress")
			return local && remote
		}) {
			return false
		}
		return c.claim(&id, g, excluded)
	})
	if issue != "" || id == "" {
		return "", false
	}
	return id, true
}

// Identification only. Caller must still verify effective policy, other
// potential blocks, the COM rule's remaining conditions and explicit consent.
func cliPublicBlockID(parent context.Context, g cliGrant, excluded bool) string {
	return cliPolicyRead(parent, func(ctx context.Context) string {
		var id string
		for _, name := range []string{"ActiveStore", "PersistentStore"} {
			status := withCLIStore(ctx, name, func(store activeStore) string {
				current, ok := store.cliPublicBlockID(g, excluded)
				if !ok || id != "" && id != current {
					return ""
				}
				id = current
				return "ok"
			})
			if status != "ok" {
				return ""
			}
		}
		return id
	})
}
