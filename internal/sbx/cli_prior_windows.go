package sbx

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	ole "github.com/go-ole/go-ole"
)

// A normal Lee allow (including releases before public-port repair) is
// never evidence that the user authorized a change to a public block.
var cliPriorName = regexp.MustCompile("^LeeSandbox-WSL-[0-9a-f]{16}-pub-([0-9a-f]{32})-([0-9a-f]{32})$")

type cliPriorEntry struct{ name, id string }
type cliPriorSet struct {
	key   string
	rules map[int]cliPriorEntry
}

func (set *cliPriorSet) add(g cliGrant, e cliPriorEntry, port int, active bool, exact func(cliGrant) cliWallView) bool {
	parts := cliPriorName.FindStringSubmatch(e.name)
	const zero = "00000000000000000000000000000000"
	if len(parts) != 3 || parts[1] == zero || parts[2] == zero || !cliPublicValidID(e.id) ||
		port < 1024 || port > 65535 || port == g.port || (set.key != "" && set.key != parts[1]) {
		return false
	}
	if _, duplicate := set.rules[port]; duplicate {
		return false
	}
	for _, prior := range set.rules {
		if e.name == prior.name || strings.EqualFold(e.id, prior.id) {
			return false
		}
	}
	// Preserve the verified host, guest and executable. Re-read all selectors
	// and the ownership marker independently, by unique name, in this store.
	g.name, g.port, g.profiles = e.name, port, "public"
	view := exact(g)
	if !view.known || view.id != e.id || active && !view.enforced {
		return false
	}
	set.key = parts[1]
	if set.rules == nil {
		set.rules = make(map[int]cliPriorEntry)
	}
	set.rules[port] = e
	return true
}

func (set cliPriorSet) merge(active cliPriorSet) (ports, key string, ok bool) {
	if set.key != active.key || !maps.Equal(set.rules, active.rules) {
		return "", "", false
	}
	var numbers []int
	for port := range set.rules {
		numbers = append(numbers, port)
	}
	sort.Ints(numbers)
	values := make([]string, len(numbers))
	for i, port := range numbers {
		values[i] = strconv.Itoa(port)
	}
	return strings.Join(values, ","), set.key, true
}

func cliPriorMarker(s string) bool {
	s = strings.ToLower(s)
	return strings.HasPrefix(s, "leesandbox-wsl-") && strings.Contains(s, "-pub-")
}

func (store activeStore) cliPriorRead(g cliGrant, target os.FileInfo) (cliPriorSet, bool) {
	var set cliPriorSet
	visit := func(row *ole.IDispatch) bool {
		name, a := cliCOMText(row, "DisplayName")
		element, b := cliCOMText(row, "ElementName")
		description, c := cliCOMText(row, "Description")
		if !a || !b || !c {
			return false
		}
		if !cliPriorMarker(name) && !cliPriorMarker(element) && !cliPriorMarker(strings.TrimPrefix(strings.ToLower(description), "leesandbox-owned-")) {
			return true
		}
		var app string
		if !store.cliFilter(row, "Application", func(f *ole.IDispatch) bool {
			app = policyString(f, "AppPath")
			return cliPositiveFilter(f) && cliInspectorLocalPath(app) && strings.EqualFold(filepath.Ext(app), ".exe")
		}) {
			return false
		}
		if !strings.EqualFold(app, g.program) {
			// Different installed cores may legitimately have their own grants.
			// An 8.3 alias cannot prove the programs differ.
			return !strings.Contains(app, "~")
		}
		actual, err := os.Stat(app)
		if err != nil || !os.SameFile(target, actual) || name != element ||
			!cliPriorName.MatchString(name) || description != (cliGrant{name: name}).marker() {
			return false
		}
		var port int
		if !store.cliFilter(row, "ProtocolPort", func(f *ole.IDispatch) bool {
			local := cliStrings(f, "LocalPort")
			remote, ok := cliPublicValues(f, "RemotePort")
			if !cliPositiveFilter(f) || !ok || !cliPublicAny(remote) || len(local) != 1 {
				return false
			}
			p, err := strconv.Atoi(local[0])
			port = p
			return err == nil && strconv.Itoa(port) == local[0]
		}) {
			return false
		}
		e := cliPriorEntry{name, policyString(row, "InstanceID")}
		return set.add(g, e, port, store.name == "ActiveStore", store.exactCLIGrant)
	}
	const q = "SELECT * FROM MSFT_NetFirewallRule"
	const where = " WHERE DisplayName LIKE 'LeeSandbox-WSL-%-pub-%' OR ElementName LIKE 'LeeSandbox-WSL-%-pub-%' OR Description LIKE 'LeeSandbox-owned-LeeSandbox-WSL-%-pub-%'"
	issue := store.readRows(q+where, 0, 20000, visit)
	if issue == "read" {
		// Some NetSecurity providers reject LIKE on localized properties.
		// Never accept a partial first enumeration as the fallback inventory.
		set = cliPriorSet{}
		issue = store.readRows(q, 1, 20000, visit)
	}
	return set, issue == "" && store.ctx.Err() == nil
}

// Snapshot before adding the current allow. The caller must additionally
// correlate the returned key and exact excluded port set with the original
// public block. An empty result is valid only after reading both stores.
func cliPriorGrantPorts(ctx context.Context, g cliGrant) (ports, publicKey string, ok bool) {
	host, e1 := netip.ParseAddr(g.host)
	guest, e2 := netip.ParseAddr(g.guest)
	if ctx.Err() != nil || e1 != nil || e2 != nil || !host.Is4() || !guest.Is4() ||
		!host.IsPrivate() || !guest.IsPrivate() || host == guest || g.port < 1024 || g.port > 65535 ||
		!cliInspectorLocalPath(g.program) || !strings.EqualFold(cliCorePath(g.program), g.program) {
		return "", "", false
	}
	target, err := os.Stat(g.program)
	if err != nil || !target.Mode().IsRegular() {
		return "", "", false
	}
	type result struct {
		ports, key string
		ok         bool
	}
	r := cliPolicyRead(ctx, func(child context.Context) (out result) {
		var sets [2]cliPriorSet
		for i, name := range []string{"PersistentStore", "ActiveStore"} {
			status := withCLIStore(child, name, func(store activeStore) string {
				found, read := store.cliPriorRead(g, target)
				if !read {
					return ""
				}
				sets[i] = found
				return "ok"
			})
			if status != "ok" {
				return result{}
			}
		}
		out.ports, out.key, out.ok = sets[0].merge(sets[1])
		return out
	})
	return r.ports, r.key, r.ok
}
