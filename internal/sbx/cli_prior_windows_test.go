package sbx

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestCLIPriorGrantSets(t *testing.T) {
	g := fixtureGrant67()
	g.port = 55101
	g.profiles = "domain,private,public"
	const key = "11112222333344445555666677778888"
	a := cliPriorEntry{"LeeSandbox-WSL-1122334455667788-pub-" + key + "-10000000000000000000000000000001", "{01020304-1234-1234-1234-123456789ABC}"}
	b := cliPriorEntry{"LeeSandbox-WSL-8877665544332211-pub-" + key + "-10000000000000000000000000000002", "{02020304-1234-1234-1234-123456789ABC}"}
	var local, active cliPriorSet
	if ports, id, ok := local.merge(active); !ok || ports != "" || id != "" {
		t.Fatal("empty inventories")
	}
	verify := func(e cliPriorEntry, p int, enforced bool) func(cliGrant) cliWallView {
		return func(v cliGrant) cliWallView {
			if v.program != g.program || v.host != g.host || v.guest != g.guest ||
				v.profiles != "public" || v.port != p || v.name != e.name {
				t.Fatal("lookup did not bind the old grant to the verified peer")
			}
			return cliWallView{known: true, enforced: enforced, id: e.id}
		}
	}
	if !local.add(g, b, 52140, false, verify(b, 52140, false)) ||
		!local.add(g, a, 52136, false, verify(a, 52136, false)) ||
		!active.add(g, a, 52136, true, verify(a, 52136, true)) {
		t.Fatal("expected eligible local and enforced grants")
	}
	if _, _, ok := local.merge(active); ok {
		t.Fatal("missing active rule")
	}
	if !active.add(g, b, 52140, true, verify(b, 52140, true)) {
		t.Fatal("active counterpart")
	}
	if ports, id, ok := local.merge(active); !ok || ports != "52136,52140" || id != key {
		t.Fatal("sorted prior port scope and public GUID")
	}
	for _, r := range []struct {
		entry cliPriorEntry
		port  int
	}{
		{a, 52136}, {b, 52141},
		{cliPriorEntry{a.name, b.id}, 52141},
		{cliPriorEntry{b.name, a.id}, 52141},
	} {
		if active.add(g, r.entry, r.port, true, verify(r.entry, r.port, true)) {
			t.Fatal("duplicate port, name or ID")
		}
	}
	other := b
	other.name = strings.Replace(other.name, key, "22222222333344445555666677778888", 1)
	other.id = "{03020304-1234-1234-1234-123456789ABC}"
	if local.add(g, other, 52141, false, verify(other, 52141, false)) {
		t.Fatal("different originating public rules")
	}
	active.rules[52136] = cliPriorEntry{a.name, other.id}
	if _, _, ok := local.merge(active); ok {
		t.Fatal("changed allow ID")
	}
}

func TestCLIPriorGrantRejections(t *testing.T) {
	g := fixtureGrant67()
	const key = "11112222333344445555666677778888"
	const prefix = "LeeSandbox-WSL-1122334455667788-pub-"
	const suffix = "-10000000000000000000000000000001"
	e := cliPriorEntry{prefix + key + suffix, "{01020304-1234-1234-1234-123456789ABC}"}
	reject := func(entry cliPriorEntry, port int, view cliWallView) {
		t.Helper()
		var set cliPriorSet
		if set.add(g, entry, port, true, func(cliGrant) cliWallView { return view }) || len(set.rules) != 0 || set.key != "" {
			t.Fatal("unverified old rule accepted")
		}
	}
	good := cliWallView{known: true, enforced: true, id: e.id}
	for _, name := range []string{
		g.name, prefix + key, prefix + strings.Repeat("0", 32) + suffix, prefix + key + "-" + strings.Repeat("0", 32),
		e.name + "\n", strings.ToUpper(e.name), e.name + "' OR 1=1",
	} {
		reject(cliPriorEntry{name, e.id}, 52140, good)
	}
	for _, port := range []int{-1, 0, 443, g.port, 65536} {
		reject(e, port, good)
	}
	for _, bad := range []cliWallView{{}, {known: true, id: e.id}, {known: true, enforced: true, id: "{11020304-1234-1234-1234-123456789ABC}"}} {
		reject(e, 52140, bad)
	}
	for _, alter := range []func(*cliGrant){
		func(v *cliGrant) { v.host = "172.24.112.2" },
		func(v *cliGrant) { v.guest = "172.24.115.230" },
		func(v *cliGrant) { v.program += ".exe" },
	} {
		other := g
		alter(&other)
		var set cliPriorSet
		if set.add(other, e, 52140, true, func(v cliGrant) cliWallView {
			if v.host == g.host && v.guest == g.guest && v.program == g.program {
				return good
			}
			return cliWallView{}
		}) {
			t.Fatal("reused a grant from another peer or program")
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if ports, id, ok := cliPriorGrantPorts(cancelled, g); ok || ports != "" || id != "" {
		t.Fatal("cancellation")
	}
}

func TestLiveCLIPriorGrantPorts(t *testing.T) {
	if os.Getenv("LEE_QA_ACTIVE66") != "readonly" {
		t.Skip("read-only previous grant check")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal("test executable")
	}
	g := fixtureGrant67()
	g.program = cliCorePath(self)
	if ports, key, ok := cliPriorGrantPorts(t.Context(), g); !ok || ports != "" || key != "" {
		t.Fatal("both complete WMI stores must agree on no grants for this test executable")
	}
}
