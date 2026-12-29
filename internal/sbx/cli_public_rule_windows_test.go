package sbx

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	ole "github.com/go-ole/go-ole"
)

func TestCLIPublicExclusion(t *testing.T) {
	for port, want := range map[int]string{0: "", 1: "2-65535", 2: "1,3-65535", 3: "1-2,4-65535", 52136: "1-52135,52137-65535", 65533: "1-65532,65534-65535", 65534: "1-65533,65535", 65535: "1-65534", 65536: ""} {
		if x := cliPublicExclusion(port); x != want {
			t.Fatal(port, x)
		}
		if cliPublicPortsMatch([]string{want}, port, true) != (want != "") {
			t.Fatal("acceptance", port)
		}
	}
	for _, value := range [][]string{{"1-52135", "52137-65535"}, {"52137-65535, 1-52135"}} {
		if !cliPublicPortsMatch(value, 52136, true) || cliPublicPortsMatch(value, 52136, false) {
			t.Fatal("canonical ranges")
		}
	}
	for _, invalid := range [][]string{nil, {""}, {"*"}, {"Any"}, {"RPC"}, {"1-65535"}, {"1-52135", "52136-65535"}, {"1-52135", "52138-65535"}, {"1-52135", "52137-65535", "*"}, {"1-52135", "52137-65535", "52137-65535"}, {"0-52135", "52137-65535"}} {
		if cliPublicPortsMatch(invalid, 52136, true) {
			t.Fatal("bad exclusion", invalid)
		}
	}
}

func TestCLIPublicRuleScope(t *testing.T) {
	g := fixtureGrant67()
	valid := cliPublicCriteria{program: strings.ToLower(g.program), id: "{12345678-1234-1234-A012-123456789ABC}", protocol: "TCP", action: 4, profiles: 4, enabled: 1, source: 1, direction: 1,
		localPorts: []string{"*"}, remotePorts: []string{"Any"}, localAddresses: []string{"*"}, remoteAddresses: []string{"*"}}
	if !valid.matches(g, false) || valid.matches(g, true) {
		t.Fatal("initial scope")
	}
	for _, mutate := range []func(*cliPublicCriteria){
		func(c *cliPublicCriteria) { c.enabled = 2 }, func(c *cliPublicCriteria) { c.direction = 2 },
		func(c *cliPublicCriteria) { c.action = 2 }, func(c *cliPublicCriteria) { c.profiles = 6 },
		func(c *cliPublicCriteria) { c.source = 2 }, func(c *cliPublicCriteria) { c.protocol = "UDP" },
		func(c *cliPublicCriteria) { c.id = "{00000000-0000-0000-0000-000000000000}" },
		func(c *cliPublicCriteria) { c.id += " suffix" }, func(c *cliPublicCriteria) { c.id = "unrelated" },
		func(c *cliPublicCriteria) { c.program = "mihomo.exe" },
		func(c *cliPublicCriteria) { c.localPorts = []string{strconv.Itoa(g.port)} },
		func(c *cliPublicCriteria) { c.remotePorts = []string{"443"} },
		func(c *cliPublicCriteria) { c.localAddresses = []string{g.host} },
		func(c *cliPublicCriteria) { c.remoteAddresses = []string{"LocalSubnet"} },
		func(c *cliPublicCriteria) { c.localAddresses = nil },
		func(c *cliPublicCriteria) { c.remoteAddresses = []string{""} },
	} {
		other := valid
		mutate(&other)
		if other.matches(g, false) || other.matches(g, true) {
			t.Fatal("unverified scope accepted")
		}
	}
	before := valid
	valid.protocol = "6"
	valid.localPorts = []string{cliPublicExclusion(g.port)}
	if !valid.matches(g, true) || valid.matches(g, false) {
		t.Fatal("excluded scope")
	}
	var id string
	if !before.claim(&id, g, false) || id != before.id || before.claim(&id, g, false) {
		t.Fatal("expected exactly one matching source")
	}
	valid.id = "{FFFFFFFF-1234-1234-A012-123456789ABC}"
	if valid.claim(&id, g, false) {
		t.Fatal("another rule already covers the intended destination scope")
	}
	id = ""
	if !valid.claim(&id, g, true) || id != valid.id || before.claim(&id, g, true) {
		t.Fatal("rollback would create ambiguous scope")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if cliPublicBlockID(ctx, g, false) != "" {
		t.Fatal("cancelled query")
	}
}

func TestLiveCLIPublicBlockRead(t *testing.T) {
	if os.Getenv("LEE_QA_ACTIVE66") != "readonly" {
		t.Skip("read-only WMI public rule checks")
	}
	g := fixtureGrant67()
	self, e := os.Executable()
	if e != nil {
		t.Fatal("self")
	}
	g.program = cliCorePath(self)
	if g.program == "" {
		t.Fatal("canonical executable")
	}
	for _, name := range []string{"ActiveStore", "PersistentStore"} {
		state := withCLIStore(t.Context(), name, func(store activeStore) string {
			if id, ok := store.cliPublicBlockID(g, false); ok || id != "" {
				return "unexpected test program block"
			}
			// Inspect data types on real rules without printing their scope.
			var ports, addresses bool
			issue := store.readRows("SELECT * FROM MSFT_NetFirewallRule WHERE Direction=1 AND Enabled=1", 1, 20000, func(row *ole.IDispatch) bool {
				if ports && addresses {
					return true
				}
				if !ports && !store.cliFilter(row, "ProtocolPort", func(f *ole.IDispatch) bool {
					local, lok := cliPublicValues(f, "LocalPort")
					remote, rok := cliPublicValues(f, "RemotePort")
					ports = lok && rok && cliPublicAny(local) && cliPublicAny(remote)
					return lok && rok
				}) {
					return false
				}
				if !addresses && !store.cliFilter(row, "Address", func(f *ole.IDispatch) bool {
					local, lok := cliPublicValues(f, "LocalAddress")
					remote, rok := cliPublicValues(f, "RemoteAddress")
					addresses = lok && rok && cliPublicAny(local) && cliPublicAny(remote)
					return lok && rok
				}) {
					return false
				}
				return true
			})
			if issue != "" {
				return issue
			}
			t.Log(name, "observed unrestricted ports", ports, "unrestricted addresses", addresses)
			return "ok"
		})
		if state != "ok" {
			t.Fatal(name, state)
		}
	}
	if cliPublicBlockID(t.Context(), g, true) != "" {
		t.Fatal("unrelated rule matched")
	}
}
