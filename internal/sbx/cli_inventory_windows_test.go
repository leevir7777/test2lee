package sbx

import (
	"context"
	"os"
	"strings"
	"testing"

	ole "github.com/go-ole/go-ole"
)

type cliAutomationError uint32

func (c cliAutomationError) SCODE() uint32 { return uint32(c) }
func (c cliAutomationError) Error() string { return "omitted" }

func TestCLIBlockFilters68(t *testing.T) {
	for _, failed := range []string{"Application", "ProtocolPort", "Address"} {
		for _, other := range []string{"Application", "ProtocolPort", "Address", "none"} {
			got := cliBlockFilters(func(kind string) (bool, string) {
				if kind == failed {
					return false, "denied"
				}
				return kind != other, ""
			})
			want := "eligible"
			if other == failed || other == "none" {
				want = "inventory:" + failed + ":denied"
			}
			if got != want {
				t.Fatal("filter", failed, other, got)
			}
		}
	}
	if cliBlockFilters(func(string) (bool, string) { return true, "" }) != "block" || cliInventoryMessage("block-scoped") == "" {
		t.Fatal("possible block")
	}
}

func TestCLIInventoryIssues68(t *testing.T) {
	for _, code := range []uint32{0x80070005, 0x80041003} {
		for _, err := range []error{ole.NewError(uintptr(code)), ole.NewErrorWithSubError(0x80020009, "do not show", cliAutomationError(code))} {
			if cliOLEIssue(err) != "denied" || cliOLECode(err) != code {
				t.Fatal("denial not recognized")
			}
		}
	}
	if cliOLEIssue(ole.NewError(0x80041017)) != "read" {
		t.Fatal("invalid WQL misreported as access denied")
	}
	seen := map[string]bool{}
	for _, stage := range []string{"ActiveStore", "PersistentStore", "blocks", "Application", "ProtocolPort", "Address"} {
		for _, reason := range []string{"denied", "missing", "identity", "multiple", "entry", "timeout", "read"} {
			m := cliInventoryMessage("inventory:" + stage + ":" + reason)
			if m == "" || seen[m] || !strings.Contains(m, "未添加规则") {
				t.Fatal(stage, reason, m)
			}
			seen[m] = true
		}
	}
	for _, s := range []string{"block", "eligible", "inventory:untrusted:denied", "provider", ""} {
		if cliInventoryMessage(s) != "" {
			t.Fatal("changed unrelated decision")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if cliInventoryTrace(ctx, fixtureGrant67()) != "inventory=timeout" {
		t.Fatal("cancelled inventory appeared valid")
	}
}

func TestLiveCLIInventory68(t *testing.T) {
	if os.Getenv("LEE_QA_ACTIVE66") != "readonly" {
		t.Skip("read-only WMI inventory and association compatibility test")
	}
	g := fixtureGrant67()
	trace := cliInventoryTrace(t.Context(), g)
	if strings.Contains(trace, g.name) || strings.Contains(trace, g.program) || strings.Contains(trace, g.host) || strings.Contains(trace, g.guest) || !strings.Contains(trace, "ActiveStore.prefix.like=") || !strings.Contains(trace, "PersistentStore.prefix.like=") {
		t.Fatal("invalid diagnostic scope")
	}
	t.Log(trace)
	for _, src := range []string{"ActiveStore", "PersistentStore"} {
		result := withCLIStore(t.Context(), src, func(s activeStore) string {
			// Some machines have many rules with a shared prefix. A match
			// must suppress creation regardless of how many entries exist.
			g.name = "Microsoft"
			count := 0
			if !s.rows("SELECT * FROM MSFT_NetFirewallRule WHERE DisplayName LIKE 'Microsoft%' OR ElementName LIKE 'Microsoft%'", 0, 20000, func(*ole.IDispatch) bool { count++; return true }) {
				return "prefix query"
			}
			if got := s.checkPrefix(g); (count == 0 && got != "eligible") || (count > 0 && got != "exists") {
				return "duplicate prefix"
			}
			t.Log(src, "duplicate suffix handling exercised", count > 1)
			// Sample a GUID and a named rule. Neither its name nor ID is
			// reported. Both association paths must return the same owner.
			sampled := map[bool]bool{}
			ok := s.rows("SELECT * FROM MSFT_NetFirewallRule WHERE Enabled=1 AND Direction=1", 1, 20000, func(rule *ole.IDispatch) bool {
				if len(sampled) == 2 {
					return true
				}
				id := policyString(rule, "InstanceID")
				guid := strings.HasPrefix(id, "{")
				if sampled[guid] {
					return true
				}
				for _, kind := range []string{"ProtocolPort", "Application", "Address"} {
					check := func(row *ole.IDispatch) bool { return id != "" && id == policyString(row, "InstanceID") }
					if !s.cliFilter(rule, kind, check) || s.cliTypedAssociation(rule, kind, check) != "" {
						return false
					}
					// Deliberately request a nonexistent WMI association in
					// the legacy path. Only the original object's typed result
					// with the same filter ID is permitted to recover it.
					if s.readCLIQuery(rule, kind, cliAssociations(rule)+"LeeMissingFixture", check) != "" {
						return false
					}
				}
				sampled[guid] = true
				return true
			})
			if !ok || len(sampled) == 0 {
				return "filter read"
			}
			t.Log(src, "GUID", sampled[true], "named", sampled[false])
			return "ok"
		})
		if result != "ok" {
			t.Fatal(src, result)
		}
	}
}
