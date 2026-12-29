package sbx

import (
	"context"
	"errors"
	"runtime"
	"strconv"
	"testing"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// HNetCfg.FwRule creates a detached object. No policy or live collection
// is opened here. No test registers these objects with the operating system.
func detachedCLIPortFixture(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil && cliOLECode(err) != 1 {
		t.Fatal(err)
	}
	t.Cleanup(ole.CoUninitialize)
}

func detachedCLIPortSet(t *testing.T, row *ole.IDispatch, key string, value any) {
	t.Helper()
	v, err := oleutil.PutProperty(row, key, value)
	if v != nil {
		v.Clear()
	}
	if err != nil {
		t.Fatalf("detached property %s: %v", key, err)
	}
}

func detachedCLIPortRule(t *testing.T, g cliGrant, protocol int) *ole.IDispatch {
	t.Helper()
	rule := policyObject("HNetCfg.FwRule")
	if rule == nil {
		t.Fatal("missing detached COM class")
	}
	t.Cleanup(func() { rule.Release() })
	for _, pair := range []struct {
		name  string
		value any
	}{
		{"Name", "Lee detached fixture"}, {"ApplicationName", g.program}, {"Protocol", protocol},
		{"Direction", 1}, {"Action", 0}, {"Profiles", 4}, {"Enabled", true}, {"LocalPorts", "*"},
		{"RemotePorts", "*"}, {"LocalAddresses", "*"}, {"RemoteAddresses", "*"}, {"InterfaceTypes", "All"},
	} {
		detachedCLIPortSet(t, rule, pair.name, pair.value)
	}
	return rule
}

const detachedCLIPortID = "{12345678-89AB-CDEF-0123-ABCDEF012345}"

func detachedCLIPortRows(rows ...*ole.IDispatch) func(context.Context, func(*ole.IDispatch) bool) (int, bool) {
	return func(ctx context.Context, visit func(*ole.IDispatch) bool) (int, bool) {
		for _, row := range rows {
			if ctx.Err() != nil || !visit(row) {
				return 0, false
			}
		}
		return 4, true
	}
}

func detachedCLIPortText(t *testing.T, row *ole.IDispatch, key string) string {
	t.Helper()
	s, ok := cliCOMText(row, key)
	if !ok {
		t.Fatalf("unreadable %s", key)
	}
	return s
}

func TestDetachedCLIPortsSameName(t *testing.T) {
	for _, port := range []int{1024, 52136, 65534, 65535} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			detachedCLIPortFixture(t)
			g := fixtureGrant67()
			g.port = port
			tcp, udp, private := detachedCLIPortRule(t, g, 6), detachedCLIPortRule(t, g, 17), detachedCLIPortRule(t, g, 6)
			detachedCLIPortSet(t, private, "Profiles", 2)
			for _, row := range []*ole.IDispatch{udp, tcp, private} {
				if detachedCLIPortText(t, row, "Name") != "Lee detached fixture" {
					t.Fatal("fixture names must match")
				}
			}
			read := detachedCLIPortRows(udp, tcp, private)
			lookups := 0
			lookup := func(ctx context.Context, grant cliGrant, excluded bool) string {
				lookups++
				ports := detachedCLIPortText(t, tcp, "LocalPorts")
				if grant != g || ctx.Err() != nil || !cliPublicPortsMatch([]string{ports}, port, excluded) {
					t.Fatalf("unexpected verification of %q excluded=%t", ports, excluded)
				}
				return detachedCLIPortID
			}
			for _, exclude := range []bool{true, false} {
				if err := cliSetVerifiedPublicPorts(t.Context(), g, detachedCLIPortID, exclude, read, lookup); err != nil {
					t.Fatal(err)
				}
				current := detachedCLIPortText(t, tcp, "LocalPorts")
				if !cliPublicPortsMatch([]string{current}, port, exclude) ||
					detachedCLIPortText(t, udp, "LocalPorts") != "*" || detachedCLIPortText(t, private, "LocalPorts") != "*" {
					t.Fatal("wrong object changed or invalid coverage")
				}
				if r, ok := cliCOMFields(tcp, g.program); !ok || r.action != 0 || r.profile != 4 || !r.enabled || r.protocol != 6 {
					t.Fatal("other TCP properties changed")
				}
				t.Logf("detached public TCP: %s, same-name UDP: *, same-name private TCP: *", current)
			}
			if lookups != 6 {
				t.Fatalf("missing identity checks: %d", lookups)
			}
		})
	}
}

func TestDetachedCLIPortsSecondSandbox(t *testing.T) {
	detachedCLIPortFixture(t)
	g := fixtureGrant67()
	g.prior = "52135,52137,63000"
	row := detachedCLIPortRule(t, g, 6)
	detachedCLIPortSet(t, row, "LocalPorts", g.publicPorts(false))
	initial := detachedCLIPortText(t, row, "LocalPorts")
	lookup := func(ctx context.Context, grant cliGrant, excluded bool) string {
		if grant != g || !g.matchesPublicPorts([]string{detachedCLIPortText(t, row, "LocalPorts")}, excluded) {
			return ""
		}
		return detachedCLIPortID
	}
	for _, exclude := range []bool{true, false} {
		if e := cliSetVerifiedPublicPorts(t.Context(), g, detachedCLIPortID, exclude, detachedCLIPortRows(row), lookup); e != nil {
			t.Fatal(e)
		}
		current := detachedCLIPortText(t, row, "LocalPorts")
		if exclude && (cliCOMCoversPort(current, 52136) || cliCOMCoversPort(current, 52135) || cliCOMCoversPort(current, 63000) || !cliCOMCoversPort(current, 52138)) || !exclude && current != initial {
			t.Fatal("unrelated port changed", current)
		}
	}
}

func TestDetachedCLIPortsRejectsTargetChanges(t *testing.T) {
	for _, reason := range []string{"empty-id", "wrong-id", "drift", "cancel", "duplicate", "incomplete",
		"changed-scope", "unknown-commit", "wrong-rollback-port", "inspect-only", "privileged"} {
		t.Run(reason, func(t *testing.T) {
			detachedCLIPortFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			g := fixtureGrant67()
			tcp := detachedCLIPortRule(t, g, 6)
			rows := detachedCLIPortRows(tcp)
			id, before, exclude := detachedCLIPortID, "*", true
			switch reason {
			case "empty-id":
				id = ""
			case "duplicate":
				rows = detachedCLIPortRows(tcp, detachedCLIPortRule(t, g, 6))
			case "incomplete":
				rows = func(_ context.Context, visit func(*ole.IDispatch) bool) (int, bool) {
					visit(tcp)
					return 4, false
				}
			case "wrong-rollback-port":
				before, exclude = cliPublicExclusion(g.port+1), false
				detachedCLIPortSet(t, tcp, "LocalPorts", before)
			case "inspect-only":
				g.inspect = true
			case "privileged":
				g.port = 1023
			}
			n := 0
			lookup := func(context.Context, cliGrant, bool) string {
				n++
				if n == 2 {
					if reason == "changed-scope" {
						detachedCLIPortSet(t, tcp, "Profiles", 6)
					}
					if reason == "cancel" {
						cancel()
					}
				}
				if reason == "wrong-id" || (n == 2 && reason == "drift") || (n == 3 && reason == "unknown-commit") {
					return "{12345678-89AB-CDEF-0123-ABCDEF012346}"
				}
				return id
			}
			err := cliSetVerifiedPublicPorts(ctx, g, id, exclude, rows, lookup)
			want := errCLIPublicTarget
			if reason == "unknown-commit" {
				want, before = errCLIPublicWrite, cliPublicExclusion(g.port)
			}
			if !errors.Is(err, want) || detachedCLIPortText(t, tcp, "LocalPorts") != before {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestDetachedCLIPortsRejectsScopedRules(t *testing.T) {
	for _, pair := range []struct {
		key   string
		value any
	}{
		{"Direction", 2}, {"Action", 1}, {"Profiles", 6}, {"Enabled", false}, {"LocalPorts", "1-65535"},
		{"ApplicationName", "C:\\unrelated.exe"}, {"RemotePorts", "443"}, {"LocalAddresses", "127.0.0.1"},
		{"RemoteAddresses", "192.0.2.3"}, {"ServiceName", "OtherService"}, {"InterfaceTypes", "Wireless"},
		{"EdgeTraversal", true}, {"LocalUserOwner", "S-1-5-18"}, {"LocalAppPackageId", "S-1-15-2-1"},
	} {
		t.Run(pair.key, func(t *testing.T) {
			detachedCLIPortFixture(t)
			g := fixtureGrant67()
			row := detachedCLIPortRule(t, g, 6)
			detachedCLIPortSet(t, row, pair.key, pair.value)
			if match, _ := cliPublicCOMMatch(row, g, false); match {
				t.Fatal("accepted a scoped rule")
			}
		})
	}
}
