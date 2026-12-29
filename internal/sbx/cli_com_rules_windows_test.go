package sbx

import (
	"context"
	"os"
	"strings"
	"testing"

	ole "github.com/go-ole/go-ole"
)

func TestCLIProgramRules(t *testing.T) {
	g := fixtureGrant67()
	block := cliCOMRule{app: strings.ToLower(g.program), enabled: true, direction: 1, protocol: 6, action: 0, profile: 4, allInterfaces: true, types: "All", ports: "*", remotePorts: "*", local: "*", remote: "*"}
	allow := block
	allow.profile, allow.action = 2, 1
	obs := cliCOMObservation{active: 6, complete: true}
	obs.add(block, g)
	obs.add(allow, g)
	msg, pub := obs.message()
	if !pub || !strings.Contains(msg, "公用网络 TCP 入站阻止规则、专用网络 TCP 入站允许规则") || !strings.Contains(msg, "归类待确认") ||
		strings.Contains(msg, g.program) || strings.Contains(msg, g.guest) || strings.Contains(msg, g.host) {
		t.Fatal("misleading observation")
	}
	for _, change := range []func(*cliCOMRule){
		func(r *cliCOMRule) { r.enabled = false },
		func(r *cliCOMRule) { r.app = `D:\other\mihomo-windows-amd64.exe` },
		func(r *cliCOMRule) { r.ports = "80,443" },
		func(r *cliCOMRule) { r.ports = "RPC" },
		func(r *cliCOMRule) { r.ports = "" },
		func(r *cliCOMRule) { r.protocol = 17 },
		func(r *cliCOMRule) { r.protocol = 256 },
		func(r *cliCOMRule) { r.direction = 2 },
		func(r *cliCOMRule) { r.profile = 0 },
		func(r *cliCOMRule) { r.profile = 8 },
		func(r *cliCOMRule) { r.profile = 3 },
		func(r *cliCOMRule) { r.action = 1 },
		func(r *cliCOMRule) { r.action = 4 },
		func(r *cliCOMRule) { r.local = "127.0.0.1" },
		func(r *cliCOMRule) { r.remote = "LocalSubnet" },
		func(r *cliCOMRule) { r.remotePorts = "443" },
		func(r *cliCOMRule) { r.service = "fixture" },
		func(r *cliCOMRule) { r.types = "Wireless" },
		func(r *cliCOMRule) { r.allInterfaces = false },
	} {
		r := block
		change(&r)
		x := cliCOMObservation{complete: true}
		x.add(r, g)
		if _, pub := x.message(); pub {
			t.Fatal("unrelated block")
		}
	}
	for _, mask := range []int{4, 5, 6, 7, 0x7fffffff} {
		x := cliCOMObservation{complete: true}
		r := block
		r.profile = mask
		r.ports = "443,52000-53000"
		x.add(r, g)
		if _, pub := x.message(); !pub {
			t.Fatal("public bit", mask)
		}
	}
	incomplete, pub := (cliCOMObservation{block: 4}).message()
	zero, _ := (cliCOMObservation{complete: true}).message()
	if pub || incomplete == zero {
		t.Fatal("invalid count reported as a negative")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, pub := cliCOMRules(ctx, g); pub {
		t.Fatal("cancelled inspection")
	}
}

func TestLiveCLIProgramRules(t *testing.T) {
	if os.Getenv("LEE_QA_ACTIVE66") != "readonly" {
		t.Skip("read-only native COM cross-check")
	}
	n, checked := 0, 0
	mask, ok := readCLIProgramRules(t.Context(), func(row *ole.IDispatch) bool {
		n++
		app, read := cliCOMText(row, "ApplicationName")
		if !read {
			return false
		}
		if app == "" {
			return true
		}
		r, read := cliCOMFields(row, app)
		if !read {
			return false
		}
		if r.enabled && r.protocol == 6 && r.direction == 1 && r.types == "All" && r.allInterfaces && r.ports == "*" && r.remotePorts == "*" && r.local == "*" && r.remote == "*" && r.service == "" {
			checked++
		}
		return true
	})
	t.Log("complete", ok, "active mask", mask, "rules", n, "unrestricted program TCP", checked)
	if !ok || n == 0 {
		t.Fatal("could not walk COM rules")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal("test executable")
	}
	g := fixtureGrant67()
	g.program = self
	msg, block := cliCOMRules(t.Context(), g)
	if block || !strings.Contains(msg, "未找到") {
		t.Fatal("clean local sample", msg)
	}
}
