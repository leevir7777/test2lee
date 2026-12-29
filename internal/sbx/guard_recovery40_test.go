package sbx

import (
	"net/url"
	"testing"
)

func TestGuard40PendingOnly(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	sb := &Sandbox{ID: "sandbox", Status: StatusRunning, CustomEgressID: "line"}
	begin := func() guardRefresh {
		g, e := beginGuardRefresh(p, sb, 8111)
		r34must(t, e)
		return g
	}
	get := func(want bool) guardRefresh {
		g, k, ok := pendingGuard(p.BrowserDir(sb.ID), sb, 8111)
		if ok != want || ok && k != (liveGeoKey{1}) {
			t.Fatal("unexpected recovery permission")
		}
		return g
	}
	g := begin()
	get(false)
	if g.deferBaseline(liveGeoKey{}) == nil {
		t.Fatal("accepted zero route")
	}
	r34must(t, g.deferBaseline(liveGeoKey{1}))
	late := get(true)
	if _, _, ok := pendingGuard(g.dir, sb, 8112); ok {
		t.Fatal("mismatched port")
	}
	next := begin()
	if late.complete(sb, guard24Probe(sb)) {
		t.Fatal("rotation accepted stale diagnostic")
	}
	get(false)
	r34must(t, next.deferBaseline(liveGeoKey{1}))
	live := get(true)
	invalid := guard24Probe(sb)
	invalid.Source = "egress_node"
	if live.complete(sb, invalid) {
		t.Fatal("independent node wrote the baseline")
	}
	if !live.complete(sb, guard24Probe(sb)) {
		t.Fatal("host baseline never recovered")
	}
	get(false)
	if live.complete(sb, guard24Probe(sb)) {
		t.Fatal("already committed generation changed")
	}
}
func TestGuard40NoDirectEcho(t *testing.T) {
	for _, raw := range append(browserCheckTargets(true), "https://ip.me/") {
		u, e := url.Parse(raw)
		r34must(t, e)
		if validateBypassRuleValue(u.Hostname()) == nil {
			t.Fatal("accepted direct probe service")
		}
	}
	for _, r := range []string{"*.IPIFY.org", "ipify.org", "ipinfo.io", "ME"} {
		if validateBypassRuleValue(r) == nil {
			t.Fatal("accepted direct suffix")
		}
	}
	for _, r := range []string{"test-ipinfo.io", "ipify.org.example.com", "office.lan", "192.168.1.0/24"} {
		r34must(t, validateBypassRuleValue(r))
	}
}
