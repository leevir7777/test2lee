package sbx

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGuard24StrictEcho(t *testing.T) {
	for _, invalid := range []string{
		"<html>access denied from 203.0.113.1 </html>", "error: 203.0.113.1", "203.0.113.1\n203.0.113.2",
		`{"ip":"203.0.113.1","error":"access denied"}`, `{"ip":"203.0.113.1","status":403}`,
		`{"ip":"203.0.113.1","ip":"203.0.113.2"}`, `{"ip":"203.0.113.1"}tail`, `"203.0.113.1"`,
		"127.0.0.1", "0.0.0.0", "192.168.2.2", "169.254.12.34", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1%2", "ff02::1",
		strings.Repeat(" ", 8192) + "203.0.113.1",
	} {
		if parseEgressIP(invalid) != "" {
			t.Fatal("non-echo or local address accepted")
		}
	}
	if parseEgressIP("2001:0DB8:0::7\n") != "2001:db8::7" {
		t.Fatal("IPv6 normalization")
	}
	client := &http.Client{Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "ipinfo.io" {
			return exitBody12(`{"ip":"203.0.113.10","error":"denied"}`)
		}
		return exitBody12("<html> 203.0.113.10 </html>")
	})}
	if r, _, err := strictExitRead(t.Context(), client, time.Second); err == nil || r.IP != "" {
		t.Fatal("error pages became strict evidence")
	}
}

func guard24Read(t *testing.T, path string) guardExpected {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(guardExtensionDir(path), GuardExpectedFile))
	var v guardExpected
	if err != nil || json.Unmarshal(raw, &v) != nil || v.IPs == nil || v.Generation == "" {
		t.Fatal("bad guard state")
	}
	return v
}

func guard24Probe(sb *Sandbox) ExitIPInfo {
	return ExitIPInfo{OK: true, Status: "healthy", Source: "sandbox-strict", SandboxID: sb.ID, EgressID: sb.CustomEgressID, ProxyKind: "socks5", Endpoint: "127.0.0.1:8111", IP: "203.0.113.2"}
}

func TestGuard24SwitchAndLateResponse(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	a := &Sandbox{ID: "a", Status: StatusRunning, CustomEgressID: "new"}
	b := &Sandbox{ID: "b", Status: StatusRunning, CustomEgressID: "other"}
	for _, sb := range []*Sandbox{a, b} {
		if err := WriteGuardExpected(p.BrowserDir(sb.ID), []string{"203.0.113.1"}, 8111); err != nil {
			t.Fatal(err)
		}
	}
	other := guard24Read(t, p.BrowserDir(b.ID))
	start := func() guardRefresh {
		g, err := beginGuardRefresh(p, a, 8111)
		if err != nil || len(guard24Read(t, g.dir).IPs) != 0 {
			t.Fatal("stale IP survived start")
		}
		return g
	}
	g := start()
	for _, field := range []string{"stopped", "failed", "source", "port", "proxy", "line", "sandbox", "private", "degraded"} {
		probe := guard24Probe(a)
		sb := *a
		switch field {
		case "stopped":
			sb.Status = StatusStopped
		case "failed":
			probe.OK = false
		case "source":
			probe.Source = "egress_node"
		case "port":
			probe.Endpoint = "127.0.0.1:8112"
		case "proxy":
			probe.ProxyKind = "http"
		case "line":
			probe.EgressID = "old"
		case "sandbox":
			sb = *b
			probe = guard24Probe(b)
		case "private":
			probe.IP = "10.1.2.3"
		case "degraded":
			probe.Degraded = true
		}
		if g.complete(&sb, probe) || len(guard24Read(t, g.dir).IPs) > 0 {
			t.Fatal("unverified exit accepted", field)
		}
	}
	newer := start()
	if g.complete(a, guard24Probe(a)) {
		t.Fatal("stale read won after invalidation")
	}
	if !newer.complete(a, guard24Probe(a)) {
		t.Fatal("fresh strict evidence rejected")
	}
	fresh := guard24Read(t, g.dir)
	if len(fresh.IPs) != 1 || fresh.IPs[0] != "203.0.113.2" || g.complete(a, guard24Probe(a)) || newer.complete(a, guard24Probe(a)) {
		t.Fatal("stale or duplicate completion")
	}
	if after := guard24Read(t, p.BrowserDir(b.ID)); after.Generation != other.Generation || len(after.IPs) != 1 || after.IPs[0] != other.IPs[0] {
		t.Fatal("neighbor modified")
	}
}

func TestGuard24ColdLaunchAndRotation(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	sb := &Sandbox{ID: "synthetic", Status: StatusRunning, Locale: "en-US", Timezone: "Etc/UTC", CustomEgressID: "a"}
	ports := Ports{BrowserSocks: 8111}
	engine := &Engine{Exe: filepath.Join(p.Local, "fixture.exe")}
	calls := 0
	probe := func(g guardRefresh) {
		calls++
		if len(guard24Read(t, g.dir).IPs) != 0 {
			t.Fatal("stale address during launch")
		}
		if calls == 1 && !g.complete(sb, guard24Probe(sb)) {
			t.Fatal("strict result was not used")
		}
	}
	for i := 1; i <= 2; i++ {
		if _, err := writeFingerprintWithGuard(p, sb, ports, engine, nil, probe); err != nil {
			t.Fatal(err)
		}
		if calls != i || len(guard24Read(t, p.BrowserDir(sb.ID)).IPs) != 2-i {
			t.Fatal("repeated check or failed probe remained green")
		}
	}
	if err := WriteGuardExpected(p.BrowserDir(sb.ID), []string{"203.0.113.4"}, 8111); err != nil {
		t.Fatal(err)
	}
	sb.Status = StatusStopped
	if _, err := WriteFingerprint(p, sb, ports, engine, nil); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(guard24Read(t, p.BrowserDir(sb.ID)).IPs) != 0 {
		t.Fatal("stopped rotation reused old evidence")
	}
}

func TestGuard24StoppedSelection(t *testing.T) {
	s := newFeatureService(t)
	old := faultInjectCreateEgress(t, s, "old", "trojan://fixture@old.invalid:443#old", "")
	next := faultInjectCreateEgress(t, s, "next", "trojan://fixture@next.invalid:443#next", "")
	sb := newFeatureSandbox(t, s, old.ID)
	if err := s.Store.addLine(sb.ID, next.ID, 1); err != nil {
		t.Fatal(err)
	}
	dir := s.Paths.BrowserDir(sb.ID)
	if err := WriteGuardExpected(dir, []string{"203.0.113.15"}, 8111); err != nil {
		t.Fatal(err)
	}
	stale := guard24Read(t, dir)
	report, err := s.SelectLine(t.Context(), sb.ID, next.ID, nil)
	if err != nil || report.Active != next.ID {
		t.Fatal("offline line selection failed", err)
	}
	current := guard24Read(t, dir)
	if len(current.IPs) != 0 || current.Generation == stale.Generation || current.SocksPort != 0 {
		t.Fatal("stopped selection retained a stale address or port")
	}
}
