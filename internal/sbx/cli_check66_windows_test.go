package sbx

import (
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestCLICheck66Source(t *testing.T) {
	const host = "172.19.64.1"
	const route = "172.19.64.1 dev eth0 src 172.19.70.31 uid 1000\n"
	for _, raw := range []string{route + "connected\ntimeout", route + "connected", route + "timeout\nextra", strings.Replace(route, "dev", "via", 1) + "timeout", strings.Replace(route, "70.31", "64.1", 1) + "timeout", strings.Replace(route, "172.19.70.31", "8.8.8.8", 1) + "timeout"} {
		if src, status := challengeResult(host, raw); status != "" || src != "" {
			t.Fatal("untrusted route")
		}
	}
	if src, status := challengeResult(host, route+"timeout\n"); src != "172.19.70.31" || status != "timeout" {
		t.Fatal("timeout")
	}
	if src, status := challengeResult(host, route+"connected\n407\n"); src != "172.19.70.31" || status != "407" {
		t.Fatal("challenge")
	}
	if _, status := challengeResult(host, "wrong-route\nconnected\n407"); status != "" {
		t.Fatal("invalid NAT route accepted")
	}
	if _, status := challengeResult(host, route+"407"); status != "" {
		t.Fatal("missing TCP connection evidence")
	}
	if src, status := challengeResult("127.0.0.1", "local 127.0.0.1 dev lo src 127.0.0.1\nconnected\n407"); src != "" || status != "407" {
		t.Fatal("mirrored challenge")
	}
	script := localChallengeScript(host, 52136)
	if strings.Contains(script, "Authorization") || strings.Contains(script, "curl ") || !strings.Contains(script, "runuser -u workspace") || !strings.Contains(script, "/dev/tcp/") {
		t.Fatal("independent anonymous test")
	}
}

func TestCLICheck66Grant(t *testing.T) {
	g := cliGrant{name: "LeeSandbox-WSL-test", host: "172.19.64.1", guest: "172.19.70.31", port: 52136, profiles: "domain,private,public", program: `C:\Program Files\Lee (test)\mihomo.exe`}
	args, e := windows.DecomposeCommandLine(g.args())
	if e != nil || len(args) != 15 {
		t.Fatal("unsafe arguments", args)
	}
	for _, want := range []string{"name=" + g.name, "dir=in", "protocol=TCP", "localip=" + g.host, "remoteip=" + g.guest, "localport=52136", "program=" + g.program, "edge=no", "profile=" + g.profiles} {
		if !strings.Contains("|"+strings.Join(args, "|")+"|", "|"+want+"|") {
			t.Fatal(want)
		}
	}
	if cliWSLPeer("127.0.0.1", "172.19.70.31") || cliWSLPeer(g.host, "8.8.8.8") || cliWSLPeer(g.host, g.host) {
		t.Fatal("invalid peer")
	}
}

func TestCLICheck66CancelOnClose(t *testing.T) {
	s := &Service{}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	s.cliChecks.Store("id", &cliCheck{cancel: cancel})
	if s.Close() != nil || ctx.Err() == nil {
		t.Fatal("pending check did not stop")
	}
}

func TestCLICheck66Scope(t *testing.T) {
	ready := cliProfile{1, 4, 1, 1}
	mixed := map[string]cliProfile{"Public": ready, "Private": ready, "Domain": {1, 4, 1, 0}}
	if profileDecision(mixed, "Public") != "eligible" || profileDecision(mixed, "Domain") != "policy" || profileDecision(mixed, "") != "policy" {
		t.Fatal("profile selection")
	}
	if cliProfileApplies("public", 3) || !cliProfileApplies("private", 3) || !cliProfileApplies("public", 0) || !cliProfileApplies("domain,private,public", 3) {
		t.Fatal("profile mask")
	}
	if cliPortApplies([]string{"53", "1024-52000", "53000-54000"}, 52136) || !cliPortApplies([]string{"52136-52138"}, 52136) || !cliPortApplies([]string{"Any"}, 52136) {
		t.Fatal("range selection")
	}
}

func TestCLICheck66LocalOnly(t *testing.T) {
	svc := rc7TestService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := NewSandbox("cli-local-check")
	sb.Status = StatusRunning
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	svc.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) {
		if strings.Contains(script, "@@CLAUDE@@") {
			return aiVersionFixture, nil
		}
		if strings.Contains(script, "@@LOGIN@@") && !strings.Contains(script, "@@AUTH@@") {
			return "@@LOGIN@@\nLOGIN_REQUIRED\n", nil
		}
		t.Fatal("unexpected network operation")
		return "", ErrInvalid
	}
	st, e := svc.readAIComponent(t.Context(), sb.ID, true, nil, true)
	if e != nil || st.Probe != nil || st.State != "ready" || st.LoginState != "login_required" {
		t.Fatal(st.State, st.LoginState, e)
	}
}
