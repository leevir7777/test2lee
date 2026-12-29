package sbx

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCLIServiceGuardTargets(t *testing.T) {
	const install = "E:\\应用 安装\\LeeSandbox"
	b := cliNetworkBinding{SID: "S-1-5-21-1-2-3-1001", Workbench: install + "\\LeeSandbox.exe", Digest: strings.Repeat("a", 64)}
	client := cliPeerIdentity{cliPipeOwner: cliPipeOwner{pid: 1000, created: 1}, sid: b.SID, exe: b.Workbench, session: 1}
	g := fixtureGrant67()
	g.name = "LeeSandbox-WSL-0123456789abcdef"
	g.process = trafficInstance{PID: os.Getpid() + 1, StartedMS: 100}
	for _, n := range []string{"mihomo", "sing-box"} {
		g.program = filepath.Join(install, "runtime-assets", n+"-windows-amd64.exe")
		if a, ok := cliServiceTarget(b, client, g); !ok || a.name != n || a.size <= 0 || len(a.digest) != 64 {
			t.Fatal("missing pinned asset", n)
		}
	}
	missing := b
	missing.Digest = ""
	if _, ok := cliServiceTarget(missing, client, g); ok {
		t.Fatal("accepted an unbound workbench")
	}
	for name, mutate := range map[string]func(*cliPeerIdentity){
		"elevated":        func(c *cliPeerIdentity) { c.elevated = true },
		"account":         func(c *cliPeerIdentity) { c.sid += "-1" },
		"system-session":  func(c *cliPeerIdentity) { c.session = 0 },
		"invalid-session": func(c *cliPeerIdentity) { c.session = ^uint32(0) },
		"untracked":       func(c *cliPeerIdentity) { c.created = 0 },
		"same-process":    func(c *cliPeerIdentity) { c.pid = uint32(g.process.PID) },
		"workbench":       func(c *cliPeerIdentity) { c.exe = "C:\\other\\LeeSandbox.exe" },
	} {
		c := client
		mutate(&c)
		if _, ok := cliServiceTarget(b, c, g); ok {
			t.Fatal("accepted", name)
		}
	}
	for _, path := range []string{
		"C:\\other\\runtime-assets\\sing-box-windows-amd64.exe",
		install + "\\host-tools\\sing-box\\sing-box.exe",
		install + "\\runtime-assets\\xray-windows-amd64.exe",
		install + "\\runtime-assets\\..\\runtime-assets\\mihomo.exe",
		install + "\\runtime-assets\\mihomo.exe:alt.exe",
		install + "\\runtime-assets\\subdir\\mihomo.exe",
	} {
		g2 := g
		g2.program = path
		if _, ok := cliServiceTarget(b, client, g2); ok {
			t.Fatal("accepted alternate image", path)
		}
	}
	g.inspect = true
	if _, ok := cliServiceTarget(b, client, g); ok {
		t.Fatal("inspection grant used as a write grant")
	}
}

func TestCLIServiceGuardIdentity(t *testing.T) {
	g := fixtureGrant67()
	g.process = trafficInstance{PID: 123, StartedMS: 1700000000123}
	created := windows.NsecToFiletime(g.process.StartedMS*1000000 + 100)
	workbench := cliPeerIdentity{sid: "S-1-5-21-1-2-3-1001", session: 5}
	core := cliPeerIdentity{cliPipeOwner: cliPipeOwner{pid: uint32(g.process.PID), created: uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)}, sid: workbench.sid, session: workbench.session, exe: g.program}
	const login = "S-1-5-5-45-50"
	if !cliServiceProxyOwner(workbench, core, login, login, g) {
		t.Fatal("correct proxy not recognized")
	}
	if cliServiceProxyOwner(workbench, core, "", "", g) || cliServiceProxyOwner(workbench, core, login, login+"0", g) {
		t.Fatal("unknown or different interactive logon accepted")
	}
	for name, mutate := range map[string]func(*cliPeerIdentity){
		"elevated":   func(c *cliPeerIdentity) { c.elevated = true },
		"account":    func(c *cliPeerIdentity) { c.sid += "-1" },
		"session":    func(c *cliPeerIdentity) { c.session++ },
		"recycled":   func(c *cliPeerIdentity) { c.created += 10000 },
		"owner":      func(c *cliPeerIdentity) { c.pid++ },
		"executable": func(c *cliPeerIdentity) { c.exe += ".other.exe" },
	} {
		p := core
		mutate(&p)
		if cliServiceProxyOwner(workbench, p, login, login, g) {
			t.Fatal("accepted", name)
		}
	}
}

// Opt-in inspection of already running processes. Does not start applications,
// open network connections, write policy or require an elevated process.
func TestCLIServiceGuardLive(t *testing.T) {
	raw := strings.Fields(os.Getenv("LEE_QA_CLI_SERVICE_LIVE"))
	if len(raw) == 0 {
		t.Skip("read-only live workbench and proxy inspection")
	}
	for i, sample := range raw {
		v := strings.Split(sample, "|")
		if len(v) != 6 || (v[5] != "ok" && v[5] != "reject") {
			t.Fatal("invalid fixture")
		}
		pid, err := strconv.ParseUint(v[0], 10, 32)
		if err != nil {
			t.Fatal("bad peer PID")
		}
		handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
		if err != nil {
			t.Fatal("unable to open workbench")
		}
		peer, err := cliPeerIdentityOf(handle)
		windows.CloseHandle(handle)
		if err != nil || peer.elevated {
			t.Fatal("no ordinary desktop peer")
		}
		digest, _, err := hashFile(peer.exe)
		if err != nil {
			t.Fatal("cannot read active workbench")
		}
		b := cliNetworkBinding{SID: peer.sid, Workbench: peer.exe, Digest: digest}
		proxy, _ := strconv.Atoi(v[1])
		port, _ := strconv.Atoi(v[3])
		proc := trafficInstance{PID: proxy, StartedMS: liveDesktopStartMS(proxy)}
		g := cliGrant{host: v[2], guest: v[4], program: cliCorePath(cliProcessPath(proc)), name: "LeeSandbox-WSL-0123456789abcdef", port: port, process: proc}
		if g.program == "" || !cliWSLBindingsOnly(g) {
			t.Fatal("expected a running WSL listener")
		}
		ok := cliServiceGuard(b, peer, g)
		if ok != (v[5] == "ok") {
			t.Fatalf("listener %d actual %t expected %s", i+1, ok, v[5])
		}
		if ok {
			bad := b
			bad.Digest = strings.Repeat("b", 64)
			wrong := g
			wrong.process.StartedMS++
			stale := peer
			stale.created++
			if cliServiceGuard(bad, peer, g) || cliServiceGuard(b, peer, wrong) || cliServiceGuard(b, stale, g) {
				t.Fatal("accepted a stale identity or a different workbench digest")
			}
		}
		t.Logf("listener %d accepted=%t", i+1, ok)
	}
}
