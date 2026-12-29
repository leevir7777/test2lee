//go:build windows

package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"golang.org/x/sys/windows"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientSockets15DualStack(t *testing.T) {
	me := os.Getpid()
	owners := map[int]int64{me: processCreationMS(me)}
	for _, host := range []string{"127.0.0.1", "::1"} {
		l, e := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if e != nil {
			t.Fatal(e)
		}
		a, e := net.Dial("tcp", l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		b, e := l.Accept()
		if e != nil {
			t.Fatal(e)
		}
		u, e := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
		if e != nil {
			t.Fatal(e)
		}
		rows, e := clientSockets(owners)
		if e != nil {
			t.Fatal(e)
		}
		client, udp := false, false
		for _, x := range rows {
			if x.pid != me {
				t.Fatal("unrelated process")
			}
			if x.udp && x.local.String() == u.LocalAddr().String() {
				udp = true
			}
			if !x.udp && x.state == tcpConnected && x.local.String() == a.LocalAddr().String() && x.peer.String() == a.RemoteAddr().String() {
				client = true
			}
		}
		a.Close()
		b.Close()
		u.Close()
		l.Close()
		if !client || !udp {
			t.Fatalf("TCP=%t UDP=%t", client, udp)
		}
		t.Logf("loopback IPv%d established TCP peer and UDP binding attributed, PID creation checked", map[bool]int{true: 4, false: 6}[netip.MustParseAddr(host).Is4()])
	}
	if rows, e := clientSockets(map[int]int64{me: owners[me] + 1}); e != nil || len(rows) > 0 {
		t.Fatal("reused PID accepted")
	}
	for _, tab := range []ownerTable{{}, {ipv6: true}, {udp: true}, {ipv6: true, udp: true}} {
		if _, e := tab.parse([]byte{2, 0, 0, 0, 5}, owners); e == nil {
			t.Fatal("short table accepted")
		}
	}
}
func TestClientSockets15Attribution(t *testing.T) {
	var w trafficWindow
	var ev desktopRouteEvidence
	ep := netip.MustParseAddrPort
	rows := []clientSocket{
		{pid: 3, state: 5, local: ep("127.0.0.1:4777"), peer: ep("127.0.0.1:8011")},
		{pid: 2, state: 2, local: ep("127.0.0.1:8130")},
	}
	sources, owner := w.sockets(&ev, rows, 8011, 8130, trafficInstance{PID: 2})
	if !owner || len(sources) != 1 || ev.Expected != 1 {
		t.Fatal("selected port")
	}
	f := desktopFlow{ID: "A", Chains: []string{"chosen", "group"}, Download: 90}
	f.Metadata.Host = "api.anthropic.com"
	f.Metadata.SourceIP = "127.0.0.1"
	f.Metadata.SourcePort = json.RawMessage(`"4777"`)
	mimic := f
	mimic.Metadata.Host = "api.anthropic.com.invalid"
	elsewhere := f
	elsewhere.Metadata.SourceIP = "127.0.0.2"
	w.correlate(&ev, sources, []desktopFlow{mimic, elsewhere}, "chosen")
	if ev.Matches != 0 {
		t.Fatal("client source address or domain not verified")
	}
	w.correlate(&ev, sources, []desktopFlow{f, f}, "chosen")
	f.Download = 103
	w.correlate(&ev, sources, []desktopFlow{f}, "chosen")
	if ev.Received != 103 || ev.Matches != 1 || ev.Vendor != 1 {
		t.Fatal("duplicate connection inflated totals")
	}
	f.Chains = []string{"DIRECT", "chosen"}
	w.correlate(&ev, sources, []desktopFlow{f}, "chosen")
	if !ev.Conflict {
		t.Fatal("wrong leaf")
	}
	rows = append(rows, clientSocket{pid: 3, state: 5, peer: ep("127.0.0.1:4012")}, clientSocket{pid: 3, state: 3, peer: ep("[2001:db8::1]:443")}, clientSocket{pid: 3, udp: true, local: ep("[::]:5080")})
	w.sockets(&ev, rows, 8011, 8130, trafficInstance{PID: 2})
	if ev.OtherLocal != 1 || ev.Outside != 1 || ev.IPv6 != 2 || ev.UDP != 1 {
		t.Fatal("IPv6 or other local route not counted")
	}
}
func TestLiveDesktop15(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 || os.Getenv("LEE_ROUTE_OBSERVE15") != "1" {
		t.Skip("two local desktop sandboxes required")
	}
	if root := os.Getenv("LEE_TEST_RUNTIME_BIN"); root != "" {
		for _, n := range []string{"MIHOMO", "XRAY"} {
			t.Setenv("LEE_SANDBOX_"+n, filepath.Join(root, strings.ToLower(n)+"-windows-amd64.exe"))
		}
	}
	svc, e := OpenWorker()
	if e != nil {
		t.Fatal("open worker")
	}
	defer svc.Close()
	for i, id := range ids {
		sb, e := svc.Store.GetSandbox(id)
		if e != nil {
			t.Fatal("sandbox")
		}
		ports, e := svc.Paths.LookupPorts(sb.ID)
		if e != nil || svc.verifyLaunchRoute(sb, ports) != nil {
			t.Fatal("invalid route")
		}
		lang, _ := browserLanguage(sb.Locale)
		profile := ""
		if os.Getenv("LEE_SIGNED_FRESH15") == "1" {
			inst, e := claudeinject.Locate()
			if e != nil || claudeinject.VerifyOriginal(inst) != nil {
				t.Fatal("install")
			}
			profile = filepath.Join(t.TempDir(), "fresh-managed")
			posix, languages := desktopPOSIXLocale(sb.Locale)
			cmd, e := claudeinject.SignedDesktopCommand(inst, profile, ports.BrowserSocks, lang, claudeinject.DesktopLocaleSettings{TZ: sb.Timezone, Lang: posix, LCAll: posix, Language: languages})
			if e != nil {
				t.Fatal("command")
			}
			cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
			if cmd.Start() != nil {
				t.Fatal("launch")
			}
			defer func() { _ = cmd.Process.Kill(); cmd.Wait(); time.Sleep(1200 * time.Millisecond) }()
		}
		span := 2 * time.Second
		if profile != "" {
			span = 16 * time.Second
		}
		ev := svc.watchDesktopRoute(context.Background(), sb, profile, span)
		t.Logf("box=%d fresh=%v locale=%s running=%v conflict=%v unknown=%v flows=%d %s", i+1, profile != "", ev.Locale, ev.Running, ev.Conflict, ev.Unavailable, ev.Matches, describe15(ev))
		if ev.Samples < 1 || ev.Unavailable || !ev.Running || ev.Conflict || ev.Outside != 0 || ev.OtherLocal != 0 || ev.Locale != lang || (profile != "" && !ev.Verified) {
			t.Errorf("box %d route not verified", i+1)
		}
	}
}
func describe15(ev desktopRouteEvidence) string {
	return fmt.Sprintf("samples=%d processes=%d proxy=%d vendor=%d bytes=%d nonlocal=%d other=%d udp=%d v6=%d verified=%t", ev.Samples, ev.Processes, ev.Expected, ev.Vendor, ev.Received, ev.NonLocal, ev.OtherLoopback, ev.UDP, ev.IPv6, ev.Verified)
}
