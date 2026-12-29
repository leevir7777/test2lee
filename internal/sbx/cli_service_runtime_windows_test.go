package sbx

import (
	"context"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func TestCLIServiceClientACL(t *testing.T) {
	self, err := cliPeerIdentityOf(windows.CurrentProcess())
	if err != nil {
		t.Fatal(err)
	}
	b := cliNetworkBinding{SID: self.sid, Workbench: "C:\\LeeSandbox.exe", Digest: strings.Repeat("b", 64)}
	sd, e := windows.SecurityDescriptorFromString(cliServicePipeACL(b))
	if e != nil {
		t.Fatal(e)
	}
	name := "\\\\.\\pipe\\LeeSandbox.ACL." + randomHex(16)
	p, _ := windows.UTF16PtrFromString(name)
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	h, e := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 1024, 1024, 0, sa)
	if e != nil {
		t.Fatal(e)
	}
	defer windows.CloseHandle(h)
	if elevated := isElevated(); !elevated {
		extra, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			windows.CloseHandle(extra)
			t.Fatal("generic write allowed")
		}
		if err != windows.ERROR_ACCESS_DENIED {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, e := winio.DialPipeAccessImpLevel(ctx, name, cliPipeData, winio.PipeImpLevelAnonymous)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if pid, e := cliInspectorEndpoint(client, false); e != nil || pid != self.pid {
		t.Fatal(e)
	}
}

func TestCLIServiceController(t *testing.T) {
	self, err := cliPeerIdentityOf(windows.CurrentProcess())
	if err != nil {
		t.Fatal(err)
	}
	h := cliNetworkHandler{binding: cliNetworkBinding{SID: self.sid, Workbench: "C:\\LeeSandbox.exe", Digest: strings.Repeat("e", 64)}}
	for _, stop := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		name := "\\\\.\\pipe\\LeeSandbox.Controller." + randomHex(16)
		requests, changes, done := make(chan svc.ChangeRequest, 2), make(chan svc.Status, 6), make(chan bool, 1)
		go func() {
			bad, exit := h.serve(requests, changes, func(path string, b cliNetworkBinding) (net.Listener, error) {
				if path != cliNetworkPipe || b != h.binding {
					return nil, errNetworkBinding
				}
				return winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;" + self.sid + ")"})
			})
			done <- !bad && exit == 0
		}()
		state := func(want svc.State) {
			select {
			case got := <-changes:
				if got.State != want {
					t.Fatalf("%d vs %d", got.State, want)
				}
			case <-time.After(4 * time.Second):
				t.Fatalf("state %d not reached", want)
			}
		}
		state(svc.StartPending)
		state(svc.Running)
		requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
		state(svc.Running)
		requests <- svc.ChangeRequest{Cmd: stop}
		state(svc.StopPending)
		select {
		case ok := <-done:
			if !ok {
				t.Fatal("controller error")
			}
		case <-time.After(4 * time.Second):
			t.Fatal("blocked on accept")
		}
	}
}

func TestCLIServiceRestrictedAPI(t *testing.T) {
	for _, action := range []string{cliNetworkInstallArg, cliNetworkRemoveArg, cliNetworkServiceArg} {
		if handled, e := DispatchCLINetworkService([]string{"app", action, "bad"}); !handled || e == nil {
			t.Fatal(action)
		}
	}
	for _, tc := range []struct {
		state           string
		install, remove bool
	}{
		{"absent", true, false}, {"ready", false, true}, {"stale", true, true}, {"other", false, false}, {"unavailable", false, false},
	} {
		st := cliServiceStatus{Supported: true, State: tc.state}
		if cliServiceRequestAllowed(st, "install") != tc.install || cliServiceRequestAllowed(st, "remove") != tc.remove || cliServiceRequestAllowed(st, "run") {
			t.Fatal(tc)
		}
	}
	s := &Server{backend: &Service{}, port: 30305, token: "test", desktop: &desktopGate{}}
	for _, tc := range []struct {
		origin, suffix, body string
		denied               bool
	}{
		{"", "", "{}", false}, {"http://localhost:30305", "", "{}", false},
		{s.URL(), "?extra=1", "{}", false}, {s.URL(), "", "{ \"exe\": \"path\" }", false},
		{s.URL(), "?", "{}", false}, {s.URL(), "", "{}", true},
	} {
		r := httptest.NewRequest("POST", s.URL()+"/api/cli-service/install"+tc.suffix, strings.NewReader(tc.body))
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		if tc.denied {
			s.desktop = nil
		}
		s.cliServiceAPI(w, r)
		if (!tc.denied && w.Code != 400) || (tc.denied && w.Code != 403) {
			t.Fatal(w.Code)
		}
	}
}

func TestCLIServiceReadyAndScope(t *testing.T) {
	for decision, review := range map[string]bool{
		"block": true, "profiles-unreadable": true, "inventory:blocks:read": true,
		"inventory:Address:missing": true, "inventory:Application:multiple": false,
		"inventory:Application:identity": false, "off": false, "policy": false, "exists": false, "": false,
	} {
		if cliServiceReviewable(decision) != review {
			t.Fatal(decision)
		}
	}
	b := cliNetworkBinding{"S-1-5-21-1-2-3-1001", "D:\\测试目录\\LeeSandbox.exe", strings.Repeat("b", 64)}
	if cliBindingStatus(b, b, true).State != "ready" || cliBindingStatus(b, b, false).State != "stale" {
		t.Fatal("readiness")
	}
	changed := b
	changed.Digest = strings.Repeat("a", 64)
	if cliBindingStatus(b, changed, true).State != "stale" {
		t.Fatal("upgrade")
	}
	changed.Workbench = "C:\\LeeSandbox.exe"
	if cliBindingStatus(b, changed, true).State != "other" {
		t.Fatal("other install")
	}
	changed = b
	changed.SID = "S-1-12-1-6-7-8-9"
	if cliBindingStatus(b, changed, true).State != "other" {
		t.Fatal("different logon")
	}
	changed.SID = "S-1-5-18"
	if changed.valid() {
		t.Fatal("system")
	}
	for decision, profile := range map[string]string{"eligible": "public", "eligible:public": "public", "eligible:private": "private", "eligible:domain": "", "policy": "", "denied": "", "profiles-unreadable": "", "inventory:blocks:denied": "", "off": "", "": ""} {
		g := fixtureGrant67()
		g.profiles = "domain,private,public"
		got, _ := cliEvaluatePolicy(g, cliServicePolicy(decision))
		if profile == "" && got != nil || profile != "" && (got == nil || got.profiles != profile || !cliServiceScope(*got)) {
			t.Fatal(decision, profile, got)
		}
	}
	g := fixtureGrant67()
	g.name = "LeeSandbox-WSL-0123456789abcdef"
	g.process = trafficInstance{PID: os.Getpid() + 1, StartedMS: 1234}
	c := &cliCheck{grant: &g, proof: cliProof{source: "stable", host: g.host, port: g.port}}
	c.route.Proxy.Process = g.process
	c.proof.route.live = c.route
	c.result = ClaudeNetworkProbe{State: "guest_proxy_unreachable", OpenFirewall: true, ErrorClass: ErrClassTimeout}
	if !cliAutomaticCandidate(c) {
		t.Fatal("lost candidate")
	}
	for name, mutate := range map[string]func(*cliCheck){
		"port":        func(v *cliCheck) { v.proof.port++ },
		"host":        func(v *cliCheck) { v.proof.host = "127.0.0.1" },
		"timeout":     func(v *cliCheck) { v.result.ErrorClass = ErrClassUnavailable },
		"unverified":  func(v *cliCheck) { v.proof.source = "" },
		"process":     func(v *cliCheck) { v.route.Proxy.Process.PID++ },
		"no-grant":    func(v *cliCheck) { v.grant = nil },
		"no-firewall": func(v *cliCheck) { v.result.OpenFirewall = false },
		"upstream":    func(v *cliCheck) { v.result.State = "upstream_unreachable" },
	} {
		v := *c
		mutate(&v)
		if cliAutomaticCandidate(&v) {
			t.Fatal(name)
		}
	}
}

// Exercise the real local named-pipe protocol, including anonymous client
// access and kernel PID checks. Only the firewall store is simulated.
func TestCLIServicePipeTransaction(t *testing.T) {
	self, e := cliPeerIdentityOf(windows.CurrentProcess())
	if e != nil {
		t.Fatal(e)
	}
	const createInstance = 0x4
	if cliPipeData&createInstance != 0 || cliPipeData != 0x100083 {
		t.Fatal("pipe access")
	}
	for _, pass := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		name := "\\\\.\\pipe\\LeeSandbox.Test." + randomHex(16)
		// The test process, unlike the real server, isn't LocalSystem. Give only
		// its logon the server side rights needed to create the test instances.
		ln, e := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;" + self.sid + ")"})
		if e != nil {
			t.Fatal(e)
		}
		defer ln.Close()
		done := make(chan error, 1)
		g := fixtureGrant67()
		g.name = "LeeSandbox-WSL-0123456789abcdef"
		g.process = trafficInstance{PID: os.Getpid() + 1, StartedMS: 123}
		g.inspect = true
		view := cliWallView{known: true}
		var writes []bool
		ops := cliNetworkOps(func(v cliGrant) bool { return !v.inspect && v.process == g.process && v.name == g.name })
		ops.policy = func(context.Context, cliGrant) string { return cliServicePolicy("eligible") }
		ops.read = func(context.Context, cliGrant) cliWallView { return view }
		ops.apply = func(r cliGrant, remove bool) error {
			if !cliServiceScope(r) || r.profiles != "public" || r.port != g.port || r.guest != g.guest || r.program != g.program {
				return errNetworkBinding
			}
			writes = append(writes, remove)
			if remove {
				view = cliWallView{known: true}
			} else {
				view = cliWallView{known: true, id: "test", enforced: true}
			}
			return nil
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			if pid, e := cliInspectorEndpoint(c, true); e != nil || pid != self.pid {
				done <- errNetworkBinding
				return
			}
			done <- cliServeInspection(ctx, c, ops)
		}()
		c, e := winio.DialPipeAccessImpLevel(ctx, name, cliPipeData, winio.PipeImpLevelAnonymous)
		if e != nil {
			t.Fatal(e)
		}
		if pid, e := cliInspectorEndpoint(c, false); e != nil || pid != self.pid {
			t.Fatal("server PID", e)
		}
		var steps []bool
		e = cliInspectClient(ctx, c, g, func(after bool) bool { steps = append(steps, after); return !after || pass })
		c.Close()
		serverErr := <-done
		if (e == nil) != pass || (serverErr == nil) != pass || len(steps) != 2 || steps[0] || !steps[1] ||
			len(writes) == 0 || writes[0] || pass && len(writes) != 1 || !pass && (len(writes) != 2 || !writes[1]) || view.enforced != pass {
			t.Fatalf("pass=%v steps=%v writes=%v client=%v server=%v", pass, steps, writes, e, serverErr)
		}
	}
}
