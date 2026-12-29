package sbx

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeFaultInjectPorts(t *testing.T, svc *Service, id string, browserSocks, clashAPI int) Ports {
	t.Helper()
	ports := Ports{BrowserSocks: browserSocks, ClashAPI: clashAPI, SSH: 22022, Debug: freeTCPPort(t)}
	if err := svc.Paths.savePorts(id, ports); err != nil {
		t.Fatalf("save ports: %v", err)
	}
	return ports
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func acceptAndCloseSOCKS(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestFaultInject0227StrictProxyPortDownFailsAndDoesNotCache(t *testing.T) {
	svc := newFeatureService(t)
	id := "sbx_strict_port_down"
	sb := &Sandbox{ID: id, Name: "严格探针", Status: StatusRunning, Timezone: "Asia/Shanghai", CustomEgressID: "egr_missing"}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	downPort := freeTCPPort(t)
	writeFaultInjectPorts(t, svc, id, downPort, 0)

	svc.invalidateSandboxExit(id)
	info := svc.probeSandboxProxyStrict(context.Background(), sb)
	if info.OK {
		t.Fatalf("port down must fail: %+v", info)
	}
	if info.Source != "sandbox-strict" || info.EgressID != "egr_missing" {
		t.Fatalf("unexpected strict identity: %+v", info)
	}
	if got := info.Error; got == "" || !strings.Contains(got, "path_failed") {
		t.Fatalf("error should contain path_failed, got %q", got)
	}
	if _, ok := svc.cachedExit("sb:" + id); ok {
		t.Fatal("failed strict probe must not write exit cache")
	}
}

func TestFaultInject0227StrictProxyListeningButSOCKSDeadFailsWithoutEgressFallback(t *testing.T) {
	svc := newFeatureService(t)
	id := "sbx_strict_socks_dead"
	egID := "egr_healthy_but_unrelated"
	sb := &Sandbox{ID: id, Name: "严格探针", Status: StatusRunning, Timezone: "Asia/Shanghai", CustomEgressID: egID}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	socksPort, closeServer := acceptAndCloseSOCKS(t)
	defer closeServer()
	writeFaultInjectPorts(t, svc, id, socksPort, 0)

	// The independent egress cache is deliberately healthy. Strict probing must
	// neither read it nor fall back to the egress probe.
	egKey := "eg:" + egID
	svc.storeExit(egKey, ExitIPInfo{OK: true, IP: "203.0.113.7", Source: "egress"})
	svc.storeExit("sb:"+id, ExitIPInfo{OK: true, IP: "198.51.100.9", Source: "sandbox"})

	info := svc.probeSandboxProxyStrict(context.Background(), sb)
	if info.OK {
		t.Fatalf("dead SOCKS handshake must fail: %+v", info)
	}
	if !strings.Contains(info.Error, "path_failed") {
		t.Fatalf("error should contain path_failed: %q", info.Error)
	}
	if info.Source != "sandbox-strict" || info.IP != "" {
		t.Fatalf("strict failure must not carry egress IP: %+v", info)
	}
	if cached, ok := svc.cachedExit("sb:" + id); !ok || cached.IP != "198.51.100.9" {
		t.Fatalf("strict probe must not overwrite existing sandbox cache: ok=%v cached=%+v", ok, cached)
	}
	if cached, ok := svc.cachedExit(egKey); !ok || cached.IP != "203.0.113.7" {
		t.Fatalf("independent egress cache changed: ok=%v cached=%+v", ok, cached)
	}
}

func TestFaultInject0227ApplyLineSwitchStrictFailureRollsBackClashSelection(t *testing.T) {
	svc := newFeatureService(t)
	id := "sbx_strict_apply_switch"
	oldE, err := NewEgress("节点A", "trojan://pass@old.example:443?sni=old.example#节点A")
	if err != nil {
		t.Fatal(err)
	}
	oldE.Name, oldE.EgressLabel = "节点A", "节点A"
	newE, err := NewEgress("节点B", "trojan://pass@new.example:443?sni=new.example#节点B")
	if err != nil {
		t.Fatal(err)
	}
	newE.Name, newE.EgressLabel = "节点B", "节点B"
	for _, e := range []*Egress{oldE, newE} {
		if err := svc.Store.CreateEgress(e); err != nil {
			t.Fatal(err)
		}
	}
	sb := &Sandbox{ID: id, Name: "运行中沙箱", Status: StatusRunning, Timezone: "Asia/Shanghai", CustomEgressID: oldE.ID, EgressLabel: oldE.EgressLabel}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	for _, e := range []*Egress{oldE, newE} {
		if err := svc.Store.addLine(id, e.ID, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Store.SetSetting("proxy_kernel:"+id, KernelClash); err != nil {
		t.Fatal(err)
	}
	socksPort, closeSOCKS := acceptAndCloseSOCKS(t)
	defer closeSOCKS()

	var clashMu sync.Mutex
	selected := oldE.Name
	clashServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			clashMu.Lock()
			selected = body.Name
			clashMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet {
			clashMu.Lock()
			now := selected
			clashMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"now": now})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer clashServer.Close()
	clashPort := clashServer.Listener.Addr().(*net.TCPAddr).Port
	ports := writeFaultInjectPorts(t, svc, id, socksPort, clashPort)
	bindSelectorFixture35(t, svc, sb, ports)

	_, switchErr := svc.applyLineSwitch(context.Background(), sb, newE, LineModeManual, func(string) {})
	if switchErr == nil {
		t.Fatal("strict probe failure must reject line switch")
	}
	if !strings.Contains(switchErr.Error(), "真实代理探测失败") || !strings.Contains(switchErr.Error(), "path_failed") {
		t.Fatalf("unexpected switch error: %v", switchErr)
	}
	cur, err := svc.Store.GetSandbox(id)
	if err != nil {
		t.Fatal(err)
	}
	if cur.CustomEgressID != oldE.ID {
		t.Fatalf("committed selection changed after failed strict probe: %s", cur.CustomEgressID)
	}
	clashMu.Lock()
	after := selected
	clashMu.Unlock()
	if after != oldE.Name {
		t.Fatalf("clash selector was not rolled back: %q", after)
	}
	if _, ok := svc.cachedExit("sb:" + id); ok {
		t.Fatal("failed switch must leave no fresh exit cache")
	}
}

func TestFaultInject0227StrictProbeRespectsDeadline(t *testing.T) {
	// A listener that accepts but never completes the SOCKS handshake must not
	// hang beyond the probe's own bounded timeout.
	svc := newFeatureService(t)
	id := "sbx_strict_timeout"
	sb := &Sandbox{ID: id, Name: "超时探针", Status: StatusRunning, Timezone: "Asia/Shanghai"}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			select {}
		}
	}()
	writeFaultInjectPorts(t, svc, id, ln.Addr().(*net.TCPAddr).Port, 0)
	start := time.Now()
	info := svc.probeSandboxProxyStrict(context.Background(), sb)
	if time.Since(start) > 18*time.Second {
		t.Fatalf("strict probe took too long: %v", time.Since(start))
	}
	if info.OK || !strings.Contains(info.Error, "path_failed") {
		t.Fatalf("expected bounded path_failed, got %+v", info)
	}
}
