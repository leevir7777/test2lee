//go:build windows

package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Opt-in. Only an isolated disposable app, separate sandbox, proxy,
// and Chromium profile are used. No page of another browser is inspected.
func TestLiveGuard40(t *testing.T) {
	if os.Getenv("LEE_TEST_LIVE_GUARD40") != "1" {
		t.Skip("opt-in independent browser verification")
	}
	root := os.Getenv("LEE_TEST_RUNTIME_BIN")
	source, err := OpenWorker()
	if err != nil {
		t.Fatal("read source")
	}
	defer source.Close()
	region, zone, sourceID := "US", "America/New_York", os.Getenv("LEE_TEST_US40")
	if jp := os.Getenv("LEE_TEST_JP41"); jp != "" {
		region, zone, sourceID = "JP", "Asia/Tokyo", jp
	}
	base, err := source.Store.GetSandbox(sourceID)
	if err != nil || base.Status != StatusRunning {
		t.Fatal("source sandbox")
	}
	current, err := source.Store.GetEgress(base.CustomEgressID)
	if err != nil || !isVLESSLink(current.NodeLink) {
		t.Fatal("missing route")
	}
	for name, exe := range map[string]string{"XRAY": "xray", "MIHOMO": "mihomo"} {
		t.Setenv("LEE_SANDBOX_"+name, filepath.Join(root, exe+"-windows-amd64.exe"))
	}
	s := newV030Service(t)
	if s.Paths.Local == source.Paths.Local || s.Paths.Roaming == source.Paths.Roaming {
		t.Fatal("not isolated")
	}
	sb := NewSandbox("Lee Browser QA")
	sb.Locale = "en_US.UTF-8"
	sb.Timezone = zone
	node, e := NewEgress("temporary", current.NodeLink)
	if e != nil || s.Store.CreateEgress(node) != nil {
		t.Fatal("temporary node")
	}
	sb.Status = StatusRunning
	sb.CustomEgressID = node.ID
	sb.ProxyConfigJSON = node.ProxyConfigJSON
	r34must(t, s.Store.CreateSandbox(sb))
	r34must(t, s.Store.addLine(sb.ID, node.ID, 0))
	r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
	dir := s.Paths.BrowserDir(sb.ID)
	defer func() {
		if StopProxyAt(dir) != nil {
			t.Error("temporary proxy cleanup")
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	if s.startProxyForKernel(ctx, sb, KernelClash, nil) != nil {
		t.Fatal("temporary proxy startup")
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	r34must(t, err)
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || browserBinary(engine.Exe) == "" {
		t.Fatal("missing Lee browser")
	}
	route, ok := s.liveRoute(ctx, sb)
	if !ok || s.verifyLaunchRoute(sb, ports) != nil {
		t.Fatal("temporary route verification")
	}
	key := s.liveGeoKey(ctx, sb, route)
	if key == (liveGeoKey{}) {
		t.Fatal("missing live binding")
	}
	args, err := writeFingerprintWithGuard(s.Paths, sb, ports, engine, node, func(g guardRefresh) { r34must(t, g.deferBaseline(key)) }, KernelClash)
	r34must(t, err)
	if s.resumeGuard(ctx, sb) == nil {
		t.Fatal("missing pending baseline")
	}
	args = append(args[:len(args)-len(LaunchURLs)], "about:blank")
	br, err := LaunchBrowser(ctx, engine, args, ports, dir)
	if err != nil {
		t.Fatal("launch failed", shortErr(err))
	}
	defer func() { br.Stop(); time.Sleep(500 * time.Millisecond) }()
	pid := br.cmd.Process.Pid
	if debugPortOwnerPID(ports.Debug) != pid {
		t.Fatal("fixture owner")
	}
	ws, err := browserWSURL(ports.Debug)
	r34must(t, err)
	cl, err := dialTZCDP(ws, "", "", "")
	r34must(t, err)
	defer cl.close()
	var manifest struct {
		Background struct {
			Worker string `json:"service_worker"`
		}
	}
	raw, err := os.ReadFile(filepath.Join(guardExtensionDir(dir), "manifest.json"))
	if err != nil || json.Unmarshal(raw, &manifest) != nil || !strings.HasPrefix(manifest.Background.Worker, "lee-worker-") {
		t.Fatal("guard manifest")
	}
	popup := ""
	for end := time.Now().Add(6 * time.Second); popup == "" && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		var list struct{ TargetInfos []struct{ Type, URL string } }
		r34must(t, json.Unmarshal(cl.send("Target.getTargets", nil), &list))
		for _, p := range list.TargetInfos {
			if p.Type == "service_worker" && strings.HasPrefix(p.URL, "chrome-extension://") && strings.HasSuffix(p.URL, "/"+manifest.Background.Worker) {
				popup = strings.TrimSuffix(p.URL, manifest.Background.Worker) + "popup.html"
			}
		}
	}
	if popup == "" {
		t.Fatal("guard worker missing")
	}
	if cl.send("Target.createTarget", map[string]any{"url": popup}) == nil {
		t.Fatal("test popup")
	}
	client := &http.Client{Transport: &http.Transport{}, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	b := tempLeeBrowser{addr: fmt.Sprintf("127.0.0.1:%d", ports.Debug), client: client}
	read := func(want string) {
		t.Helper()
		var got string
		for end := time.Now().Add(47 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			var tabs []tempLeePage
			b.call(t, http.MethodGet, "list", &tabs)
			for _, tab := range tabs {
				if tab.URL == popup {
					b.readPage(t, popup, `(()=>{const btn=document.getElementById('recheck-btn'),dot=document.getElementById('status-dot'),label=document.getElementById('status-text'),ip=document.getElementById('ip-value');if(!btn||btn.disabled)return "checking";if(dot.className==="dot ok"&&!ip.hidden&&ip.textContent)return "match";if(label.textContent==="沙箱出口待核实"&&!ip.hidden)return "pending";return dot.className==="dot bad"?"refused":"unknown"})()`, &got)
				}
			}
			if got == want {
				return
			}
		}
		t.Fatalf("popup expected=%s observed=%s", want, got)
	}
	read("pending")
	t.Log(region, "temporary Lee guard popup verified pending host baseline, no green indication")
	info := s.probeSandboxProxyDiagnostic(ctx, sb)
	if !info.OK {
		t.Fatal("host check", info.ErrorClass)
	}
	marker := guard24Read(t, dir)
	if len(marker.IPs) != 1 || marker.IPs[0] != info.IP || marker.PendingRoute != "" || s.resumeGuard(ctx, sb) != nil {
		t.Fatal("verified baseline was not recovered exactly once")
	}
	var clicked bool
	b.readPage(t, popup, `(document.getElementById("recheck-btn").click(),true)`, &clicked)
	if !clicked {
		t.Fatal("popup retry")
	}
	read("match")
	t.Log(region, "actual guard popup went from pending to matched with fresh sandbox SOCKS baseline and independent Chrome reading, same browser")
	if os.Getenv("LEE_TEST_SHOW40") == "1" {
		// Keep the currently open popup intact. After invalidation the
		// periodic worker alone must clear the matching status.
		g, e := beginGuardRefresh(s.Paths, sb, ports.BrowserSocks)
		r34must(t, e)
		r34must(t, g.deferBaseline(key))
		read("pending")
		t.Log("Open popup returned to pending on its own after baseline invalidation, without another click")
	}
}
