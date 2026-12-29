//go:build windows

package sbx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagedSingboxRoute12(t *testing.T) {
	root := os.Getenv("LEE_TEST_RUNTIME_BIN")
	if root == "" {
		t.Skip("requires local runtime assets")
	}
	for name, exe := range map[string]string{"XRAY": "xray", "SINGBOX": "sing-box", "MIHOMO": "mihomo"} {
		t.Setenv("LEE_SANDBOX_"+name, filepath.Join(root, exe+"-windows-amd64.exe"))
	}
	s := newV030Service(t)
	sb := NewSandbox("isolated switches")
	e, err := NewEgress("testing", "vless://00000000-0000-4000-8000-000000000001@test.invalid:23456?security=tls&type=tcp")
	r34must(t, err)
	r34must(t, s.Store.CreateEgress(e))
	sb.CustomEgressID = e.ID
	sb.Status = StatusRunning
	r34must(t, s.Store.CreateSandbox(sb))
	r34must(t, s.Store.addLine(sb.ID, e.ID, 0))
	r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox))
	dir := s.Paths.BrowserDir(sb.ID)
	defer func() { r34must(t, StopProxyAt(dir)) }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r34must(t, s.startProxyForKernel(ctx, sb, KernelSingbox, nil))
	p, err := s.Paths.LookupPorts(sb.ID)
	r34must(t, err)
	if _, ok := proxyVersion(p, ""); ok {
		t.Error("anonymous controller read accepted")
	}
	if _, ok := proxyVersion(p, "deliberately-wrong"); ok {
		t.Error("incorrect controller credential accepted")
	}
	if v, ok := proxyVersion(p, clashSecret(sb)); !ok || !isSingboxVersion(v) {
		t.Fatal("owned controller unavailable")
	}
	if err := s.verifySingboxCandidateBeforeCommit(sb, e); err != nil {
		t.Errorf("VLESS candidate rejected: %v", err)
	}
	if err := s.verifyLaunchRoute(sb, p); err != nil {
		t.Errorf("valid launch rejected: %v", err)
	}
	wrongPort := p
	wrongPort.ClashAPI, err = FreePort()
	r34must(t, err)
	if s.proxyIdentityMatches(wrongPort, sb, KernelSingbox) {
		t.Error("control port outside owned set accepted")
	}
	cfg := filepath.Join(dir, "host-singbox.json")
	data, err := os.ReadFile(cfg)
	r34must(t, err)
	for _, change := range []string{"other-port", "direct", "alternate-host", "no-secret", "duplicate"} {
		var v map[string]any
		r34must(t, json.Unmarshal(data, &v))
		obs := v["outbounds"].([]any)
		first := obs[0].(map[string]any)
		switch change {
		case "other-port":
			first["server_port"] = p.BrowserSocks
		case "alternate-host":
			first["server"] = "localhost.invalid"
		case "direct":
			v["route"].(map[string]any)["final"] = "direct"
		case "no-secret":
			delete(v["experimental"].(map[string]any)["clash_api"].(map[string]any), "secret")
		case "duplicate":
			v["outbounds"] = append(obs, first)
		}
		replaced, err := json.Marshal(v)
		r34must(t, err)
		r34must(t, os.WriteFile(cfg, replaced, 0600))
		if err := s.verifyLaunchRoute(sb, p); err == nil {
			t.Errorf("%s launch accepted", change)
		}
		if err := s.verifySingboxCandidateBeforeCommit(sb, e); err == nil {
			t.Errorf("%s candidate accepted", change)
		}
		r34must(t, os.WriteFile(cfg, data, 0600))
	}
	if err := s.verifyLaunchRoute(sb, p); err != nil {
		t.Error("restored valid configuration did not recover")
	}
	t.Log("sing-box control, selected VLESS relay, instance ownership, five stale configuration checks and recovery")
}

func TestManagedClashRoute12(t *testing.T) {
	root := os.Getenv("LEE_TEST_RUNTIME_BIN")
	if root == "" {
		t.Skip("requires local runtime assets")
	}
	for name, exe := range map[string]string{"XRAY": "xray", "MIHOMO": "mihomo"} {
		t.Setenv("LEE_SANDBOX_"+name, filepath.Join(root, exe+"-windows-amd64.exe"))
	}
	s := newV030Service(t)
	sb := NewSandbox("clash binding")
	sb.Status = StatusRunning
	a, e := NewEgress("same", "vless://00000000-0000-4000-8000-000000000001@test.invalid:23456?security=tls&type=tcp")
	r34must(t, e)
	b, e := NewEgress("same", "vless://00000000-0000-4000-8000-000000000001@test.invalid:23457?security=tls&type=tcp")
	r34must(t, e)
	r34must(t, s.Store.CreateEgress(a))
	r34must(t, s.Store.CreateEgress(b))
	sb.CustomEgressID = a.ID
	r34must(t, s.Store.CreateSandbox(sb))
	r34must(t, s.Store.addLine(sb.ID, a.ID, 0))
	r34must(t, s.Store.addLine(sb.ID, b.ID, 1))
	r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
	dir := s.Paths.BrowserDir(sb.ID)
	defer func() { r34must(t, StopProxyAt(dir)) }()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	r34must(t, s.startProxyForKernel(ctx, sb, KernelClash, nil))
	p, e := s.Paths.LookupPorts(sb.ID)
	r34must(t, e)
	r34must(t, s.verifyLaunchRoute(sb, p))
	if _, _, ok := readClashTotals(p.ClashAPI, ""); ok {
		t.Error("anonymous traffic totals accepted")
	}
	if _, _, ok := readClashTotals(p.ClashAPI, clashSecret(sb)); !ok {
		t.Error("owned traffic totals missing")
	}
	r34must(t, ClashSelect(p, clashSecret(sb), s.clashNameOf(sb, b.ID)))
	if s.verifyLaunchRoute(sb, p) == nil {
		t.Fatal("stale selection passed")
	}
	sb.CustomEgressID = b.ID
	r34must(t, s.verifyLaunchRoute(sb, p))
	f := filepath.Join(dir, "host-xray-2.json")
	orig, e := os.ReadFile(f)
	r34must(t, e)
	other, e := os.ReadFile(filepath.Join(dir, "host-xray-1.json"))
	r34must(t, e)
	r34must(t, os.WriteFile(f, other, 0600))
	if s.verifyLaunchRoute(sb, p) == nil {
		t.Fatal("substituted relay passed")
	}
	r34must(t, os.WriteFile(f, orig, 0600))
	r34must(t, s.verifyLaunchRoute(sb, p))
	pid := clashPIDPath(dir)
	rec, e := readProxyPIDRecord(pid)
	r34must(t, e)
	if rec.ConfigSHA256 == "" {
		t.Fatal("missing startup digest")
	}
	main, e := os.ReadFile(rec.ConfigPath)
	r34must(t, e)
	r34must(t, os.WriteFile(rec.ConfigPath, append(main, '\n'), 0600))
	if s.verifyLaunchRoute(sb, p) == nil {
		t.Fatal("changed control configuration passed")
	}
	r34must(t, os.WriteFile(rec.ConfigPath, main, 0600))
	r34must(t, s.verifyLaunchRoute(sb, p))
	t.Log("Mihomo duplicate names, authenticated totals, selector switch, stale route and swapped sidecar rejection, restore OK")
}

func TestCurrentControllerPair12(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 {
		t.Skip("requires two selected local instances")
	}
	if root := os.Getenv("LEE_TEST_RUNTIME_BIN"); root != "" {
		t.Setenv("LEE_SANDBOX_MIHOMO", filepath.Join(root, "mihomo-windows-amd64.exe"))
		t.Setenv("LEE_SANDBOX_SINGBOX", filepath.Join(root, "sing-box-windows-amd64.exe"))
	}
	s, e := OpenWorker()
	if e != nil {
		t.Fatal("read state")
	}
	defer s.Close()
	for i, id := range ids {
		sb, e := s.Store.GetSandbox(id)
		if e != nil {
			t.Fatal("sandbox")
		}
		p, e := s.Paths.LookupPorts(sb.ID)
		r34must(t, e)
		if err := s.verifyLaunchRoute(sb, p); err != nil {
			t.Error("route mismatch", i, err)
			continue
		}
		if _, _, ok := readClashTotals(p.ClashAPI, clashSecret(sb)); !ok {
			t.Fatal("no authenticated totals")
		}
		t.Logf("live %d owner, controller, relay and selected route confirmed", i+1)
	}
}
