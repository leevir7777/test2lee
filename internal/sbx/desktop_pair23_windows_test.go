package sbx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

// Two normal OpenClaudeDesktop calls under one temporary service. Neither
// profile can inherit a daily client's cookies or a previous connection.
func TestLiveDesktopPair23(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	bin := os.Getenv("LEE_TEST_RUNTIME_BIN")
	if os.Getenv("LEE_QA_SIGNED_PAIR23") != "1" || len(ids) != 2 || ids[0] == ids[1] || bin == "" {
		t.Skip("explicitly opt into two signed English test clients")
	}
	reader, err := OpenForCompletion()
	if err != nil {
		t.Fatal("sandbox reader")
	}
	defer reader.Close()
	// The package's offline kernel tests install a synthetic positive in init.
	// Live launches must perform the production SOCKS/TLS check.
	setR07BrowserHook(t, nil)
	if root := os.Getenv("LEE_QA_SIGNED_ROOT28"); root != "" {
		if !filepath.IsAbs(root) || filepath.Clean(root) == reader.Paths.Local {
			t.Fatal("separate package root required")
		}
		t.Setenv("LEE_SANDBOX_LOCAL", root)
		install, e := claudeinject.Locate()
		if e != nil || !install.SignedOnly() || !strings.HasPrefix(install.Exe, filepath.Join(root, "official-clients")+string(filepath.Separator)) {
			t.Fatal("original client not selected")
		}
		t.Logf("official isolated signed-only version=%s, real SOCKS/TLS preflight enabled", install.Version)
	}
	for k, v := range map[string]string{"XRAY": "xray", "SINGBOX": "sing-box", "MIHOMO": "mihomo"} {
		t.Setenv("LEE_SANDBOX_"+k, filepath.Join(bin, v+"-windows-amd64.exe"))
	}
	s := newV030Service(t)
	if s.Paths.Local == reader.Paths.Local || s.Paths.Roaming == reader.Paths.Roaming {
		t.Fatal("isolated test profile required")
	}
	var boxes [2]*Sandbox
	var ports [2]Ports
	var processes [2]int
	var profiles [2]string
	var selected [2]string
	regions := []string{"US", "JP"}
	ctx, cancel := context.WithTimeout(t.Context(), 160*time.Second)
	defer cancel()
	for i, id := range ids {
		orig, e := reader.Store.GetSandbox(id)
		if e != nil || orig.CustomEgressID == "" {
			t.Fatal("no selection")
		}
		entry, e := reader.Store.GetEgress(orig.CustomEgressID)
		if e != nil || !isVLESSLink(entry.NodeLink) {
			t.Fatal("selected line")
		}
		selected[i] = entry.NodeLink
		node, e := NewEgress("qa-"+regions[i], entry.NodeLink)
		if e != nil || s.Store.CreateEgress(node) != nil {
			t.Fatal("temporary line")
		}
		sb := NewSandbox("Pair " + regions[i])
		sb.Status = StatusRunning
		sb.Locale = "en_US.UTF-8"
		sb.Timezone = orig.Timezone
		sb.CustomEgressID = node.ID
		sb.ProxyConfigJSON = node.ProxyConfigJSON
		r34must(t, s.Store.CreateSandbox(sb))
		r34must(t, s.Store.addLine(sb.ID, node.ID, 0))
		r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
		defer func() {
			if StopProxyAt(s.Paths.BrowserDir(sb.ID)) != nil {
				t.Error("temporary proxy did not close")
			}
		}()
		if s.startProxyForKernel(ctx, sb, KernelClash, nil) != nil {
			t.Fatal("sandbox proxy unavailable")
		}
		boxes[i] = sb
		ports[i], e = s.Paths.LookupPorts(sb.ID)
		if e != nil || s.verifyLaunchRoute(sb, ports[i]) != nil {
			t.Fatal("unverified temporary line")
		}
	}
	if selected[0] == selected[1] || ports[0].BrowserSocks == ports[1].BrowserSocks || ports[0].ClashAPI == ports[1].ClashAPI {
		t.Fatal("routes not independent")
	}
	type result struct {
		i  int
		ev desktopRouteEvidence
	}
	results := make(chan result, 2)
	observe, stop := context.WithCancel(ctx)
	var observers sync.WaitGroup
	var started []*Sandbox
	defer func() {
		stop()
		observers.Wait()
		for _, sb := range started {
			if s.StopClaudeDesktop(sb.ID) != nil {
				t.Error("could not close own profile")
			}
		}
	}()
	for i, sb := range boxes {
		if _, e := s.OpenClaudeDesktop(sb.ID, nil); e != nil {
			stop()
			t.Fatalf("%s signed launch did not pass preflight", regions[i])
		}
		started = append(started, sb)
		sess := s.activeDesktop(sb.ID)
		if sess == nil || !strings.HasPrefix(sess.Profile, s.Paths.Local+string(filepath.Separator)) {
			t.Fatal("unexpected profile")
		}
		processes[i], profiles[i] = sess.PID, sess.Profile
		t.Logf("%s isolated signed window started", regions[i])
		span := 32 * time.Second
		if i == 0 {
			span = 53 * time.Second
		}
		if os.Getenv("LEE_QA_EXTENDED_PAIR27") == "1" {
			span += 32 * time.Second
		}
		observers.Add(1)
		go func(i int, sb *Sandbox, span time.Duration) {
			defer observers.Done()
			results <- result{i, s.watchDesktopRoute(observe, sb, "", span)}
		}(i, sb, span)
		if i == 0 {
			time.Sleep(8 * time.Second)
		}
	}
	if profiles[0] == profiles[1] || processes[0] <= 0 || processes[1] <= 0 || processes[0] == processes[1] {
		t.Fatal("shared client state")
	}
	for i := 0; i < 2; i++ {
		item := <-results
		ev, j := item.ev, item.i
		t.Logf("%s simultaneous client locale=%s timezone=%s profile_language=%s %s", regions[j], ev.Locale, ev.StartTimezone, ev.LocaleState, describe15(ev))
		if !ev.Verified || ev.LocaleState != "matched" || ev.Samples < 10 || ev.MainPID != processes[j] || ev.Unavailable || ev.Conflict || ev.SettingsChanged || ev.Outside != 0 || ev.OtherLocal != 0 || ev.Locale != "en-US" || ev.StartTimezone != boxes[j].Timezone {
			t.Errorf("%s independent route evidence incomplete", regions[j])
		}
	}
	for i, sb := range boxes {
		if !processAlive(processes[i]) || s.verifyLaunchRoute(sb, ports[i]) != nil {
			t.Fatal("client or proxy lost during overlap")
		}
	}
	t.Log("distinct live client PIDs, profiles, listeners and selected lines maintained simultaneously")
}
