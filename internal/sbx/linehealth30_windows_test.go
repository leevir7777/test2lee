package sbx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Opt-in. Use an isolated database and a deliberately unavailable reserved
// .invalid address. Only read the selected backup from the approved US sandbox.
func TestLiveLineFailover30(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	bin := os.Getenv("LEE_TEST_RUNTIME_BIN")
	if len(ids) != 2 || bin == "" || os.Getenv("LEE_QA_SWITCH30") != "1" {
		t.Skip("requires a selected backup and bundled engines")
	}
	reader, err := OpenForCompletion()
	if err != nil {
		t.Fatal("state")
	}
	defer reader.Close()
	orig, err := reader.Store.GetSandbox(ids[0])
	if err != nil {
		t.Fatal("source")
	}
	entry, err := reader.Store.GetEgress(orig.CustomEgressID)
	if err != nil || !isVLESSLink(entry.NodeLink) {
		t.Fatal("backup")
	}
	for k, v := range map[string]string{"XRAY": "xray", "MIHOMO": "mihomo", "SINGBOX": "sing-box"} {
		t.Setenv("LEE_SANDBOX_"+k, filepath.Join(bin, v+"-windows-amd64.exe"))
	}
	setR07BrowserHook(t, nil)
	s := newV030Service(t)
	if s.Paths.Roaming == reader.Paths.Roaming || s.Paths.Local == reader.Paths.Local {
		t.Fatal("not isolated")
	}
	a, e := NewEgress("offline", "vless://00000000-0000-4000-8000-000000000001@test.invalid:23456?security=tls&type=tcp")
	r34must(t, e)
	b, e := NewEgress("backup", entry.NodeLink)
	if e != nil {
		t.Fatal("backup config")
	}
	r34must(t, s.Store.CreateEgress(a))
	r34must(t, s.Store.CreateEgress(b))
	sb := NewSandbox("Test switch")
	sb.CustomEgressID = a.ID
	sb.ProxyConfigJSON = a.ProxyConfigJSON
	sb.EgressLabel = a.EgressLabel
	sb.Status = StatusRunning
	r34must(t, s.Store.CreateSandbox(sb))
	r34must(t, s.Store.addLine(sb.ID, a.ID, 0))
	r34must(t, s.Store.addLine(sb.ID, b.ID, 1))
	r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
	r34must(t, s.Store.SetSetting(lineModeKey(sb.ID), LineModeManual))
	defer func() { r34must(t, StopProxyAt(s.Paths.BrowserDir(sb.ID))) }()
	ctx, cancel := context.WithTimeout(t.Context(), 185*time.Second)
	defer cancel()
	if e = s.startProxyForKernel(ctx, sb, KernelClash, nil); e != nil {
		t.Fatal("temporary proxy")
	}
	p, e := s.Paths.LookupPorts(sb.ID)
	r34must(t, e)
	for i := 1; i <= 4; i++ {
		if i == 3 {
			_, e = s.SetLineMode(sb.ID, LineModeAuto)
			r34must(t, e)
		}
		s.lineHealthTick(ctx)
		cur, e := s.Store.GetSandbox(sb.ID)
		r34must(t, e)
		bad, good := s.LineHealthOf(a.ID), s.LineHealthOf(b.ID)
		t.Logf("round=%d failures=%d backup_ok=%t selected_backup=%t notices=%d", i, bad.ConsecutiveFailures, good.OK, cur.CustomEgressID == b.ID, len(s.Notices(5)))
		if bad.OK || !good.OK || good.IP == "" || bad.ConsecutiveFailures < i || s.verifyLaunchRoute(cur, p) != nil {
			t.Fatal("unexpected health or selector")
		}
		if i < 4 {
			if cur.CustomEgressID != a.ID {
				t.Fatal("manual selection changed")
			}
			continue
		}
		if cur.CustomEgressID != b.ID {
			t.Fatal("automatic selection missing")
		}
		r := s.probeSandboxProxyStrict(ctx, cur)
		if !r.OK || r.IP != good.IP {
			t.Fatal("actual backup mismatch")
		}
		mode, e := s.Store.lineMode(sb.ID)
		if e != nil || mode != LineModeAuto || len(s.Notices(5)) != 2 {
			t.Fatal("mode or notices")
		}
		t.Log("isolated manual retention, automatic selection and verified managed US exit agree")
	}
	if src, e := reader.Store.GetSandbox(ids[0]); e != nil || src.CustomEgressID != orig.CustomEgressID {
		t.Fatal("source changed")
	}
}
