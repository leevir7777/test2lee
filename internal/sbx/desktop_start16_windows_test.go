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

func TestLiveDesktopStart16(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	bin := os.Getenv("LEE_TEST_RUNTIME_BIN")
	if os.Getenv("LEE_QA_SIGNED_START16") != "1" || len(ids) != 2 || bin == "" {
		t.Skip("opt-in real local clients in temporary profiles")
	}
	src, e := OpenWorker()
	if e != nil {
		t.Fatal("reader")
	}
	defer src.Close()
	for name, exe := range map[string]string{"XRAY": "xray", "SINGBOX": "sing-box", "MIHOMO": "mihomo"} {
		t.Setenv("LEE_SANDBOX_"+name, filepath.Join(bin, exe+"-windows-amd64.exe"))
	}
	for i, id := range ids {
		reg := []string{"US", "JP"}[i]
		t.Run(reg, func(t *testing.T) {
			original, e := src.Store.GetSandbox(id)
			if e != nil {
				t.Fatal("source")
			}
			selected, e := src.Store.GetEgress(original.CustomEgressID)
			if e != nil || !isVLESSLink(selected.NodeLink) {
				t.Fatal("selected route")
			}
			svc := newV030Service(t)
			if svc.Paths.Local == src.Paths.Local || svc.Paths.Roaming == src.Paths.Roaming {
				t.Fatal("separate profile required")
			}
			n, e := NewEgress("qa-"+reg, selected.NodeLink)
			if e != nil || svc.Store.CreateEgress(n) != nil {
				t.Fatal("temporary route")
			}
			sb := NewSandbox("Profile QA " + reg)
			sb.Locale = original.Locale
			english := os.Getenv("LEE_QA_ENGLISH17") == "1"
			if english {
				sb.Locale = "en_US.UTF-8"
			}
			sb.Timezone = original.Timezone
			sb.CustomEgressID = n.ID
			sb.ProxyConfigJSON = n.ProxyConfigJSON
			sb.Status = StatusRunning
			r34must(t, svc.Store.CreateSandbox(sb))
			r34must(t, svc.Store.addLine(sb.ID, n.ID, 0))
			r34must(t, svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			defer func() {
				if StopProxyAt(svc.Paths.BrowserDir(sb.ID)) != nil {
					t.Error("temporary proxy cleanup")
				}
			}()
			if e := svc.startProxyForKernel(ctx, sb, KernelClash, nil); e != nil {
				t.Fatal("temporary line failed")
			}
			other := &Service{Store: svc.Store, Paths: svc.Paths}
			open := func(s *Service) error { _, err := s.OpenClaudeDesktop(sb.ID, nil); return err }
			// The main program must perform its normal strict launch gate.
			if e := open(svc); e != nil {
				if strings.Contains(e.Error(), "代理检查失败") {
					t.Fatal("initial sandbox proxy preflight failed")
				}
				if strings.Contains(e.Error(), "proxy_unavailable") {
					t.Fatal("launch blocked by proxy status")
				}
				t.Fatal("signed launch failed")
			}
			defer func() {
				if e := svc.StopClaudeDesktop(sb.ID); e != nil {
					t.Error("could not close own profile")
				}
			}()
			sess := svc.activeDesktop(sb.ID)
			if sess == nil || !strings.HasPrefix(sess.Profile, svc.Paths.Local+string(filepath.Separator)) {
				t.Fatal("unknown client")
			}
			pid := sess.PID
			if english {
				t.Logf("%s isolated signed English window PID=%d", reg, pid)
			}
			ev := other.watchDesktopRoute(ctx, sb, "", 8*time.Second)
			t.Logf("%s fresh actual launch locale=%s timezone=%s %s", reg, ev.Locale, ev.StartTimezone, describe15(ev))
			if ev.MainPID != pid || ev.MainStarted <= 0 || ev.Unavailable || ev.Conflict || ev.Outside != 0 || ev.OtherLocal != 0 || ev.SettingsChanged || ev.StartTimezone == "" || ev.StartTimezone != sb.Timezone {
				t.Fatal("owner or launch settings")
			}
			if english {
				if ev.Locale != "en-US" {
					t.Fatalf("wrong locale %q", ev.Locale)
				}
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(26 * time.Second):
				}
				type localeFile struct {
					Locale string `json:"locale"`
				}
				var file localeFile
				data, e := os.ReadFile(filepath.Join(sess.Profile, "config.json"))
				if e != nil || json.Unmarshal(data, &file) != nil || file.Locale != "en-US" {
					t.Fatalf("Desktop did not retain English (locale=%q)", file.Locale)
				}
				t.Log("Desktop retained en-US after page startup")
			}
			if !ev.Verified {
				t.Error("no observed vendor response during window")
			}
			if e := open(other); e != nil {
				t.Fatal("separate caller did not reuse client")
			}
			sb, e = svc.Store.GetSandbox(sb.ID)
			if e != nil {
				t.Fatal("read")
			}
			before := sb.Timezone
			sb.Timezone = "Europe/Paris"
			if before == sb.Timezone {
				sb.Timezone = "America/New_York"
			}
			r34must(t, svc.Store.SaveSandbox(sb))
			if e = open(other); e == nil || !strings.Contains(e.Error(), "时区") {
				t.Fatal("changed timezone accepted")
			}
			if sess2 := svc.activeDesktop(sb.ID); sess2 == nil || sess2.PID != pid {
				t.Fatal("client disturbed")
			}
			sb.Timezone = before
			r34must(t, svc.Store.SaveSandbox(sb))
			if e = open(other); e != nil {
				t.Fatal("original settings not reusable")
			}
			t.Log("separate caller reused same live signed PID, rejected changed timezone without closing it, restored selection reusable")
		})
	}
}
