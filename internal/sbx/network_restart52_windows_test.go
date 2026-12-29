//go:build windows

package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLiveSwitchInterrupt52 is opt-in. It copies two eligible links in
// memory and never starts WSL or operates a real sandbox runtime. The only
// interrupted process is the selected CLI child with our private test DB.
func TestLiveSwitchInterrupt52(t *testing.T) {
	root := os.Getenv("LEE_TEST_RUNTIME_BIN")
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	exe := os.Getenv("LEE_QA_CLI52")
	if os.Getenv("LEE_QA_SWITCH_INTERRUPT52") != "yes" || len(ids) != 2 || !filepath.IsAbs(root) || !filepath.IsAbs(exe) || filepath.Base(exe) != "sandbox.exe" {
		t.Skip("opt-in isolated switch interruption")
	}
	src, e := OpenForCompletion()
	if e != nil {
		t.Fatal("source")
	}
	defer src.Close()
	links := []string{}
	for _, id := range ids {
		sb, e := src.Store.GetSandbox(id)
		if e != nil || sb.Status != StatusRunning {
			t.Fatal("source unavailable")
		}
		n, e := src.Store.GetEgress(sb.CustomEgressID)
		if e != nil || !isVLESSLink(n.NodeLink) {
			t.Fatal("test node unavailable")
		}
		links = append(links, n.NodeLink)
	}
	for name, base := range map[string]string{"XRAY": "xray", "MIHOMO": "mihomo", "SINGBOX": "sing-box"} {
		t.Setenv("LEE_SANDBOX_"+name, filepath.Join(root, base+"-windows-amd64.exe"))
	}
	for _, kernel := range []string{KernelClash, KernelSingbox} {
		t.Run(kernel, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 110*time.Second)
			defer cancel()
			s := newV030Service(t)
			if s.Paths.Local == src.Paths.Local || s.Paths.Roaming == src.Paths.Roaming {
				t.Fatal("temp store required")
			}
			for k, v := range map[string]string{"LEE_SANDBOX_LOCAL": s.Paths.Local, "LEE_SANDBOX_ROAMING": s.Paths.Roaming, "LEE_SANDBOX_HOST_SSH": filepath.Join(s.Paths.Local, "ssh"), "LEE_SANDBOX_DB_PATH": "", "LEE_SANDBOX_STATE_DB": "", "LEE_SANDBOX_CANDIDATE": "", "LEE_SANDBOX_COMMIT_TOKEN": ""} {
				t.Setenv(k, v)
			}
			sb := NewSandbox("temporary QA interrupt")
			ns := []*Egress{}
			for i, link := range links {
				n, err := NewEgress([]string{"one", "two"}[i], link)
				if err != nil || s.Store.CreateEgress(n) != nil {
					t.Fatal("import")
				}
				ns = append(ns, n)
			}
			sb.CustomEgressID = ns[0].ID
			sb.Status = StatusRunning
			sb.ProxyConfigJSON = ns[0].ProxyConfigJSON
			sb.EgressLabel = ns[0].EgressLabel
			r34must(t, s.Store.CreateSandbox(sb))
			for i, n := range ns {
				r34must(t, s.Store.addLine(sb.ID, n.ID, i))
			}
			r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), kernel))
			dir := s.Paths.BrowserDir(sb.ID)
			defer func() {
				if StopProxyAt(dir) != nil {
					t.Error("cleanup")
				}
			}()
			if s.startProxyForKernel(ctx, sb, kernel, nil) != nil {
				t.Fatal("start")
			}
			p, e := s.Paths.LookupPorts(sb.ID)
			r34must(t, e)
			if s.verifyLaunchRoute(sb, p) != nil {
				t.Fatal("initial route")
			}
			original, e := s.networkProcesses(sb, p, kernel)
			if e != nil || len(original) == 0 {
				t.Fatal("original ownership")
			}
			r34must(t, s.Store.SetLineMode(sb.ID, LineModeAuto))
			if _, err := s.RestartSandboxNetwork(ctx, sb.ID, ns[1].ID); !errors.Is(err, ErrLineRevisionConflict) {
				t.Fatal("unexpected selection accepted")
			}
			cancelled, cancelNow := context.WithCancel(ctx)
			cancelNow()
			if _, err := s.RestartSandboxNetwork(cancelled, sb.ID, ns[0].ID); !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled restart accepted")
			}
			alias := filepath.Join(dir, "host-xray-922.pid")
			data, err := os.ReadFile(filepath.Join(dir, "host-xray-1.pid"))
			r34must(t, err)
			r34must(t, os.WriteFile(alias, data, 0600))
			if _, err := s.RestartSandboxNetwork(ctx, sb.ID, ns[0].ID); !errors.Is(err, ErrProxyIdentityUnknown) {
				t.Fatal("duplicate PID not rejected")
			}
			r34must(t, os.Remove(alias))
			if again, e := s.networkProcesses(sb, p, kernel); e != nil || !slices.Equal(original, again) || s.verifyLaunchRoute(sb, p) != nil {
				t.Fatal("rejection disturbed original proxy")
			}
			t.Log("stale target, cancellation and duplicate relay record rejected before stop; original processes preserved")
			next := *sb
			next.CustomEgressID = ns[1].ID
			next.ProxyConfigJSON = ns[1].ProxyConfigJSON
			next.EgressLabel = ns[1].EgressLabel
			rev := s.expectedLineRevision(sb.ID)
			lp := filepath.Join(s.Paths.PortsDir(), sb.ID+".selector.lock")
			cmd := exec.CommandContext(ctx, exe, "lines", "select", sb.ID, ns[1].ID)
			cmd.Dir = s.Paths.Local
			cmd.SysProcAttr = hideWindow()
			var out strings.Builder
			cmd.Stdout = &out
			cmd.Stderr = &out
			if cmd.Start() != nil {
				t.Fatal("CLI")
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			stopped := false
			defer func() {
				if !stopped {
					_ = cmd.Process.Kill()
					<-done
				}
			}()
			pinned := func() bool {
				data, err := os.ReadFile(lp)
				var o opLockOwner
				return err == nil && json.Unmarshal(data, &o) == nil && o.Op == "select-line" && o.PID == cmd.Process.Pid && o.CreatedAtMS == processCreationMS(o.PID) && o.CreatedAtMS > 0
			}
			ready := false
			for until := time.Now().Add(18 * time.Second); time.Now().Before(until); time.Sleep(35 * time.Millisecond) {
				select {
				case <-done:
					stopped = true
					for _, key := range []string{"运行", "找不到", "权限", "恢复", "invalid", "线路", "数据库", "missing", "代理", "not found", "端口", "pending", "失败", "unavailable", "未安装", "启动", "Usage"} {
						if strings.Contains(out.String(), key) {
							t.Log("cli stage", key)
						}
					}
					t.Fatal("child stopped early")
				default:
				}
				if pinned() && s.verifyLaunchRoute(&next, p) == nil && s.expectedLineRevision(sb.ID) == rev {
					ready = true
					break
				}
			}
			if !ready {
				t.Fatal("candidate did not take control")
			}
			if _, err = s.RestartSandboxNetwork(ctx, sb.ID, ns[0].ID); !errors.Is(err, ErrSandboxOpBusy) {
				t.Fatal("restart overlapped selector")
			}
			_, err = s.SelectLine(ctx, sb.ID, ns[0].ID, nil)
			if !errors.Is(err, ErrSandboxOpBusy) || !pinned() {
				t.Fatal("concurrent writer or child ownership")
			}
			t.Log("second process blocked during active switch; candidate active and database revision unchanged")
			// Only terminate the child we just launched for this isolated directory.
			if cmd.Process.Kill() != nil {
				t.Fatal("interruption failed")
			}
			err = <-done
			stopped = true
			if err == nil {
				t.Fatal("CLI committed first")
			}
			old, e := s.Store.GetSandbox(sb.ID)
			if e != nil || old.CustomEgressID != ns[0].ID || s.expectedLineRevision(sb.ID) != rev {
				t.Fatal("committed unexpectedly")
			}
			state, se := s.Lines(sb.ID)
			if se != nil || state.RouteState == "verified" || s.verifyLaunchRoute(old, p) == nil {
				t.Fatal("launch gate did not block drift")
			}
			t.Log("child exited before commit; persisted old selection, drift detected and launch refused")
			srv := NewServer(s)
			srv.port = 28080
			body, _ := json.Marshal(lineActionRequest{Action: "restart-network", EgressID: ns[0].ID})
			req := httptest.NewRequestWithContext(ctx, "POST", "http://127.0.0.1:28080/api/sandboxes/"+sb.ID+"/lines", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(apiTokenHeader, srv.Token())
			rec := httptest.NewRecorder()
			srv.buildHandler().ServeHTTP(rec, req)
			var reply struct{ Lines LinesReport }
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &reply) != nil {
				t.Fatalf("restart API: HTTP %d", rec.Code)
			}
			rep := reply.Lines
			checkGuard := func() string {
				t.Helper()
				var g guardExpected
				data, err := os.ReadFile(filepath.Join(guardExtensionDir(dir), GuardExpectedFile))
				if err != nil || json.Unmarshal(data, &g) != nil || len(g.IPs) != 1 || g.SocksPort != p.BrowserSocks || g.Generation == "" {
					t.Fatal("missing refreshed baseline")
				}
				return g.Generation
			}
			gen := checkGuard()
			after, e := s.networkProcesses(sb, p, kernel)
			if e != nil || len(after) == 0 || slices.Equal(original, after) || rep.Mode != LineModeAuto {
				t.Fatal("expected fresh proxy, unchanged mode")
			}
			if rep.Active != ns[0].ID || rep.RouteState != "verified" || rep.Verification == nil || s.verifyLaunchRoute(old, p) != nil {
				t.Fatal("recovery not proven")
			}
			if s.expectedLineRevision(sb.ID) != rev || rep.Verification.Valid < 2 {
				t.Fatal("unexpected change")
			}
			t.Log("explicit network restart verified with >=2 valid stations, selected egress and revision unchanged")
			if os.Getenv("LEE_QA_VERIFY_RESTART_CLI52") == "yes" {
				repair := exec.CommandContext(ctx, exe, "lines", "restart-network", sb.ID, ns[0].ID)
				repair.Dir = s.Paths.Local
				repair.SysProcAttr = hideWindow()
				if repair.Run() != nil {
					t.Fatal("packaged CLI restart failed")
				}
				last, e := s.networkProcesses(sb, p, kernel)
				state, err := s.Lines(sb.ID)
				if e != nil || err != nil || len(last) == 0 || slices.Equal(last, after) || state.RouteState != "verified" || state.Mode != LineModeAuto || s.expectedLineRevision(sb.ID) != rev || checkGuard() == gen || s.verifyLaunchRoute(old, p) != nil {
					t.Fatal("packaged restart or exit generation")
				}
				t.Log("packaged CLI: healthy restart, new generation, ports and automatic mode preserved")
			}
		})
	}
}
