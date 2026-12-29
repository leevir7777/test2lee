//go:build windows

package sbx

import (
	"context"
	"fmt"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveLineSwitch12(t *testing.T) {
	root := os.Getenv("LEE_TEST_RUNTIME_BIN")
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if os.Getenv("LEE_QA_SWITCH_TEST") != "1" || len(ids) != 2 || root == "" {
		t.Skip("opt-in US and JP in isolated data directories")
	}
	src, e := OpenWorker()
	if e != nil {
		t.Fatal("read selected routes")
	}
	defer src.Close()
	var links []string
	for _, id := range ids {
		box, err := src.Store.GetSandbox(id)
		if err != nil {
			t.Fatal("read current sandbox")
		}
		line, err := src.Store.GetEgress(box.CustomEgressID)
		if err != nil || !isVLESSLink(line.NodeLink) {
			t.Fatal("expected a selected VLESS route")
		}
		links = append(links, line.NodeLink)
	}
	for name, exe := range map[string]string{"XRAY": "xray", "SINGBOX": "sing-box", "MIHOMO": "mihomo"} {
		t.Setenv("LEE_SANDBOX_"+name, filepath.Join(root, exe+"-windows-amd64.exe"))
	}
	// Use a reserved invalid name. Import intentionally disallows loopback
	// as a user-selected upstream, for both successful and failing tests.
	links = append(links, "vless://00000000-0000-4000-8000-000000000001@test.invalid:23456?security=tls&type=tcp")
	for _, kernel := range []string{KernelSingbox, KernelClash} {
		t.Run(kernel, func(t *testing.T) {
			s := newV030Service(t)
			if s.Paths.Local == src.Paths.Local || s.Paths.Roaming == src.Paths.Roaming {
				t.Fatal("same data directory")
			}
			sb := NewSandbox("QA switch")
			nodes := make([]*Egress, 3)
			for j, link := range links {
				n, e := NewEgress(fmt.Sprintf("qa-%d", j), link)
				if e != nil || s.Store.CreateEgress(n) != nil {
					t.Fatal("ephemeral import")
				}
				nodes[j] = n
			}
			sb.CustomEgressID = nodes[1].ID
			sb.Status = StatusRunning
			sb.ProxyConfigJSON = nodes[1].ProxyConfigJSON
			r34must(t, s.Store.CreateSandbox(sb))
			for j, n := range nodes {
				r34must(t, s.Store.addLine(sb.ID, n.ID, j))
			}
			r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), kernel))
			dir := s.Paths.BrowserDir(sb.ID)
			defer func() {
				if StopProxyAt(dir) != nil {
					t.Error("fixture cleanup")
				}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
			defer cancel()
			if err := s.startProxyForKernel(ctx, sb, kernel, nil); err != nil {
				for _, stage := range []string{"无法解析 VLESS", "当前出口无法解析", "端口", "缺少", "链接", "无效", "Xray 节点", "出口标识", "来宾", "线路", "mihomo"} {
					if strings.Contains(err.Error(), stage) {
						t.Log("startup stage:", stage)
					}
				}
				for i, n := range nodes {
					if validateNodeLink(n.NodeLink) != nil {
						t.Logf("parser rejected line %d", i)
					}
				}
				t.Fatal("initial launch failed")
			}
			p, e := s.Paths.LookupPorts(sb.ID)
			r34must(t, e)
			active := func(i int) {
				lines, le := s.Lines(sb.ID)
				report, re := s.Nodes(sb.ID)
				if le != nil || re != nil || lines.RouteState != "verified" || report.RouteState != "verified" || lines.Active != nodes[i].ID {
					t.Fatalf("route reports not verified lines=%s nodes=%s", lines.RouteState, report.RouteState)
				}
				t.Log("line and node reports both verified the selected live route")
				cur, e := s.Store.GetSandbox(sb.ID)
				if e != nil || cur.CustomEgressID != nodes[i].ID || s.verifyLaunchRoute(cur, p) != nil {
					t.Fatalf("launch check failed: persisted=%t browser_listener=%t guest_listener=%t controller=%t", e == nil && cur != nil && cur.CustomEgressID == nodes[i].ID, debugPortOwnerPID(p.BrowserSocks) > 0, debugPortOwnerPID(p.VMSocks) > 0, debugPortOwnerPID(p.ClashAPI) > 0)
				}
				up, down, ok := s.sampleProxyTraffic(cur, p)
				if !ok {
					t.Fatal("authenticated traffic totals unavailable")
				}
				proc, ok := s.trafficInstance(cur, kernel)
				if !ok {
					t.Fatal("missing live process")
				}
				prev, err := s.Traffic(cur.ID)
				r34must(t, err)
				second := &Service{Paths: s.Paths, Store: s.Store}
				r34must(t, second.recordProxyTraffic(cur, up, down, proc))
				after, err := second.Traffic(cur.ID)
				r34must(t, err)
				if prev.Today.UpBytes != after.Today.UpBytes || prev.Today.DownBytes != after.Today.DownBytes {
					t.Fatal("duplicate live sample charged twice")
				}
				t.Log("authenticated real counters and replay verified")
			}
			trace := func(want string) bool {
				d, _ := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", p.BrowserSocks), nil, &net.Dialer{Timeout: 4 * time.Second})
				tr := &http.Transport{DialContext: d.(proxy.ContextDialer).DialContext, TLSHandshakeTimeout: xrayAdmissionTiming(ctx).handshake, DisableKeepAlives: true}
				cli := &http.Client{Timeout: xrayAdmissionTiming(ctx).request, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
				if err != nil {
					t.Fatal("trace request")
				}
				start := time.Now()
				var trace nodeMeasurements
				resp, e := cli.Do(req.WithContext(trace.attach(req.Context())))
				code, class := 0, "ok"
				if resp != nil {
					code = resp.StatusCode
				}
				if e != nil {
					class = classifyProxyTransportError(e, "")
				}
				t.Logf("expected_region=%s fresh_https=%t elapsed_ms=%d tls_started=%t tls_verified=%t http=%d class=%s", want, e == nil, time.Since(start).Milliseconds(), trace.started.Load(), trace.verified.Load(), code, class)
				if e != nil {
					return false
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				if resp.StatusCode != 200 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
					return false
				}
				for _, line := range strings.Split(string(body), "\n") {
					if strings.HasPrefix(line, "loc=") && strings.TrimSpace(line) != "loc="+want {
						t.Fatal("wrong exit country")
					}
				}
				return strings.Contains(string(body), "\nloc="+want+"\n")
			}
			active(1)
			res, e := s.SelectLine(ctx, sb.ID, nodes[0].ID, nil)
			if e != nil || res.Active != nodes[0].ID {
				t.Fatal("US switch was not committed")
			}
			active(0)
			if !trace("US") {
				t.Fatal("US trace not verified")
			}
			t.Log("JP to US committed, authenticated owner and US HTTPS trace verified")
			if _, e := s.SelectLine(ctx, sb.ID, nodes[2].ID, nil); e == nil {
				t.Fatal("rejected test route was committed")
			} else if kernel == KernelSingbox {
				t.Logf("fault handling: restored=%t degraded=%t", strings.Contains(e.Error(), "已切回原线路"), strings.Contains(e.Error(), "degraded"))
				if !strings.Contains(e.Error(), "已切回原线路") {
					t.Error("missing verified rollback after rejection")
				}

			}
			active(0)
			if !trace("US") {
				t.Fatal("US remained selected but exit not verified")
			}
			t.Log("Faulted test route rejected, US still selected with fresh US HTTPS trace")
			if os.Getenv("LEE_QA_ROLLBACK_PAGES41") == "1" {
				src := os.Getenv("LEE_SANDBOX_TEST_BROWSER")
				if browserBinary(src) == "" {
					t.Fatal("independent Lee browser required")
				}
				r34must(t, installEngine(s.Paths, filepath.Dir(src), "148.0.7778.215"))
				prev := guard24Read(t, dir)
				if len(prev.IPs) != 0 || prev.PendingRoute != "" {
					t.Fatal("rollback prematurely trusted an old or pending address")
				}
				result, err := s.CheckBrowser(ctx, sb.ID)
				t.Logf("post-rollback check matched=%t baseline=%t pages=%d elapsed_ms=%d phase=%s class=%s", result.OK, result.BaselineOK, len(result.Pages), result.ElapsedMS, result.Phase, result.ErrorClass)
				now := guard24Read(t, dir)
				if err != nil || !result.OK || len(now.IPs) != 1 || now.Generation == prev.Generation || now.SocksPort != p.BrowserSocks {
					t.Error("post-rollback manual guard verification failed")
				} else {
					t.Log("rollback unknown -> verified through real browser and fresh sandbox SOCKS; new generation confirmed")
				}
			}
			start := time.Now()
			switched, e := s.SelectLine(ctx, sb.ID, nodes[1].ID, nil)
			if e != nil {
				// Never expose a raw node or proxy error to the test report.
				phase := "unclassified"
				for _, mark := range []string{"超时", "出口检查已取消", "代理归属", "线路选择写入", "代理端口", "出口发生变化", "真实代理探测失败", "未生效"} {
					if strings.Contains(e.Error(), mark) {
						phase = mark
						break
					}
				}
				t.Logf("JP selection stage=%s elapsed_ms=%d", phase, time.Since(start).Milliseconds())
				active(0)
				t.Errorf("JP switch rejected, US restored, US trace=%v", trace("US"))
				return
			}
			v := switched.Verification
			if v == nil || v.Valid < 2 || v.Valid > v.Attempts || v.Attempts > 5 || v.DurationMS <= 0 {
				t.Fatal("JP selection lacks fresh verification data")
			}
			t.Logf("JP selection committed elapsed_ms=%d stations=%d valid=%d tls_timeout=%d probe_ms=%d", time.Since(start).Milliseconds(), v.Attempts, v.Valid, v.TLSTimeouts, v.DurationMS)
			active(1)
			verifiedJP := trace("JP")
			if os.Getenv("LEE_QA_REGION46") == "1" {
				current, e := s.Store.GetSandbox(sb.ID)
				if e != nil || current.CustomEgressID != nodes[1].ID {
					t.Fatal("regional check target")
				}
				v := s.probeRegionalExit(ctx, current)
				if v.Diagnostics == nil || v.Diagnostics.Region == nil {
					t.Errorf("regional evidence missing: class=%s", v.ErrorClass)
				} else {
					check := v.Diagnostics.Region
					t.Logf("regional address=%t state=%s code=%s witnesses=%d ms=%d", v.OK, check.State, check.CountryCode, check.Witnesses, v.DurationMS)
					for _, item := range v.Diagnostics.Sources {
						t.Logf("provider=%s ip_matched=%t country=%s result=%s status=%d ms=%d", item.Provider, item.Matched, item.CountryCode, item.Result, item.HTTPStatus, item.ElapsedMS)
					}
					if !v.OK || check.Witnesses < 2 || (check.State != "confirmed" && check.State != "disputed") || check.State == "confirmed" && check.CountryCode != "JP" || check.State == "disputed" && v.CountryCode != "" {
						t.Error("regional check unresolved or misleading")
					}
				}
			}
			if !verifiedJP {
				t.Error("JP selected but independent HTTPS verification failed")
				return
			}
			t.Log("US to JP committed, selected owner and JP HTTPS trace verified")
		})
	}
}
