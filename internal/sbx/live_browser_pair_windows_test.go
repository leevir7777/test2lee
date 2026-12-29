//go:build windows

package sbx

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Only an explicit two-instance live check can contact an external site.
// The trace response is reduced to a two-character country, never logged.
func TestLiveBrowserExitPair(t *testing.T) {
	liveBrowserCheck17(t, "https://www.cloudflare.com/cdn-cgi/trace", regexp.MustCompile("(?m)^loc=([A-Z]{2})"))
}

// An independent HTTPS origin distinguishes failure of one public trace
// service from failure of the sandbox. Neither check substitutes for the other.
func TestLiveBrowserGeoPair17(t *testing.T) {
	liveBrowserCheck17(t, "https://ipinfo.io/json", regexp.MustCompile(`"country"\s*:\s*"([A-Z]{2})"`))
}
func liveBrowserCheck17(t *testing.T, target string, region *regexp.Regexp) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	countries := strings.Fields(os.Getenv("LEE_QA_EXPECT_COUNTRIES"))
	if len(ids) != 2 || len(countries) != 2 {
		t.Skip("two running sandboxes with expected regions required")
	}
	s, e := OpenWorker()
	if e != nil {
		t.Fatal("open")
	}
	defer s.Close()
	engine, e := FindEngine(s.Paths)
	if e != nil || browserBinary(engine.Exe) == "" {
		t.Fatal("independent Chromium required")
	}
	for i, id := range ids {
		sb, e := s.Store.GetSandbox(id)
		if e != nil {
			t.Fatal("sandbox missing")
		}
		ports, e := s.Paths.LookupPorts(sb.ID)
		if e != nil || !s.proxyIdentityMatches(ports, sb, KernelClash) {
			t.Fatal("unverified proxy owner")
		}
		expected := countries[i]
		t.Run(fmt.Sprintf("sandbox-%d", i+1), func(t *testing.T) {
			t.Parallel()
			tag, accept := browserLanguage(sb.Locale)
			for n := 1; n <= 4; n++ {
				dir := t.TempDir()
				args := buildFingerprintArgs(dir, filepath.Join(dir, "profile"), 0, fmt.Sprintf("socks5://127.0.0.1:%d", ports.BrowserSocks), sb.FingerprintSeed, engine, tag, accept, sb.Timezone)
				args = args[:len(args)-len(LaunchURLs)]
				clean := args[:0]
				for _, a := range args {
					if !strings.HasPrefix(a, "--remote-debugging-") && !strings.HasPrefix(a, "--load-extension") && !strings.HasPrefix(a, "--disable-extensions-except") {
						clean = append(clean, a)
					}
				}
				clean = append(clean, "--headless", "--disable-extensions", "--disable-gpu", "--dump-dom", target)
				started := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
				cmd := exec.CommandContext(ctx, engine.Exe, clean...)
				cmd.WaitDelay = time.Second
				buf, err := cmd.Output()
				timedOut := ctx.Err() == context.DeadlineExceeded
				cancel()
				loc := region.FindSubmatch(buf)
				if err != nil || len(loc) != 2 {
					class := "unexpected_response"
					if timedOut {
						class = "timeout"
					} else if err != nil {
						class = "process"
					} else if code := regexp.MustCompile(`\bERR_[A-Z0-9_]{3,64}\b`).Find(buf); len(code) > 0 {
						class = string(code)
					}
					t.Logf("sandbox=%d attempt=%d no trace response class=%s elapsed_ms=%d", i+1, n, class, time.Since(started).Milliseconds())
					continue
				}
				if string(loc[1]) != expected {
					t.Fatal("wrong exit country")
				}
				t.Logf("Chromium %s locale=%s timezone=%s port=%d region=%s attempt=%d", engine.Version, tag, sb.Timezone, ports.BrowserSocks, expected, n)
				return
			}
			t.Fatal("no verified trace within budget")
		})
	}
}

// Validate both kernel configurations using local-only synthetic endpoints.
func TestKernelBindingR8(t *testing.T) {
	root := os.Getenv("LEE_TEST_RUNTIME_BIN")
	if root == "" {
		t.Skip("runtime not provided")
	}
	for _, kernel := range []string{KernelClash, KernelSingbox} {
		t.Run(kernel, func(t *testing.T) {
			s := newV030Service(t)
			sb := NewSandbox("binding")
			t.Setenv("LEE_SANDBOX_XRAY", filepath.Join(root, "xray-windows-amd64.exe"))
			t.Setenv("LEE_SANDBOX_MIHOMO", filepath.Join(root, "mihomo-windows-amd64.exe"))
			t.Setenv("LEE_SANDBOX_SINGBOX", filepath.Join(root, "sing-box-windows-amd64.exe"))
			egress, e := NewEgress("testing", "vless://00000000-0000-4000-8000-000000000001@test.invalid:23456?security=tls&type=tcp")
			if e != nil {
				t.Fatal("fixture parse")
			}
			r34must(t, s.Store.CreateEgress(egress))
			sb.CustomEgressID = egress.ID
			sb.Status = StatusRunning
			sb.ProxyConfigJSON = egress.ProxyConfigJSON
			r34must(t, s.Store.CreateSandbox(sb))
			r34must(t, s.Store.addLine(sb.ID, egress.ID, 0))
			r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), kernel))
			r34must(t, s.ensureGuestProxyCredential(sb))
			dir := s.Paths.BrowserDir(sb.ID)
			defer StopProxyAt(dir)
			ctx, stop := context.WithTimeout(context.Background(), 25*time.Second)
			defer stop()
			r34must(t, s.startProxyForKernel(ctx, sb, kernel, nil))
			p, e := s.Paths.LookupPorts(sb.ID)
			r34must(t, e)
			if !s.proxyIdentityMatches(p, sb, kernel) || !xraySidecarsHealthy(dir, []*Egress{egress}) {
				t.Fatal("route mismatch")
			}
			verifyGuestScopeQA(t, dir, kernel, p.VMSocks, sb)
			// The IP is a local fixture. The ownership, PID rollover and
			// reuse of this sandbox's exact ports are real.
			subject, ok := s.beginExitRead(ctx, sb)
			cached := ExitIPInfo{SandboxID: sb.ID, EgressID: sb.CustomEgressID, Source: "sandbox-strict", IP: "192.0.2.55", OK: true}
			if !ok || subject.Proxy.Process.PID <= 0 || !s.finishExitRead(ctx, sb, subject, cached) {
				t.Fatal("cannot seed the owned test route")
			}
			if v, fresh := s.currentSandboxExit(ctx, sb); !fresh || v.IP != cached.IP {
				t.Fatal("same verified process could not read its own recent fixture")
			}
			pending, ok := s.beginExitRead(ctx, sb)
			if !ok {
				t.Fatal("new observation unavailable")
			}
			r34must(t, StopProxyAt(dir))
			r34must(t, s.startProxyForKernel(ctx, sb, kernel, nil))
			after, ok := s.liveRoute(ctx, sb)
			if !ok || after.Proxy.Socks != subject.Proxy.Socks || after.Proxy.Process.PID <= 0 || after.Proxy.Process == subject.Proxy.Process || s.verifyLaunchRoute(sb, p) != nil {
				t.Fatal("restart on same verified ports failed")
			}
			if _, fresh := s.currentSandboxExit(ctx, sb); fresh || s.finishExitRead(ctx, sb, pending, cached) {
				t.Fatal("previous process result survived a restart")
			}
			t.Log("same sandbox, line and port after real restart rejected previous cache and late response")
			for _, port := range []int{p.BrowserSocks, p.VMSocks} {
				c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
				if e != nil {
					t.Fatal("missing listener")
				}
				c.Close()
			}
			r34must(t, StopProxyAt(dir))
			if portsOpen(p.BrowserSocks) || portsOpen(p.VMSocks) || xraySidecarsHealthy(dir, []*Egress{egress}) {
				t.Fatal("still active")
			}
			t.Logf("%s main and VLESS transport owned, live listeners observed and reclaimed", kernel)
		})
	}
}
