package sbx

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// Compare single unauthenticated GETs to one fixed endpoint. No system
// proxy, no certificate exceptions, no fallback, no Claude account data.
func TestLiveSameTarget27(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if os.Getenv("LEE_QA_COMPARE27") != "1" || len(ids) != 2 || ids[0] == ids[1] {
		t.Skip("opt-in, two owned running sandboxes")
	}
	s, e := OpenWorker()
	if e != nil {
		t.Fatal("reader")
	}
	defer s.Close()
	s.runtime, e = NewRuntime(s.Paths)
	if e != nil {
		t.Fatal("runtime")
	}
	endpoint, e := claudeProbeURL(nil)
	if e != nil {
		t.Fatal("api url")
	}
	for i, id := range ids {
		t.Run([]string{"US", "JP"}[i], func(t *testing.T) {
			sb, e := s.Store.GetSandbox(id)
			if e != nil || sb.Status != StatusRunning {
				t.Fatal("guest")
			}
			p, e := s.Paths.LookupPorts(id)
			if e != nil || s.verifyLaunchRoute(sb, p) != nil {
				t.Fatal("unverified managed route")
			}
			route, ok := s.liveRoute(t.Context(), sb)
			if !ok {
				t.Fatal("route missing")
			}
			node, e := s.Store.GetEgress(sb.CustomEgressID)
			if e != nil {
				t.Fatal("no selected node")
			}
			ob, e := vlessOutbound(node.NodeLink)
			if e != nil {
				t.Fatal("unrecognized config")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 125*time.Second)
			defer cancel()
			up, e := s.runtime.preflightRunning(ctx, sb)
			if e != nil || !up {
				t.Fatal("not running")
			}
			host, e := s.rc7GuestHost(ctx, sb)
			if e != nil {
				t.Fatal("gateway")
			}
			spec, e := s.guestProxySpecForHost(sb, s.kernel(sb), host)
			if e != nil || spec.Password == "" || spec.Username == "" {
				t.Fatal("contract")
			}
			engine := filepath.Join(os.Getenv("LEE_TEST_RUNTIME_BIN"), "xray-windows-amd64.exe")
			for n, path := range []string{"isolated", "managed", "guest", "guest", "managed", "isolated"} {
				if r, ok := s.liveRoute(ctx, sb); !ok || r != route || s.verifyLaunchRoute(sb, p) != nil {
					t.Fatal("changed selection")
				}
				// The one-shot child is intentionally capped at 50 s. Never
				// charge other paths' timeouts to an idle comparison process.
				var child *egressProcess
				var temp int
				if path == "isolated" {
					temp, e = FreePort()
					if e != nil {
						t.Fatal("port")
					}
					var log proxyDiagnosticBuffer
					child, e = startEgressProcess(ctx, engine, "", []string{"run", "-c", "stdin:"}, renderXrayConfig(temp, ob), &log)
					if e != nil {
						t.Fatal("start")
					}
					defer child.stop()
					if child.ready(ctx, temp, 4*time.Second) != nil {
						t.Fatal("comparison core not ready")
					}
				}
				start := time.Now()
				one, stop := context.WithTimeout(ctx, 16*time.Second)
				var status, connect int
				var verified, begin bool
				class := ""
				if path == "guest" {
					script := guestProbeCurl(spec.HTTPURL, endpoint, "--max-time 13 -o /dev/null -w '%{http_code} %{http_connect} %{time_appconnect}'")
					out, err := s.runtime.ScriptContext(one, sb, script)
					var tls float64
					_, _ = fmt.Sscanf(strings.TrimSpace(out), "%d %d %f", &status, &connect, &tls)
					if err != nil {
						class = rc7ClassifyGuestCurl(err, out)
					}
					begin = connect == 200
					verified = tls > 0 && status != 0
				} else {
					port := temp
					if path == "managed" {
						port = p.BrowserSocks
					}
					dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), nil, proxy.Direct)
					if err != nil {
						stop()
						t.Fatal("dialer")
					}
					tr := &http.Transport{DialContext: dialer.(proxy.ContextDialer).DialContext, DisableKeepAlives: true}
					client := http.Client{Transport: tr, Timeout: 13 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
					var m nodeMeasurements
					req, _ := http.NewRequestWithContext(m.attach(one), http.MethodGet, endpoint, nil)
					resp, err := client.Do(req)
					if err == nil {
						status = resp.StatusCode
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
						resp.Body.Close()
					} else {
						class = classifyProxyTransportError(err, "")
					}
					tr.CloseIdleConnections()
					d := m.snapshot(false, err)
					begin, verified = d.TLSStarted, d.TLSVerified
				}
				stop()
				duration := time.Since(start)
				if child != nil {
					if debugPortOwnerPID(temp) != child.pid {
						t.Fatal("comparison process changed, discard result")
					}
					child.stop()
				}
				t.Logf("sample=%d path=%s tunnel_or_tls_started=%v verified_tls=%v status=%d class=%s ms=%d", n+1, path, begin, verified, status, class, duration.Milliseconds())
				if !verified || status != 405 || class != "" {
					t.Error("expected authenticated TLS and the controlled GET response")
				}
			}
			if r, ok := s.liveRoute(ctx, sb); !ok || r != route || s.verifyLaunchRoute(sb, p) != nil {
				t.Fatal("changed while sampling")
			}
		})
	}
}
