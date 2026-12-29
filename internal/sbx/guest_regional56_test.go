package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Exercise the handler, the real CLI preflight and the terminal read, replacing
// only the browser, desktop and guest I/O. A test-owned loopback listener
// supplies real Windows ownership evidence. No WSL or outbound connection.
func TestRegionalGuest56API(t *testing.T) {
	for _, tc := range []struct {
		name, scheme, query  string
		parent, outer, first int
	}{
		{"explicit", "vless", "?region=1&sandbox=", 0, 120, 40},
		{"caller", "vless", "?region=1&sandbox=", 12, 12, 11},
		{"ordinary", "vless", "?sandbox=", 0, 75, 5},
		{"other", "trojan", "?region=1&sandbox=", 0, 75, 5},
		{"missing", "", "?region=1&sandbox=", 0, 75, 5},
		{"batch", "vless", "?region=1", 0, 75, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newV030Service(t)
			s.runtime = &Runtime{Paths: s.Paths, runningFn: func(string) (bool, error) { return true, nil }}
			rc7SetHooks(t, s)
			sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			ports := Ports{SSH: 2222, BrowserSocks: 21002, VMSocks: listener.Addr().(*net.TCPAddr).Port}
			if err := s.Paths.savePorts(sb.ID, ports); err != nil {
				t.Fatal(err)
			}
			if err := s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
				t.Fatal(err)
			}
			record := &ProxyPIDRecord{PID: os.Getpid(), ProcessCreatedAtMS: processCreationMS(os.Getpid()), SandboxID: sb.ID, Generation: proxyGeneration(sb)}
			if err := writeProxyPIDRecordAtomic(clashPIDPath(s.Paths.BrowserDir(sb.ID)), record); err != nil {
				t.Fatal(err)
			}
			rc7GuestHostHook = nil
			if tc.scheme != "" {
				node := &Egress{ID: sb.CustomEgressID, Name: "local-fixture", NodeLink: tc.scheme + "://example.invalid", CreatedAt: now(), UpdatedAt: now()}
				if err := s.Store.CreateEgress(node); err != nil {
					t.Fatal(err)
				}
			}
			rc7AIProbeHook = nil
			rc7DesktopRunningHook = func(*Service, string) bool { return false }
			rc7BrowserExitHook = func(ctx context.Context, _ *Service, _ *Sandbox) ExitIPInfo {
				limit, _ := ctx.Deadline()
				left, want := time.Until(limit), time.Duration(tc.outer)*time.Second
				if left > want || left < want-time.Second {
					t.Errorf("outer deadline left %s, want %s", left, want)
				}
				return ExitIPInfo{OK: true, IP: "203.0.113.54", Source: "sandbox-strict", CheckedAt: now()}
			}
			s.runtime.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
				switch {
				case user == "root" && strings.Contains(script, guestNetworkProbe):
					return "mode=mirrored\ngateway=\n", nil
				case user == "root" && strings.Contains(script, localChallengeScript("127.0.0.1", ports.VMSocks)):
					return "local 127.0.0.1 dev lo src 127.0.0.1 uid 1000\nconnected\n407\n", nil
				case user == "root" && strings.Contains(script, "@@WRONG@@"):
					deadline, _ := ctx.Deadline()
					if time.Until(deadline) > 40*time.Second {
						t.Error("CLI preflight deadline extended")
					}
					return probe23Controls + "401 200 0.000232 0.234056 0.500012 0.500111 RC=0 ERR= LEE_ATTEMPTS=1\n@@LOGIN@@\nLOGIN_REQUIRED", nil
				case user == "workspace" && strings.Contains(script, "https://api.ipify.org"):
					return goodIPMeasurement + "203.0.113.55", nil
				case user == "workspace" && strings.Contains(script, "https://ifconfig.me/ip"):
					return goodIPMeasurement + "203.0.113.56", nil
				}
				t.Error("unexpected guest command")
				return "", context.Canceled
			}
			ctx := t.Context()
			if tc.parent != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Duration(tc.parent)*time.Second)
				defer cancel()
			}
			query := tc.query
			if strings.HasSuffix(query, "sandbox=") {
				query += sb.ID
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/exit-monitor/check"+query, strings.NewReader("{}"))
			out := httptest.NewRecorder()
			(&Server{backend: s}).checkExitMonitor(out, req)
			var report ExitMonitorReport
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &report) != nil {
				t.Fatalf("invalid HTTP response %d", out.Code)
			}
			for id, ip := range map[string]string{rc7SurfaceTerminal: "203.0.113.55", rc7SurfaceClaudeCLI: "203.0.113.56"} {
				st := report.BySandbox[sb.ID].Surfaces[id]
				if st.IP != ip || len(st.IPReads) != 1 || st.IPReads[0].Limit != tc.first {
					t.Errorf("%s ip=%q error=%q reads=%+v want first limit %d", id, st.IP, st.ErrorClass, st.IPReads, tc.first)
				}
			}
		})
	}
}

func TestRegionalGuest56Read(t *testing.T) {
	const success = "LEE_IP 200 200 0.001000 35.300000 35.307000 35.309000 RC=0\n203.0.113.57"
	for _, surface := range []string{rc7SurfaceTerminal, rc7SurfaceClaudeCLI} {
		for _, mode := range []string{"slow", "quick-fallback", "full-timeout", "cancelled", "parent", "wrong-route", "auth", "connect", "tls", "bad-timing", "private"} {
			t.Run(surface+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					sb := &Sandbox{ID: rc7TestSandboxID, CustomEgressID: "fixture"}
					ctx := context.WithValue(t.Context(), regionalGuestKey{sb.ID, sb.CustomEgressID}, true)
					ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
					defer cancel()
					// Simulate the time already spent on the browser or the API.
					if surface == rc7SurfaceTerminal {
						time.Sleep(44 * time.Second)
					} else {
						time.Sleep(40 * time.Second)
					}
					if mode == "wrong-route" {
						sb.CustomEgressID = "another"
					}
					if mode == "parent" {
						var shorten context.CancelFunc
						ctx, shorten = context.WithTimeout(ctx, 8*time.Second)
						defer shorten()
					}
					started := time.Now()
					calls := 0
					s := &Service{runtime: &Runtime{}}
					s.runtime.guestContextFn = func(read context.Context, _ *Sandbox, user, script string) (string, error) {
						calls++
						seconds := 40
						if mode == "parent" {
							seconds = 7
						}
						if mode == "wrong-route" {
							seconds = 5
						}
						if mode == "full-timeout" {
							seconds = []int{40, 7, 11}[calls-1]
						}
						end, _ := read.Deadline()
						if user != "workspace" || time.Until(end) != time.Duration(seconds+1)*time.Second ||
							!strings.Contains(script, fmt.Sprintf("curl -q -fs --max-time %d --max-filesize 1024 --noproxy '' --config -", seconds)) ||
							strings.Contains(script, "--connect-timeout") {
							t.Fatalf("attempt %d outer=%s expected curl=%ds plus 1s start", calls, time.Until(end), seconds)
						}
						switch mode {
						case "full-timeout", "parent":
							<-read.Done()
							return success, nil // arriving on the deadline is too late
						case "cancelled":
							time.AfterFunc(2*time.Second, cancel)
							<-read.Done()
							return success, nil
						case "wrong-route":
							return goodIPMeasurement + "203.0.113.57", nil
						case "auth":
							return "LEE_IP 000 407 0.001000 0.000000 0.000000 0.002000 RC=56\n", nil
						case "connect":
							return "LEE_IP 000 403 0.001000 0.000000 0.000000 0.002000 RC=56\n", nil
						case "tls":
							return "LEE_IP 000 200 0.001000 0.000000 0.000000 0.002000 RC=60\n", nil
						case "bad-timing":
							return strings.Replace(success, "35.300000", "0.000000", 1), nil
						case "private":
							return goodIPMeasurement + "192.168.0.4", nil
						case "quick-fallback":
							if calls == 1 {
								time.Sleep(time.Second)
								return "LEE_IP 429 200 0.001000 0.210000 0.400000 1.000000 RC=22\n", nil
							}
						}
						time.Sleep(35309 * time.Millisecond)
						return success, nil
					}
					result := s.readGuestExitForSurface(ctx, sb, rc7TestGuestSpec(), surface)
					wantCalls := 1
					if mode == "quick-fallback" {
						wantCalls = 2
					}
					if mode == "full-timeout" {
						wantCalls = 3
					}
					classes := map[string]string{"auth": ErrClassAuth, "connect": ErrClassUpstream, "tls": ErrClassTLS, "bad-timing": ErrClassProtocol, "private": ErrClassResponseMismatch, "cancelled": ErrClassCancelled, "parent": ErrClassTimeout, "full-timeout": ErrClassTimeout}
					wantIP := ""
					if classes[mode] == "" {
						wantIP = "203.0.113.57"
					}
					if calls != wantCalls || result.ip != wantIP || result.class != classes[mode] || len(result.reads) != wantCalls {
						t.Fatalf("calls=%d ip=%q class=%q", calls, result.ip, result.class)
					}
					if mode == "slow" || mode == "quick-fallback" {
						last := result.reads[calls-1]
						if last.DurationMS != 35309 || last.Transport == nil || last.Transport.Phase != "response" {
							t.Fatal("slow measurement not verified")
						}
					}
					if mode == "full-timeout" && time.Since(started) != 61*time.Second {
						t.Fatal("wrong aggregate budget")
					}
				})
			})
		}
	}
}
