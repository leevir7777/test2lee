package sbx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func browserOpen43Fixture() (*Sandbox, Ports, ExitIPInfo) {
	sb := &Sandbox{ID: "sbx_fixture43", CustomEgressID: "egress43", Status: StatusRunning}
	ports := Ports{BrowserSocks: 31443, VMSocks: 31444}
	info := ExitIPInfo{OK: true, IP: "203.0.113.43", Source: "sandbox-strict", SandboxID: sb.ID, EgressID: sb.CustomEgressID, ProxyKind: "socks5", Endpoint: "127.0.0.1:31443", Attempts: 1, Status: "healthy"}
	return sb, ports, info
}

func TestBrowserOpen43ExitGate(t *testing.T) {
	sb, p, valid := browserOpen43Fixture()
	for _, ip := range []string{"203.0.113.43", "2001:db8::43"} {
		info := valid
		info.IP = ip
		if err := browserOpenExitGate(sb, p, info); err != nil {
			t.Fatalf("verified %s: %v", ip, err)
		}
	}
	reject := func(t *testing.T, s *Sandbox, ports Ports, i ExitIPInfo) {
		t.Helper()
		err := browserOpenExitGate(s, ports, i)
		if err == nil || !strings.Contains(err.Error(), "proxy_unavailable") || strings.Contains(err.Error(), "fixture-sensitive") {
			t.Fatalf("expected sanitized proxy rejection, got %v", err)
		}
	}
	reject(t, nil, p, valid)
	for _, port := range []int{-1, 0, 65536} {
		ports, i := p, valid
		ports.BrowserSocks = port
		i.Endpoint = "127.0.0.1:" + strconv.Itoa(port)
		reject(t, sb, ports, i)
	}
	for _, clearID := range []bool{true, false} {
		s, i := *sb, valid
		if clearID {
			s.ID, i.SandboxID = "", ""
		} else {
			s.CustomEgressID, i.EgressID = "", ""
		}
		reject(t, &s, p, i)
	}
	for name, mutate := range map[string]func(*ExitIPInfo){
		"failed":            func(i *ExitIPInfo) { i.OK = false },
		"degraded":          func(i *ExitIPInfo) { i.Degraded = true },
		"error-only":        func(i *ExitIPInfo) { i.Error = "fixture-sensitive" },
		"class-only":        func(i *ExitIPInfo) { i.ErrorClass = ErrClassTimeout },
		"unverified-node":   func(i *ExitIPInfo) { i.Source = "egress_node" },
		"unverified-direct": func(i *ExitIPInfo) { i.Source = "direct_unverified" },
		"cached":            func(i *ExitIPInfo) { i.Source = "sandbox" },
		"no-source":         func(i *ExitIPInfo) { i.Source = "" },
		"other-sandbox":     func(i *ExitIPInfo) { i.SandboxID = "sbx_other" },
		"other-line":        func(i *ExitIPInfo) { i.EgressID = "egress_other" },
		"no-sandbox":        func(i *ExitIPInfo) { i.SandboxID = "" },
		"no-line":           func(i *ExitIPInfo) { i.EgressID = "" },
		"wrong-protocol":    func(i *ExitIPInfo) { i.ProxyKind = "http" },
		"no-proxy":          func(i *ExitIPInfo) { i.Endpoint = "" },
		"remote-proxy":      func(i *ExitIPInfo) { i.Endpoint = "192.0.2.1:31443" },
		"vm-listener":       func(i *ExitIPInfo) { i.Endpoint = "127.0.0.1:31444" },
		"url":               func(i *ExitIPInfo) { i.Endpoint = "socks5://127.0.0.1:31443" },
		"not-probed":        func(i *ExitIPInfo) { i.Attempts = 0 },
		"invalid-count":     func(i *ExitIPInfo) { i.Attempts = -1 },
	} {
		t.Run(name, func(t *testing.T) { i := valid; mutate(&i); reject(t, sb, p, i) })
	}
	for _, ip := range []string{"", "bad-ip", "127.0.0.1", "192.168.1.43", "100.64.0.1", "198.18.0.1", "::ffff:198.19.255.255", "::ffff:100.127.255.255", "::1", "fe80::1", "2001:2::1"} {
		t.Run("invalid-ip-"+ip, func(t *testing.T) { i := valid; i.IP = ip; reject(t, sb, p, i) })
	}
}

// Use the same staggered request plan as browserOpenProbe, without opening
// sockets. The fourth provider takes 18.7s after the first three stall.
func TestBrowserOpen43SlowHTTPS(t *testing.T) {
	for _, tc := range []struct {
		name     string
		elapsed  time.Duration
		attempts int
		pass     bool
	}{
		{"slow", 24700 * time.Millisecond, 4, true},
		{"vless-late", 40809 * time.Millisecond, 5, true},
		{"vless-recovery", 18500 * time.Millisecond, 5, true},
		{"vless-fast", 100 * time.Millisecond, 1, true},
		{"vless-denied", 0, 1, false},
		{"vless-down", 44 * time.Second, 5, false},
		{"vless-short", 9 * time.Second, 4, false},
		{"timeout", 26 * time.Second, 4, false},
		{"parent-deadline", 9 * time.Second, 4, false},
		{"forbidden", 0, 1, false},
		{"tls-error", 0, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sb, p, info := browserOpen43Fixture()
				budget := browserExitDiagnosticBudget
				vless := strings.HasPrefix(tc.name, "vless-")
				if vless {
					budget = slowManualExitBudget
				}
				if tc.name == "parent-deadline" || tc.name == "vless-short" {
					budget = tc.elapsed
				}
				ctx, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				timing := manualBrowserExitTiming(ctx)
				delay := 18700 * time.Millisecond
				if vless {
					timing = vlessBrowserOpenTiming(ctx)
					delay = 34809 * time.Millisecond
				}
				var joined atomic.Int32
				client := &http.Client{Timeout: timing.request, Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
					defer joined.Add(1)
					if req.URL.Scheme != "https" {
						return nil, errors.New("unexpected protocol")
					}
					tr := httptrace.ContextClientTrace(req.Context())
					tr.TLSHandshakeStart()
					if tc.name == "tls-error" {
						return nil, errors.New("x509: certificate signed by unknown authority")
					}
					verified := tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{}}}
					if tc.name == "vless-fast" {
						time.Sleep(100 * time.Millisecond)
						tr.TLSHandshakeDone(verified, nil)
						return exitBody12(`{"ip":"203.0.113.43","country":"US"}`)
					}
					if tc.name == "vless-recovery" && req.URL.Host == "icanhazip.com" {
						time.Sleep(2500 * time.Millisecond)
						tr.TLSHandshakeDone(verified, nil)
						return exitBody12("203.0.113.43\n")
					}
					if tc.name == "forbidden" || tc.name == "vless-denied" {
						tr.TLSHandshakeDone(verified, nil)
						resp, _ := exitBody12("203.0.113.43")
						resp.StatusCode = http.StatusForbidden
						return resp, nil
					}
					if (tc.name == "slow" || tc.name == "vless-late") && req.URL.String() == "https://ifconfig.me/ip" {
						select {
						case <-time.After(delay):
							tr.TLSHandshakeDone(verified, nil)
							return exitBody12("203.0.113.43\n")
						case <-req.Context().Done():
						}
					}
					<-req.Context().Done()
					return nil, req.Context().Err()
				})}
				var m nodeMeasurements
				start := time.Now()
				result, n, err := timing.measure(ctx, client, &m)
				elapsed := time.Since(start)
				d := m.snapshot(false, err)
				info.Diagnostics, info.Attempts, info.DurationMS = d, n, elapsed.Milliseconds()
				info.IP, info.OK = result.IP, err == nil
				if err != nil {
					info.ErrorClass = classifyProxyTransportError(err, "")
					info.Error = "fixture-sensitive"
				}
				gate := browserOpenExitGate(sb, p, info)
				if (gate == nil) != tc.pass || (err == nil) != tc.pass || n != tc.attempts || int(joined.Load()) != n || elapsed != tc.elapsed || len(d.Sources) != n {
					t.Fatalf("gate=%v error=%v attempts=%d joined=%d elapsed=%s diagnostics=%+v", gate, err, n, joined.Load(), elapsed, d)
				}
				switch tc.name {
				case "slow", "vless-late":
					if info.IP != "203.0.113.43" || !d.TLSVerified || d.HTTPStatus != http.StatusOK || d.Sources[3].Provider != "ifconfig.me" || d.Sources[3].ElapsedMS != delay.Milliseconds() {
						t.Fatalf("wrong successful response: %+v", d)
					}
				case "timeout", "parent-deadline", "vless-down", "vless-short":
					if !errors.Is(err, context.DeadlineExceeded) || info.ErrorClass != ErrClassTimeout {
						t.Fatalf("expected deadline, got %v (%s)", err, info.ErrorClass)
					}
				case "vless-recovery":
					if !d.TLSVerified || d.Sources[4].Provider != "icanhazip.com" || d.CancelledReads != 4 {
						t.Fatalf("not an independent verified read: %+v", d)
					}
				case "forbidden", "vless-denied":
					if d.Sources[0].HTTPStatus != http.StatusForbidden {
						t.Fatalf("wrong refusal: %+v", d)
					}
				case "tls-error":
					if info.ErrorClass != ErrClassTLS {
						t.Fatalf("expected TLS rejection, got %v (%s)", err, info.ErrorClass)
					}
				}
			})
		})
	}
}
