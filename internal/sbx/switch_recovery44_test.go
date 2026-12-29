package sbx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// No sockets or external clocks. Each reply delay is relative to the start
// of that request. Omitted providers stall until cancellation.
func TestSwitchRecovery44(t *testing.T) {
	urls := [...]string{"https://ipinfo.io/json", "https://api.ipify.org", "https://ip.me/", "https://ifconfig.me/ip", "https://icanhazip.com/"}
	const (
		ip    = "203.0.113.44"
		ipv6  = "2001:db8::44"
		other = "203.0.113.45"
	)
	type reply struct {
		delayMS int64
		value   string
	}
	type plan map[int]reply
	for _, tc := range []struct {
		name               string
		replies            plan
		calls, valid       int
		wantIP             string
		wantErr            error
		elapsedMS          int64
		cancelMS, parentMS int64
		automatic          bool
	}{
		{name: "quick", replies: plan{0: {4, ip}, 1: {5, ip}}, calls: 2, valid: 2, wantIP: ip},
		{name: "first-three", replies: plan{0: {3200, ipv6}, 1: {2100, ip}, 2: {1000, ip}}, calls: 3, valid: 3, wantIP: ip, elapsedMS: 3500},
		{name: "original-late", replies: plan{0: {34800, ip}, 2: {33100, ip}}, calls: 5, valid: 2, wantIP: ip, elapsedMS: 35600},
		{name: "recovery-pair", replies: plan{3: {18000, ipv6}, 4: {18200, ipv6}}, calls: 5, valid: 2, wantIP: ipv6, elapsedMS: 26950},
		{name: "last-pair-slow", replies: plan{3: {34606, ip}, 4: {34809, ip}}, calls: 5, valid: 2, wantIP: ip, elapsedMS: 43559},
		{name: "fourth-completes", replies: plan{0: {7100, ip}, 3: {400, ip}}, calls: 4, valid: 2, wantIP: ip, elapsedMS: 7900},
		{name: "single-not-enough", replies: plan{0: {9800, ip}}, calls: 5, valid: 1, wantErr: context.DeadlineExceeded, elapsedMS: 44000},
		{name: "different-families", replies: plan{0: {8900, ip}, 3: {8100, ipv6}}, calls: 5, valid: 2, wantErr: context.DeadlineExceeded, elapsedMS: 44000},
		{name: "late-conflict", replies: plan{0: {34800, ip}, 3: {27800, other}, 4: {29100, ip}}, calls: 5, valid: 2, wantErr: errConflictingExit, elapsedMS: 35300},
		{name: "earlier-timeout", replies: plan{0: {3300, "timeout"}, 1: {2500, ip}, 2: {3600, "invalid"}, 3: {60, "timeout"}, 4: {1100, ip}}, calls: 5, valid: 2, wantIP: ip, elapsedMS: 9850},
		{name: "invalid-only", replies: plan{0: {20, "198.18.0.1"}, 1: {30, "192.168.1.1"}, 2: {40, "invalid"}}, calls: 3},
		{name: "invalid-fallback", replies: plan{3: {1100, "198.19.0.1"}, 4: {1300, ip}}, calls: 5, valid: 1, wantErr: context.DeadlineExceeded, elapsedMS: 44000},
		{name: "refused", replies: plan{0: {9, "denied"}}, calls: 1, wantErr: exitHTTPError(403), elapsedMS: 9},
		{name: "late-refusal", replies: plan{0: {5300, ip}, 3: {600, "denied"}}, calls: 4, valid: 1, wantErr: exitHTTPError(403), elapsedMS: 8100},
		{name: "tls", replies: plan{0: {6, "untrusted"}}, calls: 1, elapsedMS: 6},
		{name: "cancel-early", calls: 1, cancelMS: 800, wantErr: context.Canceled, elapsedMS: 800},
		{name: "cancel-between-fallbacks", calls: 4, cancelMS: 8200, wantErr: context.Canceled, elapsedMS: 8200},
		{name: "short-parent", calls: 3, parentMS: 7000, wantErr: context.DeadlineExceeded, elapsedMS: 7000},
		{name: "automatic-unchanged", calls: 3, automatic: true, wantErr: context.DeadlineExceeded, elapsedMS: 22000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.parentMS != 0 {
					var done context.CancelFunc
					ctx, done = context.WithTimeout(ctx, time.Duration(tc.parentMS)*time.Millisecond)
					defer done()
				}
				if tc.cancelMS != 0 {
					timer := time.AfterFunc(time.Duration(tc.cancelMS)*time.Millisecond, cancel)
					defer timer.Stop()
				}
				timing := manualVLESSSelectionTiming(ctx)
				if tc.automatic {
					timing = xrayAdmissionTiming(ctx)
					timing.confirm = true
					if timing.budget != 22*time.Second || timing.request != 22*time.Second || timing.handshake != 21*time.Second {
						t.Fatal("automatic deadlines changed")
					}
				} else if !timing.confirm || timing.handshake != timing.budget || timing.request != timing.budget || timing.budget > 44*time.Second || (tc.parentMS == 0 && timing.budget != 44*time.Second) {
					t.Fatal("wrong manual confirmation policy")
				}
				start := time.Now()
				var joins atomic.Int32
				var calls [len(urls)]atomic.Int32
				var starts [len(urls)]atomic.Int64
				client := &http.Client{Timeout: timing.request, Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
					defer joins.Add(1)
					index := slices.Index(urls[:], req.URL.String())
					if index < 0 || req.Method != http.MethodGet || calls[index].Add(1) != 1 {
						t.Errorf("unexpected or replayed request %q", req.URL.String())
						return nil, errors.New("unexpected request")
					}
					starts[index].Store(time.Since(start).Milliseconds())
					tr := httptrace.ContextClientTrace(req.Context())
					tr.TLSHandshakeStart()
					r, ok := tc.replies[index]
					if !ok {
						<-req.Context().Done()
						return nil, req.Context().Err()
					}
					select {
					case <-req.Context().Done():
						return nil, req.Context().Err()
					case <-time.After(time.Duration(r.delayMS) * time.Millisecond):
					}
					if r.value != "untrusted" {
						tr.TLSHandshakeDone(tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{}}}, nil)
					}
					switch r.value {
					case "timeout":
						return nil, context.DeadlineExceeded
					case "denied":
						resp, _ := exitBody12(ip)
						resp.StatusCode = http.StatusForbidden
						return resp, nil
					case "untrusted":
						return nil, errors.New("x509: certificate signed by unknown authority")
					}
					if index == 0 {
						return exitBody12("{\"ip\":\"" + r.value + "\"}")
					}
					return exitBody12(r.value + "\n")
				})}
				var m nodeMeasurements
				result, n, err := timing.measure(ctx, client, &m)
				d := m.snapshot(false, err)
				elapsed := time.Since(start).Milliseconds()
				if result.IP != tc.wantIP || (err == nil) != (tc.wantIP != "") || tc.wantErr != nil && !errors.Is(err, tc.wantErr) || n != tc.calls || int(joins.Load()) != n || tc.elapsedMS != 0 && elapsed != tc.elapsedMS {
					t.Fatalf("ip=%q err=%v requests=%d finished=%d elapsed_ms=%d sources=%+v", result.IP, err, n, joins.Load(), elapsed, d.Sources)
				}
				if tc.name == "tls" && classifyProxyTransportError(err, "") != ErrClassTLS {
					t.Fatalf("wrong TLS outcome: %v", err)
				}
				if !tc.automatic && len(d.Sources) != n {
					t.Fatalf("missing source diagnostics: %+v", d)
				}
				valid := 0
				for i := 0; i < n; i++ {
					if calls[i].Load() != 1 {
						t.Fatalf("missing provider %d", i)
					}
					if tc.elapsedMS != 0 && tc.parentMS == 0 {
						want := [...]int64{0, 1250, 2500, 7500, 8750}
						if got := starts[i].Load(); got != want[i] {
							t.Fatalf("provider %d started at %d ms, want %d", i, got, want[i])
						}
					}
					if tc.automatic {
						continue
					}
					s := d.Sources[i]
					host, _, _ := strings.Cut(strings.TrimPrefix(urls[i], "https://"), "/")
					if s.Provider != host || s.Result == "" {
						t.Fatalf("wrong provider %d: %+v", i, s)
					}
					if s.Result == "ok" {
						valid++
						if s.HTTPStatus != http.StatusOK || s.ElapsedMS != tc.replies[i].delayMS {
							t.Fatalf("response accounting: %+v", s)
						}
					}
				}
				if !tc.automatic {
					summary := lineVerification(ExitIPInfo{Diagnostics: d, DurationMS: elapsed})
					if summary == nil || summary.Valid != tc.valid || summary.Attempts != n || summary.DurationMS != elapsed {
						t.Fatalf("wrong verification summary %+v", summary)
					}
				}
				if valid != tc.valid {
					t.Fatalf("got %d valid responses, want %d: %+v", valid, tc.valid, d.Sources)
				}
			})
		})
	}
}
