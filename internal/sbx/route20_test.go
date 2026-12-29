package sbx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNodeExitRead20(t *testing.T) {
	t.Run("bounded-stall", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 640*time.Millisecond)
		defer cancel()
		var ended atomic.Int32
		client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Host {
			case "ipinfo.io":
				<-r.Context().Done()
				ended.Add(1)
				return nil, r.Context().Err()
			case "api.ipify.org":
				return exitBody12("203.0.113.5")
			}
			return nil, errors.New("unexpected provider")
		})}
		ip, n, e := nodeExitRead(ctx, client)
		if e != nil || n != 2 || ip.IP != "203.0.113.5" || ended.Load() != 1 {
			t.Fatalf("budget, termination or fallback mismatch n=%d err=%v", n, e)
		}
	})
	for _, tc := range []struct {
		name    string
		code, n int
	}{
		{"rate-limited", 429, 2}, {"transient", 503, 2}, {"proxy-auth", 407, 1}, {"authorization", 401, 1}, {"denied", 403, 1}, {"redirect", 302, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first atomic.Int32
			client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "ipinfo.io" {
					first.Add(1)
					return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				if r.URL.Host != "api.ipify.org" {
					t.Errorf("unexpected provider")
				}
				return exitBody12("203.0.113.6")
			})}
			info, n, e := nodeExitRead(t.Context(), client)
			if n != tc.n || (tc.n == 1) != (e != nil) || tc.n == 2 && info.IP != "203.0.113.6" || tc.code != 503 && first.Load() != 1 {
				t.Errorf("n=%d primary=%d err=%v", n, first.Load(), e)
			}
		})
	}
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "::1", "<html>no</html>"} {
		client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) { return exitBody12(raw) })}
		if _, n, e := nodeExitRead(t.Context(), client); n != 3 || e == nil {
			t.Error("accepted non-public IP or invalid response")
		}
	}
}
func TestCancelledNodeExit20(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rc7EgressNodeProbeHook = func(context.Context, *Service, string) ExitIPInfo {
		cancel()
		return ExitIPInfo{OK: true, IP: "203.0.113.6"}
	}
	if v := s.probeEgressExit(ctx, "cancelled"); v.OK || v.ErrorClass != ErrClassCancelled {
		t.Errorf("cancellation hidden %q", v.ErrorClass)
	}
	if _, ok := s.cachedExit("eg:cancelled"); ok {
		t.Error("cancelled probe wrote cache")
	}
}
func TestGuestIPProviderQuota20(t *testing.T) {
	if !retryGuestExit(ErrClassUpstream, "curl: (22) The requested URL returned error: 429") {
		t.Fatal("IP provider quota disabled entire line")
	}
	for _, bad := range []string{"curl: (22) The requested URL returned error: 403", "CONNECT tunnel failed, response 429", "HTTP 429", "HTTP 407"} {
		if retryGuestExit(ErrClassUpstream, bad) {
			t.Error("retried refusal")
		}
	}
}
func TestNodeChoice20(t *testing.T) {
	pool := []*Egress{{ID: "first", Name: "sample", NodeLink: import20Link("one", 0, "")}, {ID: "second", Name: "sample", NodeLink: import20Link("two", 0, "")}, {ID: "third", Name: "DIRECT", NodeLink: import20Link("three", 0, "")}, {ID: "bad", Name: "invalid"}}
	for _, sing := range []bool{true, false} {
		for label, want := range map[string]string{"sample": "first", "sample (2)": "second", "DIRECT (2)": "third", "bad": "", "DIRECT": "", "invalid": ""} {
			if got := nodeChoiceID(pool, label, sing); got != want {
				t.Errorf("sing=%v label=%s got=%q", sing, label, got)
			}
		}
		if (nodeChoiceID(pool, "second", sing) == "second") != sing {
			t.Error("legacy ID lookup")
		}
	}
}
