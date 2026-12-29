package sbx

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestSwitch40Corroboration(t *testing.T) {
	const echo = "203.0.113.51"
	for _, tt := range []struct {
		name, second, third string
		ok                  bool
		want                int
	}{
		{"two", echo, "", true, 2}, {"single", "", "", false, 3}, {"third", "", echo, true, 3},
		{"conflict", "203.0.113.52", echo, false, 2}, {"v6", "2001:4860:4860::8888", echo, true, 3},
		{"synthetic", "198.18.0.1", "", false, 3}, {"no_replay", "deny", echo, false, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var count atomic.Int32
			c := &http.Client{Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
				count.Add(1)
				answer := tt.second
				switch req.URL.Host {
				case "ipinfo.io":
					return exitBody12(`{"ip":"203.0.113.51","country":"US"}`)
				case "ip.me":
					answer = tt.third
				case "api.ipify.org":
				default:
					t.Error("unexpected endpoint")
				}
				if answer == "" {
					return nil, errors.New("connection interrupted")
				}
				if answer == "deny" {
					return nil, exitHTTPError(403)
				}
				return exitBody12(answer)
			})}
			timing := xrayAdmissionTiming(t.Context())
			timing.confirm = true
			var m nodeMeasurements
			ei, n, err := timing.measure(t.Context(), c, &m)
			if n != tt.want || int(count.Load()) != n || tt.ok != (err == nil) || tt.ok != (ei.IP == echo) || (!tt.ok && ei.IP != "") {
				t.Fatalf("requests=%d got=%t verified=%t", n, ei.IP != "", err == nil)
			}
		})
	}
}
func TestSwitch40CancelAndDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, cancel := context.WithTimeout(t.Context(), 1600*time.Millisecond)
		defer cancel()
		var alive atomic.Int32
		c := &http.Client{Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == "ipinfo.io" {
				return exitBody12(`{"ip":"203.0.113.51"}`)
			}
			alive.Add(1)
			defer alive.Add(-1)
			<-req.Context().Done()
			return nil, req.Context().Err()
		})}
		when := time.Now()
		timing := xrayAdmissionTiming(parent)
		timing.confirm = true
		result, n, err := timing.measure(parent, c, nil)
		if !errors.Is(err, context.DeadlineExceeded) || result.IP != "" || n != 3 || time.Since(when) != 1600*time.Millisecond || alive.Load() != 0 {
			t.Fatalf("deadline after partial confirmation: %v reads=%d", err, n)
		}
	})
}
func TestBypass40WholeRange(t *testing.T) {
	for _, v := range []string{"10.8.3.1/7", "172.16.0.1/11", "192.168.1.1/9", "127.0.0.1/1", "169.254.0.1/8", "::1/127", "fc00::1/6", "fe80::1/9", "::ffff:192.168.0.1/32", "224.0.0.42/23"} {
		if validateBypassRuleValue(v) == nil {
			t.Errorf("range not fully local %s", v)
		}
	}
	for _, v := range []string{"10.8.0.1/16", "192.168.0.1/16", "::1/128", "fe80::1/64", "fd00:2::1/48", "127.0.0.1/32", "224.0.0.5/24"} {
		if validateBypassRuleValue(v) != nil {
			t.Errorf("range fully local %s", v)
		}
	}
}
