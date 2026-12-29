package sbx

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestCLIRepairReply(t *testing.T) {
	repaired := time.Now()
	proc := trafficInstance{PID: 123, StartedMS: 1234}
	route := liveExitRoute{ID: "test", Revision: 11, Proxy: liveProxyIdentity{Process: proc}}
	grant := cliGrant{host: "172.19.64.1", guest: "172.19.70.31", port: 52136, process: proc}
	proof := cliProof{source: "source", route: claudeTerminalRoute{live: route}, boot: "boot", host: grant.host, port: grant.port}
	old := cliCheck{route: route, proof: proof, grant: &grant}
	fresh := cliCheck{route: route, proof: proof, start: repaired.Add(time.Millisecond)}
	fresh.result = ClaudeNetworkProbe{
		State: "upstream_unreachable", ProxyReachable: true, ProxyAuthRequired: true,
		Detail: "API timed out", ErrorClass: ErrClassTimeout, Attempts: 3,
	}
	for _, tc := range []struct {
		name string
		edit func(*cliCheck)
		want int
	}{
		{"upstream timeout", func(*cliCheck) {}, 407},
		{"TLS error", func(c *cliCheck) { c.result.State = "tls_failed" }, 407},
		{"auth error", func(c *cliCheck) { c.result.State = "proxy_auth_failed" }, 407},
		{"API rejected", func(c *cliCheck) { c.result.State = "origin_rejected" }, 407},
		{"passed", func(c *cliCheck) {
			c.result = ClaudeNetworkProbe{State: "proxy_ok", ProxyReachable: true, ProxyAuthRequired: true, ProxyAuthOK: true, APIHTTPStatus: 405}
		}, 407},
		{"in flight", func(c *cliCheck) { c.start = repaired.Add(-time.Second) }, 0},
		{"different proxy", func(c *cliCheck) { c.route.Proxy.Process.StartedMS++ }, 0},
		{"new route", func(c *cliCheck) { c.route.Revision++ }, 0},
		{"new config", func(c *cliCheck) { c.key[0]++ }, 0},
		{"new boot", func(c *cliCheck) { c.proof.boot = "other" }, 0},
		{"new generation", func(c *cliCheck) { c.proof.source = "other" }, 0},
		{"new port", func(c *cliCheck) { c.proof.port++ }, 0},
		{"unverified proxy", func(c *cliCheck) { c.result.ProxyReachable = false }, 0},
		{"timeout again", func(c *cliCheck) { c.result.State = "guest_proxy_unreachable" }, 0},
		{"new candidate", func(c *cliCheck) { c.grant = &grant }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := fresh
			tc.edit(&next)
			original := next.result
			reply := cliRepairReply(&old, &next, repaired)
			if !reflect.DeepEqual(reply.ClaudeNetworkProbe, original) || !reflect.DeepEqual(original, next.result) {
				t.Fatal("network decision or cached result changed")
			}
			data, err := json.Marshal(reply)
			var raw map[string]any
			if err != nil || json.Unmarshal(data, &raw) != nil || raw["state"] != original.State {
				t.Fatalf("unexpected response %s", data)
			}
			if _, present := raw["wsl_proxy_challenge"]; present != (tc.want != 0) || reply.WSLProxyChallenge != tc.want {
				t.Fatalf("unexpected local evidence %s", data)
			}
		})
	}
	if cliRepairReply(nil, &fresh, repaired).WSLProxyChallenge != 0 ||
		cliRepairReply(&old, &fresh, time.Time{}).WSLProxyChallenge != 0 {
		t.Fatal("ordinary network check reported a repair")
	}
	grant.host = "172.19.64.2"
	if cliRepairReply(&old, &fresh, repaired).WSLProxyChallenge != 0 {
		t.Fatal("evidence for the wrong target")
	}
}
