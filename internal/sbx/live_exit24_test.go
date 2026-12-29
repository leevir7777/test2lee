package sbx

import (
	"context"
	"testing"
	"time"
)

// The temporary service never calls a real node. Its per-sandbox listener is
// absent so the only possible path to a successful IP would be a stale cache.
func TestLiveExit24RejectOldSnapshot(t *testing.T) {
	for _, kind := range []string{"switch", "stopped", "expired", "wrong box", "same line new revision"} {
		t.Run(kind, func(t *testing.T) {
			s := rc7TestService(t)
			rc7SetHooks(t, s)
			sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
			key := "sb:" + sb.ID
			rc7EgressNodeProbeHook = func(context.Context, *Service, string) ExitIPInfo { return ExitIPInfo{Error: "offline fixture"} }
			info := ExitIPInfo{SandboxID: sb.ID, EgressID: sb.CustomEgressID, IP: "192.0.2.38", OK: true, Source: "sandbox-strict", CheckedAt: now()}
			ticket, ok := s.beginExitRead(t.Context(), sb)
			if !ok || !s.finishExitRead(t.Context(), sb, ticket, info) {
				t.Fatal("failed to seed real route cache")
			}
			if value, fresh := s.cachedExit(key); !fresh || value.IP != info.IP {
				t.Fatal("missing seeded result")
			}
			switch kind {
			case "wrong box":
				s.exitMu.Lock()
				entry := s.exitCache[key]
				entry.info.SandboxID = "different"
				s.exitCache[key] = entry
				s.exitMu.Unlock()
			case "switch":
				sb.CustomEgressID = "eg_next"
				r34must(t, s.Store.SaveSandbox(sb))
			case "stopped":
				sb.Status = StatusStopped
				r34must(t, s.Store.SaveSandbox(sb))
			case "expired":
				s.exitMu.Lock()
				e := s.exitCache[key]
				e.expires = time.Now().Add(-time.Minute)
				s.exitCache[key] = e
				s.exitMu.Unlock()
			case "same line new revision":
				r34must(t, s.Store.SetSetting("line_rev:"+sb.ID, "2"))
			}
			if kind == "stopped" {
				got := s.probeSandboxExit(t.Context(), sb)
				if got.OK || got.IP != "" {
					t.Fatal("stopped box returned prior successful exit")
				}
				return
			}
			// Do not start asynchronous work in the baseline read.
			if s.exitProbeRunning(key) {
				t.Fatal("unexpected active fixture")
			}
			defer s.exitProbeDone(key)
			result, err := s.LiveExit(t.Context(), sb.ID)
			r34must(t, err)
			if result.Exit.OK || result.Exit.IP != "" || result.BySandbox[sb.ID].OK {
				t.Fatal("stale or unowned IP reported as current")
			}
		})
	}
}

func TestLiveExit24CurrentGeneration(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	ctx := t.Context()
	sample := ExitIPInfo{SandboxID: sb.ID, EgressID: sb.CustomEgressID, ErrorClass: ErrClassProxyAbsent, Error: "test"}
	for _, kind := range []string{"revision", "status", "kernel", "port", "process", "newer", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			a, ok := s.beginExitRead(ctx, sb)
			if !ok || !s.finishExitRead(ctx, sb, a, sample) {
				t.Fatal("baseline cache write")
			}
			if v, fresh := s.currentSandboxExit(ctx, sb); !fresh || v.Error != sample.Error {
				t.Fatal("valid same-route observation discarded")
			}
			b, ok := s.beginExitRead(ctx, sb)
			if !ok {
				t.Fatal("read")
			}
			key := "sb:" + sb.ID
			switch kind {
			case "revision":
				r34must(t, s.Store.SetSetting("line_rev:"+sb.ID, "35"))
			case "status":
				stopped := *sb
				stopped.Status = StatusStopped
				r34must(t, s.Store.SaveSandbox(&stopped))
				defer func() { r34must(t, s.Store.SaveSandbox(sb)) }()
			case "kernel":
				r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox))
			case "process", "port":
				s.exitMu.Lock()
				e := s.exitCache[key]
				if kind == "process" {
					e.route.Proxy.Process = trafficInstance{PID: 88, StartedMS: 456}
				} else {
					e.route.Proxy.Socks = 27977
				}
				s.exitCache[key] = e
				*b = e.route
				s.exitMu.Unlock()
			case "newer":
				n, ok := s.beginExitRead(ctx, sb)
				newer := sample
				newer.Error = "newer"
				if !ok || !s.finishExitRead(ctx, sb, n, newer) || s.finishExitRead(ctx, sb, b, sample) {
					t.Fatal("blocked newer read or accepted old result")
				}
				if v, fresh := s.currentSandboxExit(ctx, sb); !fresh || v.Error != "newer" {
					t.Fatal("newer result lost")
				}
				return
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				if s.finishExitRead(c, sb, b, sample) {
					t.Fatal("cancelled read published")
				}
				return
			}
			if _, fresh := s.currentSandboxExit(ctx, sb); fresh || s.finishExitRead(ctx, sb, b, sample) {
				t.Fatal("stale observation reused or accepted")
			}
		})
	}
}
func TestLiveExit24RejectLateProbe(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	rc7EgressNodeProbeHook = func(_ context.Context, _ *Service, id string) ExitIPInfo {
		s.invalidateSandboxExit(sb.ID)
		return ExitIPInfo{EgressID: id, IP: "192.0.2.11", OK: true}
	}
	got := s.probeSandboxExit(t.Context(), sb)
	if _, ok := s.cachedExit("sb:" + sb.ID); ok || got.NodeReachable || got.NodeIP != "" {
		t.Fatal("invalidated observation was returned or cached after the route changed")
	}
}
