package sbx

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDesktopTunnelArmAuthorizationWait(t *testing.T) {
	for _, tt := range []struct {
		eligible, pending bool
		window            int
		accepted          int64
		want              bool
	}{
		{false, true, 0, 0, false}, {true, false, 0, 0, false},
		{true, true, 1, 0, false}, {true, true, 0, 1, false},
		{true, true, 0, 0, true},
	} {
		wait := armLaunchWait{eligible: tt.eligible}
		if wait.extend(tt.pending, tt.window, tt.accepted) != tt.want || wait.extend(tt.pending, tt.window, tt.accepted) {
			t.Fatalf("invalid permission wait for %+v", tt)
		}
	}
}

func TestDesktopTunnelBoundariesArmRestore(t *testing.T) {
	for _, scenario := range []string{"foreground", "hidden", "stale-id", "exit", "replaced", "relay-lost", "wrong-owner"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			create := func() *DesktopSession {
				return &DesktopSession{SandboxID: "a", State: DesktopStateRunning, PID: 77, StartedMS: 123,
					relay: &desktopTunnel{ctx: ctx}}
			}
			a, b := create(), create()
			b.SandboxID, b.PID = "b", 88
			svc := &Service{desktops: map[string]*DesktopSession{"a": a, "b": b}}
			ev := desktopRouteEvidence{MainPID: a.PID, MainStarted: a.StartedMS}
			if scenario == "stale-id" {
				ev.MainStarted++
			}
			calls := 0
			got := svc.restoreArmSession("a", ev, func(current *DesktopSession) bool {
				return current == a && scenario != "wrong-owner"
			}, func(pid int) bool {
				calls++
				if pid != a.PID || !svc.desktopMu.TryLock() {
					t.Fatal("activation targeted a different sandbox or blocked other sessions")
				}
				defer svc.desktopMu.Unlock()
				switch scenario {
				case "relay-lost":
					cancel()
				case "exit":
					a.State = DesktopStateStopping
				case "replaced":
					svc.desktops["a"] = create()
				}
				return scenario != "hidden"
			})
			if got != (scenario == "foreground") || (calls == 0) != (scenario == "stale-id" || scenario == "wrong-owner") ||
				calls > 1 || svc.desktops["b"] != b || b.State != DesktopStateRunning {
				t.Fatalf("unexpected restore success=%t, activations=%d", got, calls)
			}
		})
	}
}

func TestDesktopTunnelBoundariesArmActivationDelay(t *testing.T) {
	for _, scenario := range []string{"delayed", "late-focus", "still-hidden", "changed-pid", "lost-during-wait"} {
		t.Run(scenario, func(t *testing.T) {
			start := int64(123)
			var elapsed time.Duration
			activations := 0
			delay := 750 * time.Millisecond
			if scenario == "late-focus" {
				delay = 2600 * time.Millisecond
			}
			got := confirmMacDesktopRestore(func() int64 { return start }, func(action int) int {
				if action == 1 {
					activations++
					return 1
				}
				if elapsed >= delay && scenario != "still-hidden" && scenario != "lost-during-wait" {
					if scenario == "changed-pid" {
						start++
					}
					return 1
				}
				return 0
			}, func(d time.Duration) {
				elapsed += d
				if scenario == "lost-during-wait" && elapsed >= 2*time.Second {
					start++
				}
			})
			if (got == 1) != (scenario == "delayed" || scenario == "late-focus") || activations != 1 ||
				elapsed > 3200*time.Millisecond || scenario == "lost-during-wait" && elapsed > 2*time.Second {
				t.Fatalf("foreground result=%d attempts=%d elapsed=%v", got, activations, elapsed)
			}
		})
	}
}

func TestDesktopTunnelBoundariesArmClose(t *testing.T) {
	for _, tc := range []struct {
		name, initial, want string
		lost, exited        bool
	}{
		{"live-cancel", DesktopStateRunning, DesktopStateRunning, false, false},
		{"lost-route", DesktopStateRunning, DesktopStateStopping, true, false},
		{"interrupted-start", DesktopStateStarting, DesktopStateStopping, false, false},
		{"retry", DesktopStateStopping, DesktopStateStopping, true, false},
		{"exited", DesktopStateRunning, DesktopStateStopped, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a := &DesktopSession{State: tc.initial, relay: &desktopTunnel{ctx: ctx}}
			op, first := beginArmDesktopClose(a)
			if !first {
				t.Fatal("new request was not the owner")
			}
			a.State = DesktopStateStopping
			other := &DesktopSession{State: DesktopStateStopped}
			independent, fresh := beginArmDesktopClose(other)
			if !fresh || independent == op {
				t.Fatal("different sessions shared a close request")
			}
			independent.finish(other, DesktopStateRunning, nil)
			duplicate, fresh := beginArmDesktopClose(a)
			if fresh || duplicate != op {
				t.Fatal("duplicate operation could issue a second termination request")
			}
			aborted, stop := context.WithCancel(t.Context())
			stop()
			if !errors.Is(duplicate.wait(aborted), context.Canceled) {
				t.Fatal("joining caller could not cancel its own wait")
			}
			if tc.lost {
				cancel()
			}
			var result error = ErrWorkbenchDesktopUnverified
			if tc.exited {
				result = nil
				a.State = DesktopStateStopped
			}
			op.finish(a, tc.initial, result)
			if duplicate.wait(t.Context()) != result || a.State != tc.want ||
				(a.LastError != "") != (tc.want == DesktopStateStopping) {
				t.Fatalf("unexpected completion: state %q, last error %q", a.State, a.LastError)
			}
			retry, fresh := beginArmDesktopClose(a)
			if !fresh || retry == op {
				t.Fatal("completed close prevented retry")
			}
			a.State = DesktopStateStopped
			retry.finish(a, tc.want, nil)
			if a.LastError != "" {
				t.Fatal("stale error survived successful retry")
			}
		})
	}
}
