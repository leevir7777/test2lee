package sbx

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// Exercise Service.start through the same beforeLogin gate as a real boot.
// Stop at the simulated listener so no host-key read, WSL, SSH, or proxy
// process can be reached. Keep ownership checks independent of cleanup.
func TestSSHGuard42StartupOrder(t *testing.T) {
	for _, tc := range []struct {
		name               string
		order              string
		hold, proxy, agent bool
	}{
		{"boot", "boot", false, false, false},
		{"resources", "boot resources", true, false, false},
		{"keys", "boot resources", true, false, false},
		{"proxy", "boot resources proxy", true, false, false},
		{"firewall", "boot resources proxy firewall", true, true, false},
		{"cancel-after-firewall", "boot resources proxy firewall", true, true, true},
		{"login", "boot resources proxy firewall login", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFeatureService(t)
			s.Paths.Roaming = t.TempDir()
			sb := newFeatureSandbox(t, s, "")
			ports := Ports{SSH: 32222, VMSocks: 31111, BrowserSocks: 31222, ClashAPI: 31888, Debug: 32555}
			if err := s.Paths.savePorts(sb.ID, ports); err != nil {
				t.Fatal(err)
			}
			if tc.name == "keys" {
				if err := s.Store.SetSetting(sshSyncKey+sb.ID, "invalid"); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var order []string
			fault := errors.New("fixture boundary")
			step := func(name string) error {
				order = append(order, name)
				if tc.name == name {
					return fault
				}
				return nil
			}
			original := stopProxyAtFn
			stopProxyAtFn = func(string) error { return nil }
			t.Cleanup(func() { stopProxyAtFn = original })
			attempt := &startAttempt{admission: ResourceAdmission{MinCPUs: 1}, peerPorts: []int{31991, 31992}}
			s.runtime = &Runtime{
				Paths:    s.Paths,
				startFn:  func(context.Context, *Sandbox, io.Writer) error { return step("boot") },
				scriptFn: func(*Sandbox, string) (string, error) { return measured42, step("resources") },
				ensureGuestAgentFn: func(box *Sandbox, peers ...int) error {
					if box != sb || !slices.Equal(peers, []int{31991, 31992}) {
						t.Fatal("wrong guest or peer snapshot")
					}
					if !attempt.holdCreated || !attempt.proxyStarted || attempt.guestAgentStarted {
						t.Fatal("incorrect receipt before guest readiness")
					}
					if tc.name == "cancel-after-firewall" {
						cancel()
					}
					return step("firewall")
				},
				publishLoginFn: func(box *Sandbox) error {
					if box != sb || !attempt.guestAgentStarted {
						t.Fatal("login published before the guest firewall was ready")
					}
					order = append(order, "login")
					return fault // Always stop before Runtime.HostKey, even on a regression.
				},
			}
			s.startProxyHook = func(context.Context, *Sandbox, func(string)) error { return step("proxy") }
			err := s.start(ctx, sb, func(string) {}, attempt)
			if err == nil || strings.Join(order, " ") != tc.order {
				t.Fatalf("order=%v want=%s, err=%v", order, tc.order, err)
			}
			switch tc.name {
			case "cancel-after-firewall":
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case "resources":
				if !strings.Contains(err.Error(), "无法读取沙箱资源") {
					t.Fatal(err)
				}
			case "keys":
				if !strings.Contains(err.Error(), "SSH 同步记录损坏") {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, fault) {
					t.Fatal(err)
				}
			}
			if attempt.holdCreated != tc.hold || attempt.proxyStarted != tc.proxy || attempt.guestAgentStarted != tc.agent {
				t.Fatalf("wrong cleanup receipt: hold=%v proxy=%v guest=%v", attempt.holdCreated, attempt.proxyStarted, attempt.guestAgentStarted)
			}
		})
	}
}
