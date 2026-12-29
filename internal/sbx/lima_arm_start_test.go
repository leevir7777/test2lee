package sbx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

func TestLimaARMServiceDeadline(t *testing.T) {
	sb := &Sandbox{ID: "sbx_0123456789abcdef", GuestProxyPassword: "test-only"}
	paths := Paths{Local: t.TempDir(), Roaming: t.TempDir()}
	ports := Ports{SSH: 24321, VMSocks: 24322}
	if err := paths.savePorts(sb.ID, ports); err != nil {
		t.Fatal(err)
	}
	cfg := NewGuestConfig(sb, ports, limaGateway)
	cfg.DedicatedNetwork, cfg.TunInterface, cfg.SourceID = true, limaArmTunName, "128:93"
	data, err := cfg.JSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                 string
		parent, wait, budget time.Duration
		want                 error
	}{
		{"late-but-ready", 2 * time.Minute, 40 * time.Second, 49 * time.Second, nil},
		{"one-window", 2 * time.Minute, 50 * time.Second, 49 * time.Second, context.DeadlineExceeded},
		{"short-parent", 52 * time.Second, 8 * time.Second, 6 * time.Second, context.DeadlineExceeded},
		{"cancel", 2 * time.Minute, 0, 49 * time.Second, context.Canceled},
		{"expired-before-heartbeat", 39 * time.Second, 0, 0, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, cancel := context.WithTimeout(t.Context(), tc.parent)
				defer cancel()
				r := &Runtime{Paths: paths, limaService: &Service{}}
				checks := 0
				r.guestContextFn = func(ctx context.Context, _ *Sandbox, _ string, script string) (string, error) {
					switch {
					case strings.Contains(script, "systemctl enable "+GuestAgentUnitName), strings.Contains(script, guestClearMarkerRemoveCmd):
						return "", nil
					case strings.Contains(script, "systemctl restart "+GuestAgentUnitName):
						time.Sleep(40 * time.Second)
						return "", nil
					case strings.Contains(script, "cat "+GuestRuntimeConfigPath):
						time.Sleep(3 * time.Second)
						return "source=" + cfg.SourceID + "\n" + string(data), nil
					case strings.Contains(script, "systemctl show --property=MainPID"):
						time.Sleep(3 * time.Second)
						return "boot\n91\n" + string(sbxguest.RenderState(sbxguest.NewState(cfg, "boot", 91))), nil
					case strings.Contains(script, "systemctl start lee-tun.service"):
						checks++
						end, ok := ctx.Deadline()
						if !ok || time.Until(end) != tc.budget {
							t.Fatalf("unexpected remaining tunnel budget %s", time.Until(end))
						}
						if tc.want == context.Canceled {
							cancel()
						}
						select {
						case <-time.After(tc.wait):
						case <-ctx.Done():
						}
						return "", nil
					}
					t.Fatal("unexpected guest command")
					return "", nil
				}
				var err error
				if r.armGuestNetwork() {
					err = r.startGuestAgentContext(parent, sb)
				} else {
					// Exercise the same readiness phase on a non-ARM test host.
					time.Sleep(40 * time.Second)
					err = r.waitLimaARMServices(parent, sb)
				}
				if !errors.Is(err, tc.want) || checks > 1 || (checks == 1) != (tc.budget > 0) {
					t.Fatalf("readiness error=%v checks=%d", err, checks)
				}
			})
		})
	}
}
