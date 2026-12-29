package sbx

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func init() {
	// Deliberately include the DNS tunnel and loopback to test their
	// exclusion even if the fixture inventory is overbroad.
	fixtureGuestBindings = []string{"127.0.0.1", "172.20.0.1", "172.20.0.2", "10.255.255.254"}
}

func TestGuestRoute67OnlyVerifiedCandidates(t *testing.T) {
	for _, tc := range []struct{ name, mode, routes, want string }{
		{"missing", "nat", "", ""},
		{"no-mode", "", "", ""},
		{"old-wsl", "", "172.20.0.1", "172.20.0.1"},
		{"physical-router", "", "192.168.1.1", ""},
		{"physical-lan", "nat", "192.168.1.99", ""},
		{"dns-tunnel", "nat", "10.255.255.254", ""},
		{"loopback", "nat", "127.0.0.1", ""},
		{"mapped-ipv4", "nat", "::ffff:172.20.0.1", ""},
		{"ipv6", "nat", "fe80::1", ""},
		{"vpn-first", "nat", "192.168.1.1 172.20.0.2 172.20.0.1", "172.20.0.2"},
		{"mirror", "mirrored", "172.20.0.1", "127.0.0.1"},
		{"unexpected-mode", "none", "172.20.0.1", ""},
		{"duplicate", "nat", "172.20.0.1\n mode=mirrored", ""},
		{"injected", "nat\nmode=mirrored", "172.20.0.1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runtime{guestContextFn: func(context.Context, *Sandbox, string, string) (string, error) {
				return "mode=" + tc.mode + "\r\ngateway=" + tc.routes + "\r\n", nil
			}}
			got, err := r.GuestHostAddress(&Sandbox{})
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("got %q err=%v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestGuestRoute67NoRealProbeForLegacyFixture(t *testing.T) {
	r := &Runtime{rootExecFn: func(*Sandbox, string) (string, error) {
		t.Fatal("a non-cancellable root operation cannot verify a WSL route")
		return "", nil
	}}
	if host, err := r.GuestHostAddress(&Sandbox{}); err == nil || host != "" {
		t.Fatalf("unverified host %q", host)
	}
}

func TestGuestRoute67Shell(t *testing.T) {
	bash := os.Getenv("LEE_TEST_PROMPT_BASH")
	if bash == "" {
		t.Skip("supply isolated Bash")
	}
	for _, tc := range []struct{ name, mode, routes, resolver, want string }{
		{"multiple", "nat", "default via 192.168.1.1 dev vpn\ndefault via 172.20.0.1 dev eth0", "172.20.0.2", "172.20.0.1"},
		{"multipath", "nat", "default\n nexthop via 192.168.1.1 dev eth1\n nexthop via 172.20.0.2 dev eth0", "", "172.20.0.2"},
		{"onlink", "nat", "default dev tun0\ndefault via 172.20.0.1 dev eth0", "", "172.20.0.1"},
		{"verified-resolver", "nat", "", "172.20.0.2", "172.20.0.2"},
		{"virtio-verified", "VirtioProxy", "default via 172.20.0.1 dev eth0", "", "172.20.0.1"},
		{"virtio-lan", "virtioproxy", "default via 192.168.1.1 dev eth0", "172.20.0.1", ""},
		{"consomme-verified", "consomme", "default via 172.20.0.2 dev eth0", "", "172.20.0.2"},
		{"consomme-no-route", "consomme", "", "172.20.0.1", ""},
		{"router-resolver", "nat", "", "192.168.1.1", ""},
		{"tunnel-resolver", "nat", "", "10.255.255.254", ""},
		{"no-route", "nat", "", "", ""},
		{"mirrored", "Mirrored", "fail", "172.20.0.2", "127.0.0.1"},
		{"failed-command", "nat", "fail", "172.20.0.1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			dir := t.TempDir()
			r := &Runtime{guestContextFn: func(ctx context.Context, _ *Sandbox, _, script string) (string, error) {
				probe := strings.ReplaceAll(strings.ReplaceAll(script, "/usr/lib/wsl/lib", "./none"), "/etc/resolv.conf", "./resolver")
				cmd := exec.CommandContext(ctx, bash, "--noprofile", "--norc", "-s")
				cmd.Dir = dir
				cmd.Env = []string{"HOME=.", "PATH=/usr/bin:/bin", "LC_ALL=C", "MODE=" + tc.mode, "ROUTES=" + tc.routes, "NS=" + tc.resolver}
				cmd.Stdin = strings.NewReader("wslinfo(){ echo \"$MODE\"; }\nip(){ [ \"$ROUTES\" != fail ] && echo \"$ROUTES\"; }\necho \"nameserver $NS\" > resolver\n" + probe)
				out, err := cmd.Output()
				if (err != nil) != (tc.name == "failed-command") || ctx.Err() != nil {
					t.Fatalf("unexpected shell result: %v", err)
				}
				return string(out), err
			}}
			got, err := r.GuestHostAddressContext(ctx, &Sandbox{})
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("got %q err=%v, want %q", got, err, tc.want)
			}
		})
	}
}

// Only inspect explicitly selected, already-running distributions. The probe
// reads routing state and never opens a network socket or changes a service.
func TestGuestRoute67Live(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_ROUTE67_IDS"))
	if runtime.GOOS != "windows" || len(ids) == 0 {
		t.Skip("opt-in WSL route check")
	}
	r := &Runtime{}
	for i, id := range ids {
		sb := &Sandbox{ID: id}
		active, err := wsl2.RunningContext(t.Context())
		if err != nil || !slices.Contains(active, sb.DistroName()) {
			t.Fatal("requires an already-running Lee sandbox")
		}
		host, err := r.GuestHostAddressContext(t.Context(), sb)
		if err != nil || !slices.Contains(guestBindAddresses(), host) {
			t.Fatalf("guest %d route verification failed: %v", i+1, err)
		}
		t.Logf("guest %d verified; loopback=%t", i+1, host == "127.0.0.1")
	}
}
