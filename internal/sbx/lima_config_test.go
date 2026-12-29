package sbx

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
	"github.com/lima-vm/lima/v2/pkg/limayaml"
)

func TestLimaCancelledStartupLeavesNoWork(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := &Runtime{guestContextFn: func(context.Context, *Sandbox, string, string) (string, error) {
		t.Fatal("guest command ran after cancellation")
		return "", nil
	}}
	sb := &Sandbox{}
	_, hostErr := r.hostKeyContext(ctx, sb)
	for name, err := range map[string]error{
		"host key": hostErr,
		"login":    r.setupLoginContext(ctx, sb, 0),
		"locale":   r.applyLocaleTimezoneContext(ctx, sb),
		"agent":    r.installGuestAgentContext(ctx, sb),
	} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s ignored cancellation: %v", name, err)
		}
	}
}

func TestLimaProvisionStageOrdering(t *testing.T) {
	for _, tc := range []struct {
		name, missing, reply, failStage string
		ok, activated                   bool
	}{
		{"ready", "", "reply", "", true, true},
		{"not-tracked", "", "untracked", "回包方向", false, false},
		{"missing-tools", "missing=nft\nmissing=jq", "", "nft, jq", false, false},
		{"no-status", "", "unknown", "回包方向", false, false},
		{"no-hostname", "", "reply", "本机名映射", false, false},
		{"account-error", "", "reply", "初始化登录凭据", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := NewSandbox("test")
			sb.RootPassword, sb.WorkspacePassword = "private-root-fixture", "private-workspace-fixture"
			observing, synced, verified, activated := false, false, false, false
			var log bytes.Buffer
			r := &Runtime{guestContextFn: func(ctx context.Context, got *Sandbox, user, script string) (string, error) {
				end, bounded := ctx.Deadline()
				if got != sb || user != "root" || !bounded || time.Until(end) > 33*time.Second || strings.Contains(script, "apt-get") {
					t.Fatal("unexpected or unbounded preparation step")
				}
				switch {
				case strings.Contains(script, limaCheckImage):
					return tc.missing, nil
				case strings.Contains(script, limaLocalHostname):
					if tc.name == "no-hostname" {
						return "", nil
					}
					return "present", nil
				case strings.Contains(script, limaTrackControl):
					observing = true
				case strings.Contains(script, limaCheckControl):
					if !observing || !synced {
						t.Fatal("no separate control round trip")
					}
					verified = tc.reply == "reply"
					return tc.reply, nil
				case strings.Contains(script, limaActivateGuard):
					if !observing || !verified {
						t.Fatal("reply-only filter was activated too early")
					}
					activated = true
				case strings.Contains(script, limaStopTracking):
					observing = false
				case strings.Contains(script, "chpasswd"):
					if !activated {
						t.Fatal("password published without a firewall")
					}
					if tc.name == "account-error" {
						return script, errors.New("exit status 1")
					}
				case observing && strings.Contains(script, "id -u"):
					synced = true
				}
				return "", nil
			}}
			err := (limaBootstrap{r: r, sb: sb, log: &log}).prepare(t.Context(), 501)
			if (err == nil) != tc.ok || observing || activated != tc.activated || err != nil && !strings.Contains(err.Error(), tc.failStage) {
				t.Fatal("wrong stage", err, log.String())
			}
			if strings.Contains(log.String(), "private-") || err != nil && strings.Contains(err.Error(), "private-") {
				t.Fatal("logged account values")
			}
		})
	}
	if !strings.Contains(renderLimaLogin(NewSandbox("test"), 34567, "", ""), "BindsTo="+GuestAgentUnitName) {
		t.Fatal("login outlives guest service")
	}
	if strings.Contains(limaTrackControl, " accept") || strings.Contains(limaTrackControl, " drop") || !strings.Contains(limaTrackControl, "tcp sport 22 ct direction reply ct state established counter") {
		t.Fatal("control probe must only observe replies")
	}
}

func TestLimaRecoveryRequiresLoadedDedicatedConfig(t *testing.T) {
	sb := NewSandbox("guest")
	r := &Runtime{Paths: Paths{Local: t.TempDir(), Roaming: t.TempDir()}, limaService: &Service{}}
	ports, err := r.Paths.EnsurePorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewGuestConfig(sb, ports, limaGateway)
	cfg.SourceID = "128:93"
	state := sbxguest.NewState(cfg, "boot", 91)
	r.guestContextFn = func(_ context.Context, _ *Sandbox, _ string, script string) (string, error) {
		switch {
		case strings.Contains(script, "cat "+GuestRuntimeConfigPath):
			data, err := cfg.JSON()
			return "source=" + cfg.SourceID + "\n" + string(data), err
		case strings.Contains(script, "systemctl show --property=MainPID"):
			return "boot\n91\n" + string(sbxguest.RenderState(state)), nil
		default:
			t.Fatal("recovery must only read the configuration and heartbeat")
			return "", nil
		}
	}
	verify := func() error { return r.verifyGuestRecovery(t.Context(), sb) }
	if err := verify(); !errors.Is(err, errLimaGuestUpgrade) {
		t.Fatal("shared network configuration accepted during VM recovery", err)
	}
	cfg.DedicatedNetwork = true
	if r.armGuestNetwork() {
		cfg.TunInterface = limaArmTunName
	}
	cfg.SourceID = "128:94"
	if err := verify(); !errors.Is(err, errGuestConfigReplaced) {
		t.Fatal("previous agent accepted after publishing the upgrade", err)
	}
	state.ConfigSourceID = ""
	if err := verify(); !errors.Is(err, errLimaGuestUpgrade) {
		t.Fatal("legacy heartbeat accepted without proof of the loaded configuration", err)
	}
	state = sbxguest.NewState(cfg, "boot", 91)
	if err := verify(); err != nil {
		t.Fatal("dedicated configuration rejected after restart", err)
	}
}

func TestLimaNetworkGate(t *testing.T) {
	sb := NewSandbox("guest")
	p := Ports{VMSocks: 30022}
	cfg := NewGuestConfig(sb, p, limaGateway)
	rules := strings.ReplaceAll(sbxguest.RenderRuleset(cfg), " counter ", " counter packets 0 bytes 0 ")
	const reply = "192.168.5.2 dev eth0 src 192.168.5.15 uid 501\nconnected\n407\n"
	for _, tc := range []struct {
		name, listing, reply string
		good                 bool
	}{
		{"ready", rules, reply, true},
		{"wrong-port", strings.ReplaceAll(rules, "30022", "30023"), reply, false},
		{"wrong-host", strings.ReplaceAll(rules, limaGateway, "192.168.5.3"), reply, false},
		{"different-udp-peer", strings.Replace(rules, limaGateway+" udp", "192.168.5.3 udp", 1), reply, false},
		{"unmanaged-allow", strings.Replace(rules, "policy drop;", "policy drop;\n    tcp dport 30023 counter packets 0 bytes 0 accept", 1), reply, false},
		{"altered-dns-ports", strings.Replace(rules, "{ 53, 853 }", "{ 53, 854 }", 1), reply, false},
		{"unbound-tunnel", strings.Replace(rules, "oifname \"lo\"", "oifname \"eth0\"", 1), reply, false},
		{"foreign-guest", sbxguest.RenderRuleset(NewGuestConfig(sb, p, limaGateway, 30023)), reply, false},
		{"no-filter", strings.ReplaceAll(rules, "policy drop", "policy accept"), reply, false},
		{"anonymous-allowed", rules, strings.ReplaceAll(reply, "407", "200"), false},
		{"wrong-source", rules, strings.ReplaceAll(reply, "192.168.5.15", "127.0.0.1"), false},
		{"timeout", rules, "timeout", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.good && tc.listing == rules && tc.reply == reply {
				t.Fatal("invalid test fixture did not change the network observation")
			}
			r := &Runtime{guestContextFn: func(ctx context.Context, s *Sandbox, user, script string) (string, error) {
				if user != "root" || s != sb {
					t.Fatal("wrong guest")
				}
				if strings.Contains(script, "nft list chain") {
					return tc.listing, nil
				}
				if !strings.Contains(script, "runuser -u workspace") || !strings.Contains(script, "CONNECT example.invalid") || strings.Contains(script, "Proxy-Authorization") {
					t.Fatal("unexpected proxy probe")
				}
				return tc.reply, nil
			}}
			if err := r.checkLimaNetwork(t.Context(), sb, p); (err == nil) != tc.good {
				t.Fatal(err)
			}
		})
	}
}

func TestLimaFirstStart(t *testing.T) {
	for _, uid := range []int{-1, 0, 100, 65534} {
		if _, err := limaBootstrapScript(uid); err == nil {
			t.Fatal(uid)
		}
	}
	setup, err := limaBootstrapScript(501)
	if err != nil {
		t.Fatal(err)
	}
	setup = limaCheckImage + limaBootGuard + limaActivateGuard + setup
	for _, part := range []string{"uid=501", "--user-group --uid", "Before=network-pre.target", "policy drop", "systemctl enable --quiet lee-boot-filter.service"} {
		if !strings.Contains(setup, part) {
			t.Fatal(part)
		}
	}
	install := limaCLIInstallScript(30022)
	if strings.Contains(install, "| bash") || strings.Contains(install, "%!") || !strings.Contains(install, "runuser -u workspace") || !strings.Contains(install, guestProxyEnvFile) || !strings.Contains(install, "30022") || !strings.Contains(install, "--proto-redir '=https'") {
		t.Fatal(install)
	}
	source := "/Users/test/共享项目"
	guest, err := limaPathUnder(source, "/Users/test")
	if err != nil {
		t.Fatal(err)
	}
	tag := limaMountTag(source, guest)
	script := guestMountScriptTagged("ensure", guest, "/workspace/test", true, tag)
	if tag != limayaml.MountTag(source, guest) || strings.Contains(script, source) || !strings.Contains(script, tag) || !strings.Contains(script, "fs[1]!=tag") || !strings.Contains(script, "lib.mount(tag.encode()") {
		t.Fatal("shared source must be pinned to the expected VZ device")
	}
}

func TestLimaVendoredParser(t *testing.T) {
	home := t.TempDir()
	t.Setenv("LIMA_HOME", home)
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			requested := limaResources{CPUs: 3, MemoryGiB: 5}
			config, err := limaTemplateFor(arch, 23789, "mounts: []", requested)
			if err != nil {
				t.Fatal(err)
			}
			stale := strings.Replace(config, "  guestIPMustBeZero: false\n", "", 1)
			updated, err := changeLimaConfig([]byte(stale), "mounts: []", 32982)
			if err != nil {
				t.Fatal(err)
			}
			for ssh, b := range map[int][]byte{23789: []byte(config), 32982: updated} {
				doc, err := limayaml.Load(t.Context(), b, filepath.Join(home, "lee-sandbox-sbx-0123456789abcdef", "lima.yaml"))
				if err != nil {
					t.Fatal(err)
				}
				if err := limayaml.Validate(doc, false); err != nil {
					t.Fatal(err)
				}
				if arch == "arm64" && (doc.SSH.OverVsock == nil || *doc.SSH.OverVsock) {
					t.Fatal("management SSH must generate the TCP replies required by the ARM boot filter")
				}
				if *doc.CPUs != requested.CPUs || *doc.Memory != "5GiB" {
					t.Fatal("resource settings lost on creation or SSH refresh")
				}
				if len(doc.Provision) != 1 || doc.Provision[0].Mode != "boot" || doc.Provision[0].Script == nil || *doc.Provision[0].Script != limaEarlyTracking {
					t.Fatal("early conntrack hook missing or changed")
				}
				if *doc.User.Name != "leeops" || int(*doc.User.UID) == os.Getuid() || *doc.User.Home != "/home/leeops" || len(doc.Mounts) != 0 || *doc.SSH.LoadDotSSHPubKeys || *doc.SSH.ForwardAgent || *doc.PropagateProxyEnv {
					t.Fatal("unexpected management account, mounts, keys or host environment")
				}
				if len(doc.PortForwards) != 2 {
					t.Fatalf("unexpected port forwards: %+v", doc.PortForwards)
				}
				allowed, deny := doc.PortForwards[0], doc.PortForwards[1]
				if allowed.Proto != "tcp" || !allowed.HostIP.IsLoopback() || !allowed.GuestIP.IsLoopback() || allowed.GuestPortRange != [2]int{ssh, ssh} || allowed.HostPortRange != [2]int{ssh, ssh} || allowed.Ignore {
					t.Fatal("login forward is not limited to loopback and the allocated port")
				}
				if !deny.Ignore || !deny.GuestIP.IsUnspecified() || *deny.GuestIPMustBeZero || deny.Proto != "any" || deny.GuestPortRange != [2]int{1, 65535} {
					t.Fatal("fall-through to Lima automatic forwarding")
				}
			}
		})
	}
}

func TestLimaArmManagementTransport(t *testing.T) {
	t.Setenv("LIMA_HOME", t.TempDir())
	config, err := limaTemplateFor("arm64", 24121, "mounts: []", limaResources{CPUs: 2, MemoryGiB: 4})
	if err != nil {
		t.Fatal(err)
	}
	for _, old := range []string{"", "  overVsock: true\n"} {
		legacy := []byte(strings.Replace(config, "  overVsock: false\n", old, 1))
		live, err := updateLimaConfiguration(legacy, "mounts: []", 24121, nil, false)
		if err != nil || bytes.Contains(live, []byte("overVsock: false")) {
			t.Fatalf("changed a live or non-ARM session: %v", err)
		}
		next, err := updateLimaConfiguration(legacy, "mounts: []", 24121, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := limayaml.Load(t.Context(), next, filepath.Join(t.TempDir(), "lima.yaml"))
		if err != nil || doc.SSH.OverVsock == nil || *doc.SSH.OverVsock || *doc.SSH.LoadDotSSHPubKeys || *doc.SSH.ForwardAgent {
			t.Fatalf("unexpected control transport or key policy: %v", err)
		}
		twice, err := updateLimaConfiguration(next, "mounts: []", 24121, nil, true)
		if err != nil || !bytes.Equal(twice, next) {
			t.Fatalf("transport migration is not idempotent: %v", err)
		}
	}
	for _, bad := range []string{
		strings.Replace(config, "forwardAgent: false", "forwardAgent: true", 1),
		strings.Replace(config, "loadDotSSHPubKeys: false", "loadDotSSHPubKeys: true", 1),
		strings.Replace(config, "overVsock: false", "overVsock: broken", 1),
		strings.Replace(config, "arch: aarch64", "arch: x86_64", 1),
	} {
		if _, err := updateLimaConfiguration([]byte(bad), "mounts: []", 24121, nil, true); err == nil {
			t.Fatal("migrated incompatible or unverified SSH settings")
		}
	}
}

func TestLimaColdResourcesPreserveLegacy(t *testing.T) {
	config, err := limaTemplateFor("arm64", 24241, "mounts: []", limaResources{CPUs: 3, MemoryGiB: 5})
	if err != nil {
		t.Fatal(err)
	}
	old := []byte(strings.Replace(config, "5GiB", "5120MiB", 1))
	const grant = `mounts: [{"location":"/Users/test/Project","mountPoint":"/mnt/lee/test","writable":false}]`
	keep, err := changeLimaConfig(old, grant, 24444)
	if err != nil || !bytes.Contains(keep, []byte("5120MiB")) {
		t.Fatal("unrequested resize while changing a mount or SSH port", err)
	}
	if active, err := limaConfigResources(keep); err != nil || active != (limaResources{CPUs: 3, MemoryGiB: 5}) {
		t.Fatal("legacy settings not preserved", active, err)
	}
	want := limaResources{CPUs: 1, MemoryGiB: 3}
	next, err := changeLimaConfigFor(keep, grant, 24445, &want)
	if err != nil || !bytes.Contains(next, []byte("guestPort: 24445")) || !bytes.Contains(next, []byte("/Users/test/Project")) {
		t.Fatal("cold resize lost SSH or mount policy", err)
	}
	if active, err := limaConfigResources(next); err != nil || active != want {
		t.Fatal("cold resize did not apply", active, err)
	}
	for _, invalid := range []string{
		"vmType: qemu\ncpus: 1\nmemory: 4GiB",
		"vmType: vz\ncpus: -1\nmemory: 4GiB",
		"vmType: vz\ncpus: 1.5\nmemory: 4GiB",
		"vmType: vz\ncpus: 1\nmemory: 1536MiB",
		"vmType: vz\ncpus: 2\ncpus: 1\nmemory: 4GiB",
		"vmType: vz\ncpus: 1",
	} {
		if _, err := limaConfigResources([]byte(invalid)); err == nil {
			t.Fatal("accepted invalid allocation", invalid)
		}
	}
	if _, err := changeLimaConfigFor(old, grant, 24445, &limaResources{CPUs: 1}); err == nil {
		t.Fatal("accepted zero memory")
	}
}

func TestLimaColdResourcesCommitRecovery(t *testing.T) {
	for _, tc := range []string{"success", "first-write", "final-write", "interrupted", "changed"} {
		t.Run(tc, func(t *testing.T) {
			// Keep the host path physical for the directory identity checks.
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			sb := NewSandbox("test")
			original := []byte("vmType: vz\ncpus: 2\nmemory: 4GiB\n")
			path := filepath.Join(dir, "lima.yaml")
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			next := []byte("vmType: vz\ncpus: 1\nmemory: 3GiB\n")
			old, _, err := limaLeaseFor(dir, sb)
			if err != nil {
				t.Fatal(err)
			}
			saved := old
			writes := 0
			sentinel := errors.New("simulated lease error")
			save := func(l limaLease) error {
				writes++
				if tc == "first-write" && writes == 1 || tc == "final-write" && writes == 2 {
					return sentinel
				}
				if tc == "changed" && writes == 2 {
					if err := os.WriteFile(path, []byte("foreign"), 0600); err != nil {
						t.Fatal(err)
					}
					return sentinel
				}
				if tc == "interrupted" && writes == 2 {
					// Simulate process termination after rename and before the
					// final lease. Keep the staged record on disk.
					return nil
				}
				saved = l
				return nil
			}
			err = commitLimaConfig(dir, sb, old, original, next, save)
			if errors.Is(err, sentinel) != (tc == "first-write" || tc == "final-write" || tc == "changed") {
				t.Fatal("unexpected lease result", err)
			}
			current, content, err := limaLeaseFor(dir, sb)
			if err != nil {
				t.Fatal(err)
			}
			if tc == "changed" {
				if saved.matches(current) || string(content) != "foreign" {
					t.Fatal("accepted or replaced unrelated data during rollback")
				}
				return
			}
			if !saved.matches(current) || (saved.Pending != "") != (tc == "interrupted") {
				t.Fatal("orphaned VM configuration")
			}
			if tc == "success" || tc == "interrupted" {
				if !bytes.Equal(content, next) || saved.matches(old) != (tc == "interrupted") {
					t.Fatal("wrong post-commit configuration")
				}
			} else if !bytes.Equal(content, original) || saved != old {
				t.Fatal("failed commit did not restore original data")
			}
			current.Created += "-different"
			if saved.matches(current) {
				t.Fatal("authorized another guest generation")
			}
		})
	}
}
