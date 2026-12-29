package sbx

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

// Entirely in-memory guest commands. Production config parsing, state
// validation and transition guards are exercised without querying WSL.
type recovery43 struct {
	g                                                            guestNetwork
	cfg                                                          []sbxguest.Config
	state                                                        []sbxguest.State
	rules                                                        string
	writes, restarts                                             []int
	asleep, wrongPID, failRestart, failedRules, changeAfterWrite bool
}

func newRecovery43(t *testing.T) *recovery43 {
	t.Helper()
	f := &recovery43{}
	r := &Runtime{Paths: Paths{Local: t.TempDir(), Roaming: t.TempDir()}}
	f.g = guestNetwork{runtime: r, confirm: func(ctx context.Context) error {
		if f.changeAfterWrite && len(f.writes) > 0 {
			return errGuestMembershipChanged
		}
		return ctx.Err()
	}}
	idx := map[string]int{}
	for i := range 3 {
		box := &Sandbox{ID: fmt.Sprintf("sbx_test%04d", i+1), GuestProxyPassword: "fixture"}
		p := 31100 + i
		ports := Ports{SSH: p + 10, BrowserSocks: p + 20, VMSocks: p, ClashAPI: p + 30, Debug: p + 40}
		if err := r.Paths.savePorts(box.ID, ports); err != nil {
			t.Fatal(err)
		}
		f.g.members = append(f.g.members, guestMember{box: box, port: p})
		idx[box.ID] = i
	}
	for i, v := range f.g.members {
		cfg := NewGuestConfig(v.box, Ports{VMSocks: v.port}, "192.0.2.1", f.g.members.portsExcept(v.box.ID)...).WithDefaults()
		cfg.SourceID = fmt.Sprintf("128:%d", 71+i)
		f.cfg = append(f.cfg, cfg)
		f.state = append(f.state, sbxguest.NewState(cfg, "boot", 91+i))
	}
	f.rules = sbxguest.RenderRuleset(f.cfg[2])
	r.runningFn = func(n string) (bool, error) { return !f.asleep || n != f.g.members[2].box.DistroName(), nil }
	r.guestContextFn = func(ctx context.Context, b *Sandbox, user, script string) (string, error) {
		i, ok := idx[b.ID]
		if _, bounded := ctx.Deadline(); !bounded || !ok || user != "root" {
			t.Fatal("unexpected guest operation")
		}
		cfg, state := f.cfg[i], f.state[i]
		guard := "test \"$(stat -Lc '%d:%i' " + GuestRuntimeConfigPath + ")\" = " + shQuote(cfg.SourceID)
		switch {
		case strings.Contains(script, "cat "+GuestRuntimeConfigPath):
			body, e := cfg.JSON()
			return "source=" + cfg.SourceID + "\n" + string(body), e
		case strings.Contains(script, "nft list chain inet lee_sandbox output"):
			return f.rules, nil
		case strings.Contains(script, "<<'LEE_SANDBOX_CONFIG'"):
			_, data, _ := strings.Cut(script, "<<'LEE_SANDBOX_CONFIG'\n")
			data, _, ok = strings.Cut(data, "\nLEE_SANDBOX_CONFIG")
			if !ok || !strings.Contains(script, guard) {
				t.Fatal("missing config edit guard")
			}
			next, e := sbxguest.ParseConfig([]byte(data))
			if e != nil {
				t.Fatal("invalid config publication")
			}
			next.SourceID = fmt.Sprintf("128:%d", 100+len(f.writes))
			f.cfg[i] = next
			f.writes = append(f.writes, i)
			return "", nil
		case strings.Contains(script, "systemctl restart "+GuestAgentUnitName):
			for _, want := range []string{guard, guestClearMarkerRemoveCmd, "systemctl is-active --quiet", `test "$pid" = ` + strconv.Itoa(state.PID), `test "/proc/$pid/exe" -ef ` + GuestAgentInstallPath, shQuote(state.BootID)} {
				if !strings.Contains(script, want) {
					t.Fatal("missing restart guard", want)
				}
			}
			f.restarts = append(f.restarts, i)
			if f.failRestart {
				return "", errors.New("injected restart failure")
			}
			f.state[i] = sbxguest.NewState(cfg, "boot", state.PID+10)
			if !f.failedRules {
				f.rules = sbxguest.RenderRuleset(cfg)
			}
			return "", nil
		case strings.Contains(script, "cat /proc/sys/kernel/random/boot_id"):
			if !strings.Contains(script, guard) {
				t.Fatal("missing heartbeat identity guard")
			}
			pid := state.PID
			if f.wrongPID && i == 2 {
				pid++
			}
			return "boot\n" + strconv.Itoa(pid) + "\n" + string(sbxguest.RenderState(state)), nil
		default:
			t.Fatal("unexpected guest script")
			return "", nil
		}
	}
	return f
}

func (f *recovery43) extraPort() {
	cfg := f.cfg[0]
	cfg.PeerProxyPorts = append(slices.Clone(cfg.PeerProxyPorts), 31299)
	f.rules = sbxguest.RenderRuleset(cfg)
}

func TestGuestNetworkRecovery43(t *testing.T) {
	for _, test := range []struct {
		name             string
		edit             func(*recovery43)
		writes, restarts []int
	}{
		{"orphan-after-interrupted-join", (*recovery43).extraPort, nil, []int{0}},
		{"interrupted-before-restart", func(f *recovery43) { f.state[1].ConfigSourceID = "128:9" }, nil, []int{1}},
		{"matching-rules-new-join", func(f *recovery43) { f.cfg[0].PeerProxyPorts = []int{31101}; f.cfg[1].PeerProxyPorts = []int{31100} }, []int{0, 1}, []int{0, 1}},
		{"departure-with-old-source", func(f *recovery43) {
			f.extraPort()
			f.state[1].ConfigSourceID = "128:9"
			f.cfg[2].PeerProxyPorts = []int{31100, 31101, 31299}
		}, []int{2}, []int{1, 2}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRecovery43(t)
			test.edit(f)
			if _, err := f.g.check(t.Context(), false, false); err == nil || len(f.restarts)+len(f.writes) != 0 {
				t.Fatal("dry run failed to detect and preserve drift")
			}
			rep, err := f.g.check(t.Context(), true, false)
			if err != nil || rep.Updated != len(test.restarts) || rep.Running != 3 || rep.Ready != 3 || rep.VerifiedRules != 3 || rep.Stale != 0 {
				t.Fatal("repair failed", rep, err)
			}
			if rep, err := f.g.check(t.Context(), true, false); err != nil || rep.Updated != 0 {
				t.Fatal("not idempotent", rep, err)
			}
			if !slices.Equal(f.writes, test.writes) || !slices.Equal(f.restarts, test.restarts) {
				t.Fatal("unexpected mutations", f.writes, f.restarts)
			}
		})
	}
}

func TestGuestNetworkRecovery43Retry(t *testing.T) {
	f := newRecovery43(t)
	f.cfg[1].PeerProxyPorts = []int{31100}
	f.failRestart = true
	if rep, err := f.g.check(t.Context(), true, false); err == nil || rep.Ready != 2 || rep.Stale != 1 || rep.Updated != 0 {
		t.Fatal("did not report post-publication state", rep, err)
	}
	if _, err := f.g.runtime.GuestAgentState(f.g.members[1].box); !errors.Is(err, errGuestConfigReplaced) {
		t.Fatal("normal readiness accepted stale agent", err)
	}
	f.failRestart = false
	rep, err := f.g.check(t.Context(), true, false)
	if err != nil || rep.Updated != 1 || !slices.Equal(f.writes, []int{1}) || !slices.Equal(f.restarts, []int{1, 1}) {
		t.Fatal("retry did not resume from the published config", rep, err)
	}

	f = newRecovery43(t)
	f.extraPort()
	f.failedRules = true
	if _, err := f.g.check(t.Context(), true, false); err == nil {
		t.Fatal("trusted restart without verifying rules")
	}
	f.failedRules = false
	if rep, err := f.g.check(t.Context(), true, false); err != nil || rep.VerifiedRules != 3 || len(f.restarts) != 2 {
		t.Fatal("retry did not contract orphan pair", rep, err)
	}

	f = newRecovery43(t)
	f.cfg[0].PeerProxyPorts = nil
	f.changeAfterWrite = true
	if _, err := f.g.check(t.Context(), true, false); !errors.Is(err, errGuestMembershipChanged) || len(f.writes) != 1 || len(f.restarts) != 0 {
		t.Fatal("restarted after ownership change", err)
	}
}

func TestGuestNetworkRecovery43NoExpansion(t *testing.T) {
	for name, edit := range map[string]func(*recovery43){
		"asleep":              func(f *recovery43) { f.asleep = true },
		"owner unknown":       func(f *recovery43) { f.g.confirm = func(context.Context) error { return errGuestMembershipChanged } },
		"old PID":             func(f *recovery43) { f.wrongPID = true },
		"malformed source":    func(f *recovery43) { f.state[2].ConfigSourceID = "bad" },
		"stale heartbeat":     func(f *recovery43) { f.state[2].UpdatedAt = time.Now().Add(-5 * time.Minute).Format(time.RFC3339) },
		"stale proxy":         func(f *recovery43) { f.cfg[2].ProxyPort++ },
		"unknown credentials": func(f *recovery43) { f.cfg[2].ProxyPassword = "other" },
		"inconsistent route":  func(f *recovery43) { f.cfg[2].ProxyHost = "192.0.2.2"; f.state[2].ProxyHost = "192.0.2.2" },
		"missing pair":        func(f *recovery43) { cfg := f.cfg[1]; cfg.PeerProxyPorts = nil; f.rules = sbxguest.RenderRuleset(cfg) },
		"partial pair":        func(f *recovery43) { f.rules = strings.Replace(f.rules, "udp dport 31299", "udp dport 31300", 1) },
		"foreign host": func(f *recovery43) {
			f.rules = strings.ReplaceAll(f.rules, "192.0.2.1 tcp dport 31299", "192.0.2.2 tcp dport 31299")
		},
		"changed UID": func(f *recovery43) {
			f.rules = strings.ReplaceAll(f.rules, "ip daddr 192.0.2.1 tcp dport 31299", "meta skuid 41 ip daddr 192.0.2.1 tcp dport 31299")
		},
		"new exception": func(f *recovery43) {
			f.rules = strings.Replace(f.rules, "counter drop comment \"default-deny\"", "tcp dport 9191 accept\ncounter drop comment \"default-deny\"", 1)
		},
		"policy": func(f *recovery43) { f.rules = strings.Replace(f.rules, "policy drop", "policy accept", 1) },
		"extra drop": func(f *recovery43) {
			f.rules = strings.Replace(f.rules, "counter accept comment \"loopback\"", "counter drop comment \"loopback\"", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRecovery43(t)
			f.extraPort()
			f.cfg[0].PeerProxyPorts = nil
			edit(f)
			if _, err := f.g.check(t.Context(), true, true); err == nil || len(f.writes)+len(f.restarts) != 0 {
				t.Fatal("unsafe change despite preflight failure", err)
			}
		})
	}
}
func TestGuestMembership43Recheck(t *testing.T) {
	f := newRecovery43(t)
	var names []string
	var list []*Sandbox
	for i, v := range f.g.members {
		box := *v.box
		list = append(list, &box)
		names = append(names, box.DistroName())
		f.g.members[i].owner = guestMemberOwner{
			placement: wslPlacement{Root: "test", RegistrationID: box.ID, DirectoryID: box.ID},
			process:   trafficInstance{PID: i + 1, StartedMS: 1024}, kernel: KernelClash,
		}
	}
	same := func(v guestMember) (guestMemberOwner, error) { return v.owner, nil }
	if err := f.g.members.confirmOwners(names, list, same); err != nil {
		t.Fatal("stable ownership rejected", err)
	}
	for name, change := range map[string]func(*guestMemberOwner){
		"registration": func(o *guestMemberOwner) { o.placement.RegistrationID = "other" },
		"root":         func(o *guestMemberOwner) { o.placement.Root = "other" },
		"directory":    func(o *guestMemberOwner) { o.placement.DirectoryID = "other" },
		"reused PID":   func(o *guestMemberOwner) { o.process.StartedMS++ },
		"new PID":      func(o *guestMemberOwner) { o.process.PID++ },
		"kernel":       func(o *guestMemberOwner) { o.kernel = KernelSingbox },
	} {
		t.Run(name, func(t *testing.T) {
			lookup := func(v guestMember) (guestMemberOwner, error) {
				if v.box.ID == list[2].ID {
					change(&v.owner)
				}
				return v.owner, nil
			}
			if !errors.Is(f.g.members.confirmOwners(names, list, lookup), errGuestMembershipChanged) {
				t.Fatal("owner changed without invalidation")
			}
		})
	}
	if f.g.members.confirmOwners(names[:2], list, same) == nil || f.g.members.confirmOwners(names, list[:2], same) == nil {
		t.Fatal("dropped member accepted")
	}
	list[1].CreatedAt = "other"
	if f.g.members.confirmOwners(names, list, same) == nil {
		t.Fatal("replaced row with same ID accepted")
	}
	list[1].CreatedAt = ""
	list[1].GuestProxyPassword = "different"
	if f.g.members.confirmOwners(names, list, same) == nil {
		t.Fatal("credential change ignored")
	}
}

func TestSharedProxyRules43(t *testing.T) {
	f := newRecovery43(t)
	f.extraPort()
	// nft list omits header and comments. Ordering of connection states,
	// counters, owner order and the neutral filter priority are incidental.
	s := strings.TrimPrefix(f.rules, sbxguest.RulesetHeader)
	s = strings.ReplaceAll(s, "priority filter;", "priority 0;")
	s = strings.ReplaceAll(s, "state established,related", "state related,established")
	s = strings.ReplaceAll(s, "counter ", "counter packets 901 bytes 2004 ")
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			lines = append(lines, line)
		}
	}
	s = strings.Join(lines, "\n")
	if exact, safe := guestRuleRelation(s, f.cfg[2]); exact || !safe {
		t.Fatal("safe contraction rejected for nft listing")
	}
	f.rules = s
	if rep, err := f.g.check(t.Context(), true, false); err != nil || rep.Updated != 1 {
		t.Fatal(rep, err)
	}
}
