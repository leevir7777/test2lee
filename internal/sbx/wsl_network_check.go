package sbx

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

// GuestNetworkReport contains no guest identifiers, port numbers or credentials.
type GuestNetworkReport struct {
	Running       int `json:"running"`
	Ready         int `json:"ready"`
	Stale         int `json:"stale"`
	VerifiedRules int `json:"verified_rules"`
	Updated       int `json:"updated"`
}

var errGuestMembershipChanged = errors.New("WSL 运行成员、注册或代理归属已变化，请重新核对")
var errGuestRuleMismatch = errors.New("共享规则与当前代理集合不兼容，未确认可安全收缩，请检查沙箱网络")

// Compare the entire managed chain. Ignore counters and only the ordering of
// the contiguous host proxy rules. nft may list the same state set in either
// order. Keep the drop/accept rules and their positions significant.
func normalizedGuestChain(text string) ([]string, []int) {
	var chain, proxy []string
	var ports []int
	for _, line := range strings.Split(strings.TrimPrefix(text, sbxguest.RulesetHeader), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if k := slices.Index(fields, "counter"); k >= 0 && len(fields) > k+5 && fields[k+1] == "packets" && fields[k+3] == "bytes" {
			if _, err := strconv.ParseUint(fields[k+2], 10, 64); err != nil {
				return nil, nil
			}
			if _, err := strconv.ParseUint(fields[k+4], 10, 64); err != nil {
				return nil, nil
			}
			fields = slices.Delete(fields, k+1, k+5)
		}
		line = strings.Join(fields, " ")
		if strings.Contains(line, `comment "host-proxy-only`) {
			k := slices.Index(fields, "dport")
			if k < 0 || k+1 >= len(fields) {
				return nil, nil
			}
			port, err := strconv.ParseUint(fields[k+1], 10, 16)
			if err != nil || port == 0 {
				return nil, nil
			}
			ports = append(ports, int(port))
			proxy = append(proxy, line)
			continue
		}
		if len(proxy) > 0 {
			slices.Sort(proxy)
			chain = append(chain, proxy...)
			proxy = nil
		}
		line = strings.Replace(line, "ct state related,established ", "ct state established,related ", 1)
		line = strings.Replace(line, "hook output priority 0;", "hook output priority filter;", 1)
		chain = append(chain, line)
	}
	if len(proxy) != 0 {
		return nil, nil
	}
	return chain, ports
}

// A repair may remove whole TCP/UDP pairs on the same host and UID. Re-render
// the union and require exact equality to reject missing, broadened, partial,
// duplicate or unrelated rules. A normal join has already published its own
// candidate rules before the other agents are asked to reload.
func guestRuleRelation(listing string, cfg sbxguest.Config) (exact, safe bool) {
	if !sbxguest.RulesetEnforced(listing, cfg) {
		return false, false
	}
	have, ports := normalizedGuestChain(listing)
	if len(have) == 0 || len(ports) == 0 {
		return false, false
	}
	want, _ := normalizedGuestChain(sbxguest.RenderRuleset(cfg))
	if slices.Equal(have, want) {
		return true, true
	}
	cfg.PeerProxyPorts = append(slices.Clone(cfg.PeerProxyPorts), ports...)
	expanded, _ := normalizedGuestChain(sbxguest.RenderRuleset(cfg))
	return false, slices.Equal(have, expanded)
}

func sharedProxyRulesMatch(listing string, cfg sbxguest.Config) bool {
	exact, _ := guestRuleRelation(listing, cfg)
	return exact
}

type guestNetwork struct {
	runtime *Runtime
	members guestMembers
	confirm func(context.Context) error
}
type guestObservation struct {
	member  guestMember
	cfg     sbxguest.Config
	state   sbxguest.State
	desired []int
	exact   bool
}

func (o guestObservation) changed() bool { return !slices.Equal(o.cfg.PeerProxyPorts, o.desired) }
func (o guestObservation) oldSource() bool {
	return o.state.ConfigSourceID != "" && o.state.ConfigSourceID != o.cfg.SourceID
}
func (o guestObservation) sameProcess(p guestObservation) bool {
	return o.state.BootID == p.state.BootID && o.state.PID == p.state.PID && o.state.StartedAt == p.state.StartedAt && o.state.ConfigSourceID == p.state.ConfigSourceID
}

func (g guestNetwork) inspect(ctx context.Context, v guestMember) (guestObservation, error) {
	o := guestObservation{member: v, desired: g.members.portsExcept(v.box.ID)}
	r := g.runtime
	if up, e := r.ObserveContext(ctx, v.box); e != nil || !up {
		return o, errGuestMembershipChanged
	}
	cfg, err := r.readGuestConfigContext(ctx, v.box)
	if err != nil {
		return o, err
	}
	if cfg.ProxyPort != v.port || cfg.SourceID == "" {
		return o, errGuestConfigMismatch
	}
	state, err := r.observedGuestState(ctx, v.box, cfg)
	if err != nil {
		return o, err
	}
	if state.ConfigSourceID != "" && !validGuestSourceID(state.ConfigSourceID) {
		return o, errGuestConfigReplaced
	}
	if guestAgentReady(v.box, state, time.Now()) != "" {
		return o, errors.New("WSL 网络服务未就绪")
	}
	o.cfg, o.state = cfg, state
	cfg.PeerProxyPorts = o.desired
	rules, err := r.guestAgentRead(ctx, v.box, "nft list chain inet lee_sandbox output")
	if err != nil {
		return o, errors.New("无法读取 WSL 网络规则")
	}
	exact, safe := guestRuleRelation(rules, cfg)
	if !safe {
		return o, errGuestRuleMismatch
	}
	o.exact = exact
	return o, nil
}

// Check every member before modifying even one. An interrupted write may
// leave the file correct and the active process on the preceding source.
func (g guestNetwork) snapshot(ctx context.Context) (GuestNetworkReport, []guestObservation, error) {
	rep := GuestNetworkReport{Running: len(g.members)}
	if err := g.confirm(ctx); err != nil {
		return rep, nil, err
	}
	var list []guestObservation
	for _, v := range g.members {
		o, err := g.inspect(ctx, v)
		if err != nil {
			return rep, nil, err
		}
		if !o.oldSource() {
			rep.Ready++
		}
		if o.changed() || o.oldSource() {
			rep.Stale++
		}
		if o.exact {
			rep.VerifiedRules++
		}
		list = append(list, o)
	}
	return rep, list, g.confirm(ctx)
}

func (g guestNetwork) reload(ctx context.Context, prior *guestObservation) error {
	v := prior.member
	if err := g.confirm(ctx); err != nil {
		return err
	}
	o, err := g.inspect(ctx, v)
	if err != nil {
		return err
	}
	if !prior.sameProcess(o) || !reflect.DeepEqual(prior.cfg, o.cfg) {
		return errGuestMembershipChanged
	}
	if err := g.confirm(ctx); err != nil {
		return err
	}
	if o.changed() {
		target := o.cfg
		target.PeerProxyPorts = o.desired
		if err := g.runtime.writeGuestRuntimeConfigContext(ctx, v.box, target); err != nil {
			return err
		}
		// The on-disk source must be new and identical to the intended
		// configuration. The active agent must still be the one we saw.
		if err := g.confirm(ctx); err != nil {
			return err
		}
		o, err = g.inspect(ctx, v)
		if err != nil {
			return err
		}
		if o.cfg.SourceID == target.SourceID || !prior.sameProcess(o) {
			return errGuestMembershipChanged
		}
		target.SourceID = o.cfg.SourceID
		if !reflect.DeepEqual(o.cfg, target) {
			return errGuestConfigMismatch
		}
		if err := g.confirm(ctx); err != nil {
			return err
		}
	}
	// Guard the transition inside the guest too. Never issue a blind restart
	// against an inactive service, a replacement process or a different file.
	script := `set -eu
unit=` + GuestAgentUnitName + `
systemctl is-active --quiet "$unit"
pid=$(systemctl show --property=MainPID --value "$unit")
test "$pid" = ` + strconv.Itoa(o.state.PID) + `
test "/proc/$pid/exe" -ef ` + GuestAgentInstallPath + `
test "$(cat /proc/sys/kernel/random/boot_id)" = ` + shQuote(o.state.BootID) + `
test "$(stat -Lc '%d:%i' ` + GuestRuntimeConfigPath + `)" = ` + shQuote(o.cfg.SourceID) + `
` + guestClearMarkerRemoveCmd + "\nsystemctl restart " + GuestAgentUnitName
	start, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if _, err := g.runtime.RootExecContext(start, v.box, script); err != nil {
		if start.Err() != nil {
			return start.Err()
		}
		return errors.New("无法安全重启 WSL 网络服务，请重新检查")
	}
	// A successful systemctl exit alone doesn't prove a new agent loaded
	// this file. Recheck ownership before each poll, including after errors.
	wait, done := context.WithTimeout(ctx, 30*time.Second)
	defer done()
	var ready sbxguest.State
	for {
		if err := g.confirm(wait); err != nil {
			return err
		}
		state, e := g.runtime.guestAgentStateContext(wait, v.box)
		if e == nil && guestAgentReady(v.box, state, time.Now()) == "" {
			if state.PID == o.state.PID || state.BootID != o.state.BootID ||
				(o.state.ConfigSourceID != "" && state.ConfigSourceID != o.cfg.SourceID) {
				return errGuestMembershipChanged
			}
			ready = state
			break
		}
		select {
		case <-wait.Done():
			return wait.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	after, err := g.inspect(ctx, v)
	if err != nil {
		return err
	}
	if after.oldSource() || !after.exact || !reflect.DeepEqual(o.cfg, after.cfg) || !after.sameProcess(guestObservation{state: ready}) {
		return errors.New("WSL 网络服务重启后配置或规则复核失败")
	}
	*prior = after
	return g.confirm(ctx)
}

func (g guestNetwork) check(ctx context.Context, repair, force bool) (GuestNetworkReport, error) {
	rep, list, err := g.snapshot(ctx)
	if err != nil {
		return rep, err
	}
	if !repair {
		if rep.VerifiedRules != rep.Running {
			return rep, errors.New("共享规则包含多余端口，尚未同步")
		}
		if rep.Stale != 0 {
			return rep, fmt.Errorf("有 %d 个 WSL 网络配置待同步", rep.Stale)
		}
		return rep, nil
	}
	if len(list) == 0 || (!force && rep.Stale == 0 && rep.VerifiedRules == rep.Running) {
		return rep, nil
	}
	// One survivor republishes the table if a departed agent left stale
	// pairs but all surviving configurations already match. Any necessary
	// configuration reload also performs that job.
	for i, o := range list {
		if rep.Stale != 0 && !o.changed() && !o.oldSource() {
			continue
		}
		if err := g.reload(ctx, &list[i]); err != nil {
			// A publication may have succeeded before a restart failed.
			// Report a fresh read-only view, never undo a contraction or
			// claim that the old process still matches its file.
			if ctx.Err() != nil || errors.Is(err, errGuestMembershipChanged) {
				return rep, err
			}
			after, _, review := g.snapshot(ctx)
			after.Updated = rep.Updated
			return after, errors.Join(err, review)
		}
		rep.Updated++
		if rep.Stale == 0 {
			break
		}
	}
	after, verified, err := g.snapshot(ctx)
	after.Updated = rep.Updated
	if err != nil {
		return after, err
	}
	if after.Stale != 0 || after.VerifiedRules != after.Running || after.Ready != after.Running {
		return after, errors.New("WSL 网络配置同步未通过复核")
	}
	for i, o := range verified {
		if !list[i].sameProcess(o) || !reflect.DeepEqual(list[i].cfg, o.cfg) {
			return after, errGuestMembershipChanged
		}
	}
	return after, nil
}

// CheckGuestNetwork is read-only unless the user explicitly requests sync.
// Repair may only retain or contract existing rules. It never stops a distro,
// installs a guest or changes credentials.
func (s *Service) CheckGuestNetwork(ctx context.Context, syncConfig bool) (GuestNetworkReport, error) {
	release, err := s.lockGuestMembership(ctx)
	if err != nil {
		return GuestNetworkReport{}, err
	}
	defer release()
	peers, err := s.guestPeers(ctx, "")
	if err != nil {
		return GuestNetworkReport{}, err
	}
	return s.guestNetworkFor(peers).check(ctx, syncConfig, false)
}
