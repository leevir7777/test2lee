package sbx

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// All Lee guests in this WSL VM share the nft output table. Acquire this
// after the individual sandbox lock. Never acquire another box's lifecycle
// lock while holding it, including during failed-start recovery.
func (s *Service) lockGuestMembership(ctx context.Context) (func(), error) {
	wait, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		if err := wait.Err(); err != nil {
			return nil, err
		}
		release, err := acquireFileLock(filepath.Join(s.Paths.PortsDir(), "guest-network.lock"), "guest-network", "", s.instanceID)
		if err == nil {
			return func() { _ = release() }, nil
		}
		if !errors.Is(err, ErrSandboxOpBusy) {
			return nil, err
		}
		select {
		case <-wait.Done():
			return nil, errors.Join(wait.Err(), err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

type guestMember struct {
	box   *Sandbox
	port  int
	owner guestMemberOwner
}

type guestMemberOwner struct {
	placement wslPlacement
	process   trafficInstance
	kernel    string
}

func (s *Service) guestOwner(b *Sandbox, ports Ports) (guestMemberOwner, error) {
	var owner guestMemberOwner
	p, err := s.runtime.registeredPlacement(b)
	if err != nil {
		return owner, err
	}
	kernel := s.kernel(b)
	dir := s.Paths.BrowserDir(b.ID)
	pidPath := clashPIDPath(dir)
	if kernel == KernelSingbox {
		pidPath = proxyPIDPath(dir)
	}
	// A PID whose birth time was never recorded cannot be pinned by
	// borrowing a timestamp from whichever process now owns the number.
	rec, err := readProxyPIDRecord(pidPath)
	if err != nil || rec == nil || rec.ProcessCreatedAtMS <= 0 || rec.PID <= 0 ||
		rec.Generation != proxyGeneration(b) || rec.SandboxID != b.ID ||
		!s.proxyIdentityMatches(ports, b, kernel) || !proxyPortOwnersMatch(rec.PID, ports.VMSocks) ||
		processCreationMS(rec.PID) != rec.ProcessCreatedAtMS {
		return owner, errors.New("无法核实其他运行中沙箱的代理进程和端口归属，请先修复或停止异常沙箱")
	}
	proc := trafficInstance{PID: rec.PID, StartedMS: rec.ProcessCreatedAtMS}
	return guestMemberOwner{placement: p, process: proc, kernel: kernel}, nil
}

type guestMembers []guestMember

func (m guestMembers) portsExcept(id string) []int {
	var ports []int
	for _, v := range m {
		if v.box.ID != id {
			ports = append(ports, v.port)
		}
	}
	slices.Sort(ports)
	return ports
}

func (m guestMembers) with(sb *Sandbox, p int) (guestMembers, error) {
	if p <= 0 || p > 65535 {
		return nil, errors.New("无效的 WSL 代理端口")
	}
	for _, v := range m {
		if v.port == p || v.box.ID == sb.ID {
			return nil, errors.New("WSL 代理端口或成员重复，请核对端口记录")
		}
	}
	return append(m, guestMember{box: sb, port: p}), nil
}

var errExternalGuest = errors.New("存在未登记的运行中 Lee WSL，已保留现有网络规则，请检查其他工作区")

func managedGuestInventory(names []string, list []*Sandbox) (map[string]bool, error) {
	live := make(map[string]bool)
	for _, n := range names {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(n)), DistroPrefix) {
			continue
		}
		matched := false
		for _, b := range list {
			if wsl2.SameWSLDistroName(n, b.DistroName()) {
				if matched {
					return nil, errors.New("无法确定运行中 WSL 的唯一归属")
				}
				live[b.ID], matched = true, true
			}
		}
		if !matched {
			return nil, errExternalGuest
		}
	}
	return live, nil
}

// StatusRunning is a cached UI observation. A stopped row may have a live
// agent, or a running row may have been externally terminated.
func (s *Service) guestPeers(ctx context.Context, selfID string) (guestMembers, error) {
	// Lima guests do not share a network namespace or firewall.
	if usesLima && s.runtime.limaService != nil {
		return nil, nil
	}
	list, err := s.Store.ListSandboxes()
	if err != nil {
		return nil, err
	}
	r := s.runtime
	var live map[string]bool
	if r.guestInventoryFn != nil || (r.wslStore != nil && r.runningFn == nil && r.runningContextFn == nil) {
		check, cancel := context.WithTimeout(ctx, guestQueryBudget)
		defer cancel()
		inventory := r.guestInventoryFn
		if inventory == nil {
			inventory = wsl2.RunningContext
		}
		names, e := inventory(check)
		if e != nil {
			return nil, fmt.Errorf("无法核实共享 WSL 网络成员：%w", e)
		}
		live, err = managedGuestInventory(names, list)
		if err != nil {
			return nil, err
		}
	}
	running := r.runningSnapshotContext(ctx)
	var peers guestMembers
	for _, b := range list {
		if b.ID == selfID {
			continue
		}
		up := live[b.ID]
		if live == nil {
			if r.runningFn == nil && r.runningContextFn == nil && b.Status != StatusRunning {
				continue
			}
			up, err = running(b.DistroName())
			if err != nil {
				return nil, fmt.Errorf("无法核实其他 WSL 的运行状态：%w", err)
			}
		}
		if !up {
			continue
		}
		ports, e := s.Paths.LookupPorts(b.ID)
		if e != nil {
			return nil, fmt.Errorf("同伴沙箱端口无法核实：%w", e)
		}
		var owner guestMemberOwner
		if r.ensureGuestAgentFn == nil {
			owner, e = s.guestOwner(b, ports)
			if e != nil {
				return nil, e
			}
			cfg, e := r.readGuestConfigContext(ctx, b)
			if e != nil {
				return nil, e
			}
			if cfg.ProxyPort != ports.VMSocks {
				return nil, errGuestConfigMismatch
			}
		}
		peers, err = peers.with(b, ports.VMSocks)
		if err != nil {
			return nil, err
		}
		peers[len(peers)-1].owner = owner
	}
	return peers, nil
}

func (members guestMembers) confirmOwners(names []string, list []*Sandbox, lookup func(guestMember) (guestMemberOwner, error)) error {
	live, err := managedGuestInventory(names, list)
	if err != nil || len(live) != len(members) {
		return errGuestMembershipChanged
	}
	current := make(map[string]*Sandbox, len(list))
	for _, sb := range list {
		current[sb.ID] = sb
	}
	for _, v := range members {
		b := current[v.box.ID]
		if !live[v.box.ID] || b == nil || proxyGeneration(b) != proxyGeneration(v.box) {
			return errGuestMembershipChanged
		}
		_, want := vmSocksCredential(v.box)
		_, got := vmSocksCredential(b)
		if want != got {
			return errGuestMembershipChanged
		}
		owner, err := lookup(v)
		if err != nil || owner != v.owner {
			return errGuestMembershipChanged
		}
	}
	return nil
}

// Recheck the complete live set, including the joining box. Never start a
// sleeping member to repair a stale table. A same-name replacement cannot
// inherit the registration, directory, process or port observed at entry.
func (s *Service) guestNetworkFor(members guestMembers) guestNetwork {
	return guestNetwork{runtime: s.runtime, members: members, confirm: func(ctx context.Context) error {
		check, cancel := context.WithTimeout(ctx, guestQueryBudget)
		defer cancel()
		names, err := wsl2.RunningContext(check)
		if err != nil {
			return errors.New("无法复核运行中的 WSL 成员")
		}
		list := make([]*Sandbox, 0, len(members))
		for _, v := range members {
			sb, err := s.Store.GetSandbox(v.box.ID)
			if err != nil {
				return errGuestMembershipChanged
			}
			list = append(list, sb)
		}
		err = members.confirmOwners(names, list, func(v guestMember) (guestMemberOwner, error) {
			p, err := s.Paths.LookupPorts(v.box.ID)
			if err != nil || p.VMSocks != v.port {
				return guestMemberOwner{}, errGuestMembershipChanged
			}
			return s.guestOwner(v.box, p)
		})
		if err != nil {
			return err
		}
		return check.Err()
	}}
}

func (s *Service) syncGuestMembers(ctx context.Context, peers guestMembers, joining *Sandbox, force bool) error {
	if len(peers) == 0 {
		return nil
	}
	all := peers
	if joining != nil {
		p, err := s.Paths.LookupPorts(joining.ID)
		if err != nil {
			return err
		}
		all, err = peers.with(joining, p.VMSocks)
		if err != nil {
			return err
		}
		if s.runtime.ensureGuestAgentFn == nil {
			owner, err := s.guestOwner(joining, p)
			if err != nil {
				return err
			}
			all[len(all)-1].owner = owner
		}
	}
	if s.runtime.ensureGuestAgentFn != nil {
		// Older, entirely in-memory lifecycle fixtures have no guest I/O.
		for _, v := range peers {
			p, err := s.Paths.LookupPorts(v.box.ID)
			if err != nil || p.VMSocks != v.port {
				return errGuestMembershipChanged
			}
			if err = s.runtime.ensureGuestAgentContext(ctx, v.box, all.portsExcept(v.box.ID)...); err != nil {
				return err
			}
		}
		return nil
	}
	_, err := s.guestNetworkFor(all).check(ctx, true, force)
	return err
}

func (s *Service) reconcileGuestDeparture(id string, force bool) error {
	// Finish network cleanup even if the caller went away after termination.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	peers, err := s.guestPeers(ctx, id)
	if err == nil {
		err = s.syncGuestMembers(ctx, peers, nil, force)
	}
	if err != nil {
		return fmt.Errorf("无法确认其余 WSL 的防火墙已同步：%w", err)
	}
	return nil
}
