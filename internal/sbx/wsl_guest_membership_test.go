package sbx

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestGuestMembership42Lock(t *testing.T) {
	s := newFeatureService(t)
	release, err := s.lockGuestMembership(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second := &Service{Paths: s.Paths, instanceID: "other"}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	if u, err := second.lockGuestMembership(ctx); !errors.Is(err, context.DeadlineExceeded) {
		if u != nil {
			u()
		}
		t.Fatal("overlapping membership updates", err)
	}
	release()
	u, err := second.lockGuestMembership(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	u()
}

func TestGuestMembership42Inventory(t *testing.T) {
	a := &Sandbox{ID: "sbx_test0001"}
	b := &Sandbox{ID: "sbx_test0002"}
	list := []*Sandbox{a, b}
	names := []string{"Ubuntu", strings.ToUpper(b.DistroName())}
	m, err := managedGuestInventory(names, list)
	if err != nil || m[a.ID] || !m[b.ID] {
		t.Fatal(m, err)
	}
	if _, err := managedGuestInventory(append(names, DistroPrefix+"unknown"), list); err == nil {
		t.Fatal("ignored unmanaged Lee agent")
	}
	if _, err := managedGuestInventory(names, append(list, b)); err == nil {
		t.Fatal("accepted ambiguous ownership")
	}
}

func TestGuestMembership42JoinLeave(t *testing.T) {
	s := newFeatureService(t)
	s.Paths.Roaming = t.TempDir()
	a := newFeatureSandbox(t, s, "")
	b, c := *a, *a
	b.ID, b.Name = "sbx_test0002", "B"
	c.ID, c.Name, c.Status = "sbx_test0003", "C", StatusRunning
	for _, sb := range []*Sandbox{&b, &c} {
		if err := s.Store.CreateSandbox(sb); err != nil {
			t.Fatal(err)
		}
	}
	setPort := func(box *Sandbox, port int) {
		t.Helper()
		if err := s.Paths.savePorts(box.ID, Ports{SSH: port + 10, VMSocks: port, BrowserSocks: port + 20, ClashAPI: port + 30, Debug: port + 40}); err != nil {
			t.Fatal(err)
		}
	}
	setPort(a, 31300)
	setPort(&b, 31200)
	setPort(&c, 31100)
	active := map[string]bool{a.DistroName(): true, b.DistroName(): true}
	written := map[string][]int{}
	var queryErr, writeErr error
	s.runtime = &Runtime{Paths: s.Paths, runningFn: func(n string) (bool, error) { return active[n], queryErr },
		ensureGuestAgentFn: func(box *Sandbox, ports ...int) error { written[box.ID] = slices.Clone(ports); return writeErr }}
	ctx := t.Context()
	peers, err := s.guestPeers(ctx, c.ID)
	if err != nil || !slices.Equal(peers.portsExcept(c.ID), []int{31200, 31300}) {
		t.Fatal("missing live peer with stale database status", err)
	}
	if err := s.syncGuestMembers(ctx, peers, &c, false); err != nil {
		t.Fatal(err)
	}
	if len(written) != 2 || !slices.Equal(written[a.ID], []int{31100, 31200}) || !slices.Equal(written[b.ID], []int{31100, 31300}) {
		t.Fatal(written)
	}
	clear(written)
	active[b.DistroName()] = false
	if err := s.reconcileGuestDeparture(b.ID, false); err != nil {
		t.Fatal(err)
	}
	if p, ok := written[a.ID]; !ok || len(p) != 0 || len(written) != 1 {
		t.Fatal("stopped member was retained", written)
	}
	clear(written)
	queryErr = errors.New("injected inventory error")
	if err := s.reconcileGuestDeparture(b.ID, false); !errors.Is(err, queryErr) || len(written) != 0 {
		t.Fatal("ignored WSL read failure", err)
	}
	queryErr = nil
	writeErr = errors.New("peer update error")
	if err := s.reconcileGuestDeparture(c.ID, true); !errors.Is(err, writeErr) {
		t.Fatal("ignored failed peer update", err)
	}
	writeErr = nil
	setPort(&b, 31300)
	active[b.DistroName()] = true
	if _, err = s.guestPeers(ctx, c.ID); err == nil {
		t.Fatal("duplicate VM socks")
	}
	setPort(&b, 31200)
	setPort(a, 31000)
	clear(written)
	if err := s.syncGuestMembers(ctx, peers, &c, false); err == nil {
		t.Fatal("used stale port snapshot")
	}
}

func TestGuestMembership42Quiesce(t *testing.T) {
	if strings.Contains(guestQuiesceScript, "firewall-clear") || strings.Contains(guestQuiesceScript, "touch ") || strings.Contains(guestQuiesceScript, "disable") || !strings.Contains(guestQuiesceScript, guestClearMarkerRemoveCmd+"\nsystemctl stop "+GuestAgentUnitName) {
		t.Fatal(guestQuiesceScript)
	}
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "")
	s.runtime = &Runtime{stopGuestAgentFn: func(*Sandbox) error { t.Fatal("stopped a reused guest"); return nil }}
	old := stopProxyAtFn
	stopProxyAtFn = func(string) error { return nil }
	t.Cleanup(func() { stopProxyAtFn = old })
	if err := s.compensateFailedStart(sb, &startAttempt{proxyStarted: true, guestAgentStarted: true}, nil); err != nil {
		t.Fatal(err)
	}
}
