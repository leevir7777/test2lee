package sbx

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestR030CreateLeaseRenewDoesNotRotateGenerationOrAllocation(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	eg, err := svc.AddEgress("测试节点", p1TestVless)
	if err != nil {
		t.Fatal(err)
	}
	svc.runtime = &Runtime{
		Paths: svc.Paths,
		createHook: func(context.Context, *Sandbox, Ports, io.Writer) error {
			return nil
		},
	}
	sb, err := svc.Create(context.Background(), "工作沙箱", eg.ID, func(string) {})
	if err != nil {
		t.Fatalf("Create should succeed with injected runtime: %v", err)
	}
	ports, err := svc.Paths.LookupPorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	before, err := svc.portLeaseManager().lease(ports.SSH)
	if err != nil {
		t.Fatal(err)
	}
	if before.Generation == "" || before.AllocationID == "" || before.OwnerID != sb.ID {
		t.Fatalf("create lease identity incomplete: %+v", before)
	}

	if err := svc.touchSandboxLeases(sb.ID, "", ports, LeaseActive); err != nil {
		t.Fatalf("production renew path failed: %v", err)
	}
	after, err := svc.portLeaseManager().lease(ports.SSH)
	if err != nil {
		t.Fatal(err)
	}
	if after.Generation != before.Generation || after.AllocationID != before.AllocationID || after.OwnerID != before.OwnerID {
		t.Fatalf("renew rotated identity: before=%+v after=%+v", before, after)
	}
	if after.Revision <= before.Revision {
		t.Fatalf("renew should bump revision: before=%d after=%d", before.Revision, after.Revision)
	}

	err = svc.touchSandboxLeases(sb.ID, "forged-generation", ports, LeaseActive)
	if !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("wrong generation renew must conflict, got %v", err)
	}
	unchanged, err := svc.portLeaseManager().lease(ports.SSH)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.Generation != before.Generation || unchanged.AllocationID != before.AllocationID {
		t.Fatalf("failed renew changed lease: %+v", unchanged)
	}
}

func TestR030ScopedReleaseRejectsWrongAllocationAndKeepsPorts(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 37103}
	before := writeR030PortsAndLease(t, svc, sb.ID, "gen-scoped-release", ports)

	wrong := map[int]string{ports.SSH: "allocation-wrong"}
	released, blocked, err := svc.releaseRuntimePortsWithAllocations(sb.ID, "gen-scoped-release", wrong, ports, true)
	if err != nil {
		t.Fatalf("wrong allocation should be blocked without transport error, got %v", err)
	}
	if len(released) != 0 || len(blocked) != 1 {
		t.Fatalf("want one blocked lease and no release, released=%v blocked=%d", released, len(blocked))
	}
	if _, statErr := os.Stat(svc.Paths.portsPath(sb.ID)); statErr != nil {
		t.Fatalf("ports record must remain when allocation mismatches: %v", statErr)
	}
	active, err := svc.portLeaseManager().lease(ports.SSH)
	if err != nil {
		t.Fatal(err)
	}
	if active.AllocationID != before.AllocationID || active.Phase == LeaseReleased {
		t.Fatalf("blocked lease changed unexpectedly: %+v", active)
	}

	correct := map[int]string{ports.SSH: before.AllocationID}
	released, blocked, err = svc.releaseRuntimePortsWithAllocations(sb.ID, "gen-scoped-release", correct, ports, true)
	if err != nil {
		t.Fatalf("correct scoped release failed: %v", err)
	}
	if len(released) != 1 || len(blocked) != 0 {
		t.Fatalf("want one release and no block, released=%v blocked=%d", released, len(blocked))
	}
	if _, statErr := os.Stat(svc.Paths.portsPath(sb.ID)); !os.IsNotExist(statErr) {
		t.Fatalf("ports record should be removed after confirmed scoped release, err=%v", statErr)
	}
}

func TestR030StatsReadOnlyDoesNotAllocateMissingOrOverwriteCorruptPorts(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	sb.Status = StatusRunning
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}

	guestCalls := 0
	svc.runtime = &Runtime{
		Paths: svc.Paths,
		guestStatsHook: func(*Sandbox) (Stats, error) {
			guestCalls++
			return Stats{Running: true}, nil
		},
	}

	st, err := svc.Stats(sb.ID)
	if err != nil {
		t.Fatalf("missing ports should be a read-only zero-port result, got %v", err)
	}
	if !st.Running || guestCalls != 1 {
		t.Fatalf("unexpected stats result: %+v calls=%d", st, guestCalls)
	}
	if _, statErr := os.Stat(svc.Paths.portsPath(sb.ID)); !os.IsNotExist(statErr) {
		t.Fatalf("Stats must not allocate ports.json, stat=%v", statErr)
	}
	if entries, rerr := os.ReadDir(svc.Paths.PortsDir()); rerr == nil && len(entries) != 0 {
		t.Fatalf("Stats must not create lease/lock files, got %v", entries)
	}

	corruptPath := svc.Paths.portsPath(sb.ID)
	if err := os.MkdirAll(filepath.Dir(corruptPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeRaw, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	guestCalls = 0
	_, err = svc.Stats(sb.ID)
	if err == nil || !errors.Is(err, ErrPortsRecordInvalid) {
		t.Fatalf("corrupt ports must be a hard read error, got %v", err)
	}
	if guestCalls != 0 {
		t.Fatal("guest stats must not run after corrupt ports lookup")
	}
	afterRaw, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRaw) != string(beforeRaw) {
		t.Fatal("Stats overwrote corrupt ports record")
	}
}

func TestR030LegacyLoadPortsIsReadOnlyAndDoesNotAllocate(t *testing.T) {
	p := Paths{Local: t.TempDir(), Roaming: t.TempDir()}
	id := "sbx-load-readonly"

	if _, err := p.LoadPorts(id); !errors.Is(err, ErrPortsNotAllocated) {
		t.Fatalf("missing record must be ErrPortsNotAllocated, got %v", err)
	}
	if _, statErr := os.Stat(p.portsPath(id)); !os.IsNotExist(statErr) {
		t.Fatalf("LoadPorts must not allocate ports.json, stat=%v", statErr)
	}
	if entries, rerr := os.ReadDir(p.PortsDir()); rerr == nil && len(entries) != 0 {
		t.Fatalf("LoadPorts must not create port locks, got %d entries", len(entries))
	}

	corruptPath := p.portsPath(id)
	if err := os.MkdirAll(filepath.Dir(corruptPath), 0o755); err != nil {
		t.Fatal(err)
	}
	raw := []byte("{corrupt")
	if err := os.WriteFile(corruptPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.LoadPorts(id); !errors.Is(err, ErrPortsRecordInvalid) {
		t.Fatalf("corrupt record must be reported, got %v", err)
	}
	after, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(raw) {
		t.Fatal("read-only LoadPorts overwrote the corrupt record")
	}
}

func TestR030RemovePortRecordFilesPropagatesDeletionFailure(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	id := "sbx-remove-failure"
	primary := svc.Paths.portsPath(id)
	if err := os.MkdirAll(primary, 0o755); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(primary, "leftover")
	if err := os.WriteFile(child, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := svc.removePortRecordFiles(id); err == nil {
		t.Fatal("non-empty ports record directory deletion failure must be propagated")
	}
	if _, err := os.Stat(child); err != nil {
		t.Fatalf("failed deletion should leave the record tree untouched, stat=%v", err)
	}
}

func TestR030PortLeaseRemoveFailureMarksDegradedAndKeepsPorts(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 37104}

	m := svc.portLeaseManager()
	m.store = &failRemoveLeaseStore{memLeaseStore: newMemLeaseStore(), removeErr: errors.New("disk busy")}
	if err := svc.Paths.savePorts(sb.ID, ports); err != nil {
		t.Fatal(err)
	}
	if err := svc.acquireSandboxLeases(sb.ID, "gen-remove-failure", ports); err != nil {
		t.Fatal(err)
	}
	if err := svc.touchSandboxLeases(sb.ID, "gen-remove-failure", ports, LeaseActive); err != nil {
		t.Fatal(err)
	}

	released, blocked, err := svc.releaseRuntimePortsWithAllocations(sb.ID, "gen-remove-failure", nil, ports, true)
	if !errors.Is(err, ErrLeaseReleaseIncomplete) {
		t.Fatalf("want propagated release incomplete error, got %v", err)
	}
	if len(released) != 0 || len(blocked) != 1 {
		t.Fatalf("want blocked degraded lease, released=%v blocked=%d", released, len(blocked))
	}
	l, lerr := m.lease(ports.SSH)
	if lerr != nil {
		t.Fatalf("lease must remain: %v", lerr)
	}
	if l.Phase != LeaseDegraded {
		t.Fatalf("lease phase=%s, want degraded", l.Phase)
	}
	if _, statErr := os.Stat(svc.Paths.portsPath(sb.ID)); statErr != nil {
		t.Fatalf("ports record must remain after release failure: %v", statErr)
	}
}
