package sbx

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func p107Runtime(svc *Service, installed func(string) (bool, error), running func(string) (bool, error), del func(*Sandbox, bool) error) *Runtime {
	svc.Paths.Roaming = svc.Paths.Local
	rt := &Runtime{
		Paths:             svc.Paths,
		installedDistroFn: installed,
		runningFn:         running,
		deleteHook:        del,
	}
	svc.runtime = rt
	return rt
}

// ---- runtime state -------------------------------------------------------

func TestP107RuntimeUnknownNotFoldedToAbsent(t *testing.T) {
	svc := newFeatureService(t)
	queryErr := errors.New("wsl.exe broken")
	rt := p107Runtime(svc, func(string) (bool, error) { return false, queryErr }, nil, nil)
	sb := newFeatureSandbox(t, svc, "")

	state, err := rt.QueryRuntimeState(sb)
	if err == nil || state != RuntimeUnknown {
		t.Fatalf("want unknown+err, got state=%s err=%v", state, err)
	}
	if got := rt.SandboxRuntimeState(sb); got != RuntimeUnknown {
		t.Fatalf("sandbox state should be unknown, got %s", got)
	}
	if _, gerr := rt.ConfirmRuntimeGone(sb); gerr == nil {
		t.Fatal("ConfirmRuntimeGone must fail on query error")
	}
	// Legacy Registered keeps its folded boolean contract (false on error).
	if rt.Registered(sb) {
		t.Fatal("Registered legacy semantics must remain false on error")
	}

	// Destructive guard rejects Unknown.
	if gerr := svc.guardDestructiveRuntime(sb, "卸载"); !errors.Is(gerr, ErrInvalid) {
		t.Fatalf("guard should wrap ErrInvalid, got %v", gerr)
	}
}

func TestP107RuntimePreparingAndDegraded(t *testing.T) {
	svc := newFeatureService(t)
	rt := p107Runtime(svc, func(string) (bool, error) { return false, nil }, nil, nil)
	mk := func(id string, status Status) *Sandbox {
		sb := &Sandbox{ID: id, Name: id, Status: status, Timezone: "Asia/Shanghai", CreatedAt: now(), UpdatedAt: now()}
		if err := svc.Store.CreateSandbox(sb); err != nil {
			t.Fatal(err)
		}
		return sb
	}

	creating := mk("sbx_preparing", StatusCreating)
	if got := rt.SandboxRuntimeState(creating); got != RuntimePreparing {
		t.Fatalf("creating+absent should be preparing, got %s", got)
	}

	degraded := mk("sbx_degraded", StatusError)
	if got := rt.SandboxRuntimeState(degraded); got != RuntimeDegraded {
		t.Fatalf("error status should be degraded, got %s", got)
	}

	installed := mk("sbx_installed", StatusStopped)
	rt.installedDistroFn = func(string) (bool, error) { return true, nil }
	if got := rt.SandboxRuntimeState(installed); got != RuntimeInstalled {
		t.Fatalf("installed state, got %s", got)
	}
}

// Unknown WSL query refuses UninstallRuntime before backup/delete/ports.
func TestP107UninstallUnknownRefusesWithoutMutation(t *testing.T) {
	svc := newFeatureService(t)
	var deleteCalls int
	p107Runtime(svc,
		func(string) (bool, error) { return false, errors.New("query failed") },
		nil,
		func(*Sandbox, bool) error { deleteCalls++; return nil })
	sb := newFeatureSandbox(t, svc, "")

	err := svc.UninstallRuntime(context.Background(), sb.ID)
	if err == nil || !strings.Contains(err.Error(), "无法确认") {
		t.Fatalf("expected unknown-state refusal, got %v", err)
	}
	if deleteCalls != 0 {
		t.Fatal("delete hook must not run when state is unknown")
	}
	backups := svc.Paths.BackupsDir(sb.ID)
	if entries, _ := os.ReadDir(backups); len(entries) != 0 {
		t.Fatalf("no backup should be created on refusal, got %v", entries)
	}
	cur, gerr := svc.Store.GetSandbox(sb.ID)
	if gerr != nil || cur.Status != StatusStopped {
		t.Fatalf("row/status should be untouched: %+v err=%v", cur, gerr)
	}
}

// Absent runtime keeps the v0.2.27 uninstall semantic: clear locks/records and
// report "already absent" without a backup.
func TestP107UninstallAbsentClearsLocks(t *testing.T) {
	svc := newFeatureService(t)
	p107Runtime(svc, func(string) (bool, error) { return false, nil },
		func(string) (bool, error) { return false, nil }, nil)
	sb := newFeatureSandbox(t, svc, "")

	ports := Ports{SSH: 23456, VMSocks: 23457}
	if err := svc.Paths.savePorts(sb.ID, ports); err != nil {
		t.Fatal(err)
	}
	svc.acquireSandboxLeases(sb.ID, "gen-absent", ports)

	err := svc.UninstallRuntime(context.Background(), sb.ID)
	if err == nil || !strings.Contains(err.Error(), "已不存在") {
		t.Fatalf("expected already-absent sentinel, got %v", err)
	}
	if _, err := os.Stat(svc.Paths.portsPath(sb.ID)); !os.IsNotExist(err) {
		t.Fatal("ports.json should be removed on absent uninstall")
	}
	if _, err := os.Stat(svc.Paths.portsMirrorPath(sb.ID)); !os.IsNotExist(err) {
		t.Fatal("mirror ports.json should be removed")
	}
}

// ensureRuntimeForStart refuses to rebuild when WSL state is unknown.
func TestP107EnsureStartUnknownRefuses(t *testing.T) {
	svc := newFeatureService(t)
	var createCalls int
	p107Runtime(svc,
		func(string) (bool, error) { return false, errors.New("wsl down") },
		nil, nil)
	svc.runtime.createHook = func(context.Context, *Sandbox, Ports, io.Writer) error {
		createCalls++
		return nil
	}
	sb := newFeatureSandbox(t, svc, "")

	err := svc.ensureRuntimeForStart(context.Background(), sb, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "无法确认运行时状态") {
		t.Fatalf("expected refusal, got %v", err)
	}
	if createCalls != 0 {
		t.Fatal("Create must not be called on unknown state")
	}
}

// Installed start path renews leases to active without creating anything.
func TestP107EnsureStartInstalledRenewsLease(t *testing.T) {
	svc := newFeatureService(t)
	rt := p107Runtime(svc, func(string) (bool, error) { return true, nil }, nil, nil)
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 24567}
	if err := svc.Paths.savePorts(sb.ID, ports); err != nil {
		t.Fatal(err)
	}
	svc.acquireSandboxLeases(sb.ID, "g1", ports)

	if err := svc.ensureRuntimeForStart(context.Background(), sb, func(string) {}); err != nil {
		t.Fatal(err)
	}
	l, err := svc.portLeaseManager().lease(ports.SSH)
	if err != nil {
		t.Fatal(err)
	}
	if l.Phase != LeaseActive {
		t.Fatalf("lease should be active, got %+v", l)
	}
	_ = rt
}

// ---- failed create cleanup ----------------------------------------------

// DeleteRuntime failure while the distro is still registered must keep the
// DB row, ports.json and the lease; the caller must not DeleteSandbox.
func TestP107CleanupDeleteFailureKeepsRowAndLease(t *testing.T) {
	svc := newFeatureService(t)
	p107Runtime(svc,
		func(string) (bool, error) { return true, nil },
		func(string) (bool, error) { return false, nil },
		func(*Sandbox, bool) error { return errors.New("unregister denied") })
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 25678, VMSocks: 25679, ClashAPI: 25680}
	if err := svc.Paths.savePorts(sb.ID, ports); err != nil {
		t.Fatal(err)
	}
	svc.acquireSandboxLeases(sb.ID, "gen-fail", ports)

	cause := errors.New("create failed")
	err := svc.cleanupCreatedRuntime(sb, ports, "gen-fail", true, cause)
	if err == nil {
		t.Fatal("cleanup should return the retention error")
	}
	if !strings.Contains(err.Error(), "保留") {
		t.Fatalf("error should say records retained: %v", err)
	}
	if _, gerr := svc.Store.GetSandbox(sb.ID); gerr != nil {
		t.Fatalf("DB row must be retained: %v", gerr)
	}
	if _, err := os.Stat(svc.Paths.portsPath(sb.ID)); err != nil {
		t.Fatalf("ports.json must be retained: %v", err)
	}
	lease, lerr := svc.portLeaseManager().lease(ports.SSH)
	if lerr != nil {
		t.Fatalf("lease must be retained: %v", lerr)
	}
	if lease.Phase == LeaseReleased {
		t.Fatal("lease must not be released")
	}
}

// Confirmed removal releases gated leases and ports; DB deletion is the
// caller's responsibility and happens only after nil cleanup.
func TestP107CleanupGoneReleasesLeases(t *testing.T) {
	svc := newFeatureService(t)
	p107Runtime(svc,
		func(string) (bool, error) { return false, nil },
		func(string) (bool, error) { return false, nil },
		func(*Sandbox, bool) error { return nil })
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 26789}
	if err := svc.Paths.savePorts(sb.ID, ports); err != nil {
		t.Fatal(err)
	}
	svc.acquireSandboxLeases(sb.ID, "gen-ok", ports)

	if err := svc.cleanupCreatedRuntime(sb, ports, "gen-ok", true, errors.New("restore failed")); err != nil {
		t.Fatalf("cleanup should succeed once gone: %v", err)
	}
	if _, err := os.Stat(svc.Paths.portsPath(sb.ID)); !os.IsNotExist(err) {
		t.Fatal("ports.json should be removed after confirmed cleanup")
	}
	if _, err := svc.portLeaseManager().lease(ports.SSH); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lease should be removed, got %v", err)
	}
	// Simulate the caller's DB deletion after successful cleanup.
	if err := svc.Store.DeleteSandbox(sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.GetSandbox(sb.ID); err == nil {
		t.Fatal("row deleted only after cleanup confirmation")
	}
}

// Stable start ports must never be released by a failed-start cleanup even
// when the distro is partially removed.
func TestP107CleanupFailedStartKeepsPorts(t *testing.T) {
	svc := newFeatureService(t)
	p107Runtime(svc,
		func(string) (bool, error) { return false, nil },
		func(string) (bool, error) { return false, nil },
		func(*Sandbox, bool) error { return errors.New("busy dir") })
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 27890}
	if err := svc.Paths.savePorts(sb.ID, ports); err != nil {
		t.Fatal(err)
	}
	svc.acquireSandboxLeases(sb.ID, "start-gen", ports)

	err := svc.cleanupFailedStartRuntime(sb, errors.New("restore failed"))
	if err == nil {
		t.Fatal("partial delete should surface an error")
	}
	if _, err := os.Stat(svc.Paths.portsPath(sb.ID)); err != nil {
		t.Fatal("stable ports.json must be kept on failed start cleanup")
	}
	if _, lerr := svc.portLeaseManager().lease(ports.SSH); lerr != nil {
		t.Fatalf("lease must be kept: %v", lerr)
	}
}

// ---- clone end-to-end failure cleanup -----------------------------------

func p107CloneArchive(t *testing.T, svc *Service, src *Sandbox, badSHA bool) (*BackupInfo, string) {
	t.Helper()
	info := &BackupInfo{ID: "bk-clone"}
	dir := svc.Paths.BackupsDir(src.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, info.ID, "workspace.tar.gz")
	if err := os.MkdirAll(filepath.Dir(archive), 0o700); err != nil {
		t.Fatal(err)
	}
	faultMakeWorkspaceArchive(t, archive, map[string]string{"marker": "x"})
	info.SHA256 = faultSHA256File(t, archive)
	if badSHA {
		info.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	}
	return info, archive
}

// A bad clone archive is rejected before port allocation / DB insertion.
func TestP107CloneBadArchiveNoRowNoPorts(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	src := newFeatureSandbox(t, svc, "")
	p107Runtime(svc, func(string) (bool, error) { return true, nil }, nil, nil)
	orig := cloneBackupWorkspace
	t.Cleanup(func() { cloneBackupWorkspace = orig })
	cloneBackupWorkspace = func(_ *Service, _ *Sandbox) (*BackupInfo, error) {
		info, _ := p107CloneArchive(t, svc, src, true)
		return info, nil
	}

	_, err := svc.CloneSandbox(context.Background(), src.ID, "副本", true, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "校验失败") {
		t.Fatalf("expected stage verification failure, got %v", err)
	}
	all, _ := svc.Store.ListSandboxes()
	if len(all) != 1 {
		t.Fatalf("no clone row may be inserted, got %d sandboxes", len(all))
	}
	locks, _ := filepath.Glob(filepath.Join(svc.Paths.PortsDir(), "*.lock"))
	if len(locks) != 0 {
		t.Fatalf("no port locks may be allocated before stage, got %v", locks)
	}
}

// Create failure with an unconfirmed half-runtime keeps the clone DB row and
// ports/leases; the caller must not delete the row.
func TestP107CloneCreateFailureKeepsRowAndPorts(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	src := newFeatureSandbox(t, svc, "")
	rt := p107Runtime(svc,
		func(string) (bool, error) { return true, nil },
		func(string) (bool, error) { return false, nil },
		func(*Sandbox, bool) error { return errors.New("unregister denied") })
	rt.createHook = func(context.Context, *Sandbox, Ports, io.Writer) error {
		return errors.New("import failed")
	}
	orig := cloneBackupWorkspace
	t.Cleanup(func() { cloneBackupWorkspace = orig })
	cloneBackupWorkspace = func(_ *Service, _ *Sandbox) (*BackupInfo, error) {
		info, _ := p107CloneArchive(t, svc, src, false)
		return info, nil
	}

	_, err := svc.CloneSandbox(context.Background(), src.ID, "副本", true, func(string) {})
	if err == nil {
		t.Fatal("expected clone failure")
	}
	all, _ := svc.Store.ListSandboxes()
	if len(all) != 2 {
		t.Fatalf("clone row must be retained after failed cleanup, got %d", len(all))
	}
	var clone *Sandbox
	for _, sb := range all {
		if sb.ID != src.ID {
			clone = sb
		}
	}
	if clone == nil || clone.Status != StatusError {
		t.Fatalf("failed clone should be marked error: %+v", clone)
	}
	// At least one lock/lease remains.
	locks, _ := filepath.Glob(filepath.Join(svc.Paths.PortsDir(), "*.lock"))
	if len(locks) == 0 {
		t.Fatal("port locks should be retained when cleanup is unconfirmed")
	}
}

// ---- port lease state machine / orphan sweep -----------------------------

func TestP107LeaseAcquireIdempotentUpgradeConflict(t *testing.T) {
	m := newPortLeaseManagerForTest()
	ports := Ports{SSH: 31001, VMSocks: 31002}
	if err := m.Acquire("owner-a", "g1", ports); err != nil {
		t.Fatal(err)
	}
	// Same owner+generation idempotent.
	if err := m.Acquire("owner-a", "g1", ports); err != nil {
		t.Fatalf("idempotent acquire failed: %v", err)
	}
	// Same owner, newer generation upgrades.
	if err := m.Acquire("owner-a", "g2", ports); err != nil {
		t.Fatalf("generation upgrade failed: %v", err)
	}
	l, _ := m.store.get(31001)
	if l.Generation != "g2" || l.Phase != LeaseAcquired {
		t.Fatalf("unexpected lease: %+v", l)
	}
	// Different owner conflicts.
	if err := m.Acquire("owner-b", "g9", Ports{SSH: 31001}); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
}

func TestP107LeaseTransitions(t *testing.T) {
	m := newPortLeaseManagerForTest()
	_ = m.Acquire("a", "g", Ports{SSH: 32001})
	if err := m.Transition(32001, "a", "g", LeaseActive); err != nil {
		t.Fatal(err)
	}
	if err := m.Transition(32001, "a", "g", LeaseReleasing); err != nil {
		t.Fatal(err)
	}
	// Active -> released is illegal in the explicit state machine; the gated
	// Release path is the only one that removes a lease.
	_ = m.Acquire("a", "g", Ports{SSH: 32002})
	if err := m.Transition(32002, "a", "g", LeaseActive); err != nil {
		t.Fatal(err)
	}
	if err := m.Transition(32002, "a", "g", LeaseReleased); err == nil {
		t.Fatal("active->released must be rejected")
	}
	// Wrong generation rejected.
	if err := m.Transition(32001, "a", "wrong", LeaseReleased); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("generation mismatch should conflict, got %v", err)
	}
}

func TestP107LeaseReleaseGatedByGone(t *testing.T) {
	m := newPortLeaseManagerForTest()
	_ = m.Acquire("a", "g1", Ports{SSH: 33001})

	// Not gone: blocked, lease retained and moved to releasing.
	released, blocked, err := m.Release("a", "g1", Ports{SSH: 33001}, func(int) bool { return false })
	if err != nil || len(released) != 0 || len(blocked) != 1 {
		t.Fatalf("expected blocked, got rel=%v blocked=%v err=%v", released, blocked, err)
	}
	if _, gerr := m.store.get(33001); gerr != nil {
		t.Fatal("blocked lease must remain")
	}

	// Gone now: released.
	released, _, err = m.Release("a", "g1", Ports{SSH: 33001}, func(int) bool { return true })
	if err != nil || len(released) != 1 {
		t.Fatalf("expected release, got %v err=%v", released, err)
	}
	if _, gerr := m.store.get(33001); !errors.Is(gerr, os.ErrNotExist) {
		t.Fatal("lease should be removed after gone confirmation")
	}

	// Foreign generation is blocked even if gone.
	_ = m.Acquire("a", "g2", Ports{SSH: 33002})
	_, blocked, _ = m.Release("a", "old", Ports{SSH: 33002}, func(int) bool { return true })
	if len(blocked) != 1 {
		t.Fatalf("stale generation release must be blocked, got %+v", blocked)
	}
}

func TestP107OrphanSweepRules(t *testing.T) {
	m := newPortLeaseManagerForTest()
	// owner-gone + runtime gone -> reaped.
	_ = m.Acquire("missing", "g", Ports{SSH: 34001})
	// existing owner -> kept even if runtime absent.
	_ = m.Acquire("alive", "g", Ports{SSH: 34002})
	// missing owner but unknown runtime -> kept.
	_ = m.Acquire("unknown", "g", Ports{SSH: 34003})

	exists := func(id string) bool { return id == "alive" }
	gone := func(id string) bool { return id == "missing" }

	reaped, kept, err := m.SweepOrphans(exists, gone)
	if err != nil {
		t.Fatal(err)
	}
	if len(reaped) != 1 || reaped[0].OwnerID != "missing" {
		t.Fatalf("only missing+gone should be reaped, got %+v", reaped)
	}
	keptOwners := map[string]bool{}
	for _, l := range kept {
		keptOwners[l.OwnerID] = true
	}
	if !keptOwners["alive"] || !keptOwners["unknown"] {
		t.Fatalf("existing/unknown owners must be kept, got %+v", kept)
	}
}

func TestP107LeaseConcurrentAcquire(t *testing.T) {
	m := newPortLeaseManagerForTest()
	ports := Ports{SSH: 35001}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conflicts := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			owner := "same"
			if i%2 == 0 {
				owner = "other"
			}
			err := m.Acquire(owner, "g", ports)
			if err != nil && errors.Is(err, ErrLeaseConflict) {
				mu.Lock()
				conflicts++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if conflicts == 0 {
		t.Fatal("different owners contending for one port should produce conflicts")
	}
	l, err := m.store.get(35001)
	if err != nil {
		t.Fatal(err)
	}
	if l.OwnerID != "same" && l.OwnerID != "other" {
		t.Fatalf("unexpected winner %+v", l)
	}
}

func TestP107FileLeasePersistence(t *testing.T) {
	dir := t.TempDir()
	m := NewPortLeaseManager(Paths{Local: dir})
	ports := Ports{SSH: 36001}
	if err := m.Acquire("owner", "gen", ports); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "browsers", "ports", "36001.lease.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"owner_id": "owner"`) {
		t.Fatalf("lease sidecar missing owner: %s", data)
	}
	// Corrupt sidecar is ignored by list rather than crashing sweep.
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.List(); err != nil {
		t.Fatalf("corrupt lease should be skipped, got %v", err)
	}
}

// The exported startup recovery hook runs the same safe sweep.
func TestP107RecoverOrphanPortLeases(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	p107Runtime(svc,
		func(string) (bool, error) { return false, nil },
		func(string) (bool, error) { return false, nil }, nil)
	// A lease for a deleted DB owner with runtime gone (the row never existed
	// for this synthetic id).
	svc.acquireSandboxLeases("gone-owner", "g", Ports{SSH: 37001})
	// Keep one existing owner lease for the live sandbox row.
	svc.acquireSandboxLeases(sb.ID, "g2", Ports{SSH: 37002})

	reaped, kept := svc.RecoverOrphanPortLeases()
	if len(reaped) != 1 || reaped[0].OwnerID != "gone-owner" {
		t.Fatalf("expected one orphan reaped, got %+v", reaped)
	}
	if len(kept) != 1 || kept[0].OwnerID != sb.ID {
		t.Fatalf("existing owner lease kept, got %+v", kept)
	}
}
