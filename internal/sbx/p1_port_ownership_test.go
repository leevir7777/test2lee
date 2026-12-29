package sbx

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const p1TestVless = "vless://11111111-2222-3333-4444-555555555555@example.com:61012?security=reality&sni=dl.google.com&fp=chrome&pbk=PUBKEY&sid=0123&type=tcp&flow=xtls-rprx-vision#Demo"

// LookupPorts is strictly read-only: a missing record must not create the
// Ports directory, write ports.json or touch locks.
func TestP1LookupDoesNotAllocate(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Local: dir}
	if _, err := p.LookupPorts("sbx_missing"); !errors.Is(err, ErrPortsNotAllocated) {
		t.Fatalf("want ErrPortsNotAllocated, got %v", err)
	}
	if _, err := os.Stat(p.PortsDir()); !os.IsNotExist(err) {
		t.Fatalf("read-only lookup must not create PortsDir, stat err=%v", err)
	}
	if _, err := os.Stat(p.portsPath("sbx_missing")); !os.IsNotExist(err) {
		t.Fatal("no ports.json may be written by lookup")
	}
}

// An existing but incomplete/corrupt record is ErrPortsRecordInvalid and must
// never be silently overwritten by a fresh allocation.
func TestP1EnsurePortsInvalidRecordNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Local: dir}
	id := "sbx_bad"
	if err := os.MkdirAll(p.BrowserDir(id), 0o755); err != nil {
		t.Fatal(err)
	}
	corrupt := []byte("{not valid json")
	if err := os.WriteFile(p.portsPath(id), corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnsurePorts(id); !errors.Is(err, ErrPortsRecordInvalid) {
		t.Fatalf("want ErrPortsRecordInvalid, got %v", err)
	}
	got, err := os.ReadFile(p.portsPath(id))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(corrupt) {
		t.Fatalf("corrupt record must be preserved, got %q", got)
	}
	if entries, _ := os.ReadDir(p.PortsDir()); len(entries) != 0 {
		t.Fatalf("no lock files may be allocated over a corrupt record: %v", entries)
	}
}

// N19: when the third port allocation fails, the two locks already taken in
// this all-or-nothing call are rolled back and no ports.json is persisted.
func TestP1AllocateFailureRollsBackPartialLocks(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Local: dir}
	old := allocateFreePort
	var n int
	allocateFreePort = func() (int, error) {
		n++
		if n >= 3 {
			return 0, errors.New("simulated no free port")
		}
		return 36000 + n, nil
	}
	t.Cleanup(func() { allocateFreePort = old })

	_, err := p.EnsurePorts("sbx_rollback")
	if err == nil {
		t.Fatal("allocation failure must propagate")
	}
	entries, rerr := os.ReadDir(p.PortsDir())
	if rerr != nil && !os.IsNotExist(rerr) {
		t.Fatal(rerr)
	}
	if len(entries) != 0 {
		t.Fatalf("partial lock files must be rolled back, got %v", entries)
	}
	if _, err := os.Stat(p.portsPath("sbx_rollback")); !os.IsNotExist(err) {
		t.Fatal("no ports.json may be written after failed allocation")
	}
}

// Ordinary Create records owner/generation/allocation leases and a lock.
func TestP1CreateAcquiresGenerationLease(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	eg, err := svc.AddEgress("测试节点", p1TestVless)
	if err != nil {
		t.Fatal(err)
	}
	svc.runtime = &Runtime{
		Paths: svc.Paths,
		createHook: func(_ context.Context, _ *Sandbox, _ Ports, _ io.Writer) error {
			return nil
		},
	}
	sb, err := svc.Create(context.Background(), "工作沙箱", eg.ID, func(string) {})
	if err != nil {
		t.Fatalf("Create should succeed with injected runtime: %v", err)
	}
	ports, perr := svc.Paths.LookupPorts(sb.ID)
	if perr != nil {
		t.Fatal(perr)
	}
	if ports.SSH == 0 {
		t.Fatal("SSH port must be allocated")
	}
	l, lerr := svc.portLeaseManager().lease(ports.SSH)
	if lerr != nil {
		t.Fatalf("create must acquire a lease: %v", lerr)
	}
	wantGen := proxyGeneration(sb)
	if l.Generation != wantGen || wantGen == "" {
		t.Fatalf("lease generation=%q want %q", l.Generation, wantGen)
	}
	if l.AllocationID == "" {
		t.Fatal("allocation_id must be recorded")
	}
	if l.Phase != LeaseActive {
		t.Fatalf("lease should be active after successful create, got %s", l.Phase)
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.PortsDir(), itoaTest(ports.SSH)+".lock")); err != nil {
		t.Fatalf("legacy lock file must exist: %v", err)
	}
}

func itoaTest(n int) string {
	if n <= 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// A sidecar carrying a generation cannot be released with an empty one.
func TestP1ReleaseEmptyGenerationRejected(t *testing.T) {
	m := newPortLeaseManagerForTest()
	ports := Ports{SSH: 37001}
	if err := m.Acquire("owner-a", "gen-a", ports); err != nil {
		t.Fatal(err)
	}
	_, _, err := m.Release("owner-a", "", ports, func(int) bool { return true })
	if !errors.Is(err, ErrLeaseGenerationRequired) {
		t.Fatalf("want ErrLeaseGenerationRequired, got %v", err)
	}
	l, gerr := m.lease(37001)
	if gerr != nil {
		t.Fatalf("lease must remain: %v", gerr)
	}
	if l.Phase == LeaseReleased {
		t.Fatal("lease must not be released on empty generation")
	}
}

// N20: a delayed old-generation release must not remove a newer generation's
// lease/allocation.
func TestP1OldGenerationReleaseDoesNotRemoveNew(t *testing.T) {
	m := newPortLeaseManagerForTest()
	ports := Ports{SSH: 38001}
	if err := m.Acquire("owner-a", "old-gen", ports); err != nil {
		t.Fatal(err)
	}
	if err := m.Acquire("owner-a", "new-gen", ports); err != nil {
		t.Fatal(err)
	}
	// Old generation + gone=true: blocked, nothing released.
	released, blocked, err := m.Release("owner-a", "old-gen", ports, func(int) bool { return true })
	if err != nil {
		t.Fatalf("mismatched generation should block without error, got %v", err)
	}
	if len(released) != 0 || len(blocked) != 1 {
		t.Fatalf("want one blocked lease and no release, got released=%v blocked=%v", released, blocked)
	}
	l, _ := m.lease(38001)
	if l.Generation != "new-gen" {
		t.Fatalf("new generation must be preserved, got %q", l.Generation)
	}
	// Wrong allocation id also blocks even with the right generation.
	alloc := l.AllocationID
	released, _, err = m.ReleaseScoped("owner-a", "new-gen", "alloc-other", ports, func(int) bool { return true })
	if err != nil || len(released) != 0 {
		t.Fatalf("wrong allocation must block, err=%v released=%v", err, released)
	}
	l2, _ := m.lease(38001)
	if l2.AllocationID != alloc {
		t.Fatal("allocation identity must be unchanged after blocked release")
	}
}

// A corrupt sidecar is surfaced by the orphan sweep instead of silently
// skipped; valid leases are untouched.
func TestP1SweepCorruptSidecarReturnsError(t *testing.T) {
	dir := t.TempDir()
	m := &PortLeaseManager{store: newFileLeaseStore(dir), now: time.Now}
	if err := m.Acquire("owner-x", "g", Ports{SSH: 39002}); err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(dir, "39001.lease.json")
	if err := os.WriteFile(corrupt, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := m.SweepOrphans(func(string) bool { return true }, func(string) bool { return true })
	if !errors.Is(err, ErrLeaseSidecarCorrupt) {
		t.Fatalf("want ErrLeaseSidecarCorrupt, got %v", err)
	}
	if _, err := os.Stat(corrupt); err != nil {
		t.Fatalf("corrupt sidecar must not be deleted: %v", err)
	}
	if _, err := m.lease(39002); err != nil {
		t.Fatalf("valid lease must be untouched: %v", err)
	}
}

// A sidecar deletion failure must degrade the lease and report an incomplete
// release rather than a false Released.
type failRemoveLeaseStore struct {
	*memLeaseStore
	removeErr error
}

func (f *failRemoveLeaseStore) remove(port int) error { return f.removeErr }

func TestP1ReleaseSidecarFailureMarksDegraded(t *testing.T) {
	base := newMemLeaseStore()
	m := &PortLeaseManager{store: &failRemoveLeaseStore{memLeaseStore: base, removeErr: errors.New("disk busy")}, now: time.Now}
	ports := Ports{SSH: 40001}
	if err := m.Acquire("owner-a", "g", ports); err != nil {
		t.Fatal(err)
	}
	released, _, err := m.Release("owner-a", "g", ports, func(int) bool { return true })
	if !errors.Is(err, ErrLeaseReleaseIncomplete) {
		t.Fatalf("want ErrLeaseReleaseIncomplete, got %v", err)
	}
	if len(released) != 0 {
		t.Fatal("nothing may be counted released on deletion failure")
	}
	l, gerr := m.lease(40001)
	if gerr != nil {
		t.Fatalf("lease retained: %v", gerr)
	}
	if l.Phase != LeaseDegraded {
		t.Fatalf("lease must be degraded, got %s", l.Phase)
	}
}

// Concurrent acquire of the same owner/generation is idempotent under the
// manager mutex and leaves a single lease.
func TestP1AcquireConcurrentSameGeneration(t *testing.T) {
	m := newPortLeaseManagerForTest()
	ports := Ports{SSH: 41001}
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- m.Acquire("owner-a", "g", ports)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent acquire failed: %v", err)
		}
	}
	all, err := m.List()
	if err != nil || len(all) != 1 {
		t.Fatalf("want exactly one lease, got %+v err=%v", all, err)
	}
}
