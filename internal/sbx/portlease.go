package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// PortLeasePhase is the lifecycle state of one port reservation. The old
// lock-file-only scheme had no owner/generation metadata, so a failed create,
// clone or uninstall could release a port that another generation still used.
type PortLeasePhase string

const (
	// LeaseAcquired: lock file and metadata written, runtime not yet ready.
	LeaseAcquired PortLeasePhase = "acquired"
	// LeaseActive: the owning generation is running/has started.
	LeaseActive PortLeasePhase = "active"
	// LeaseReleasing: deletion/uninstall in progress; release is gated on
	// confirmed unregistration and absence of guest processes.
	LeaseReleasing PortLeasePhase = "releasing"
	// LeaseReleased: terminal; the lease record is removed after the lock.
	LeaseReleased PortLeasePhase = "released"
	// LeaseOrphan: the owner row is gone and the runtime is confirmed absent;
	// the lease may be reaped by the next sweep.
	LeaseOrphan PortLeasePhase = "orphan"
	// LeaseDegraded: a release/cleanup attempt failed (lock or sidecar deletion
	// error, unknown runtime state). The lease and lock are retained so the
	// next retry can converge; it must never be reported as released.
	LeaseDegraded PortLeasePhase = "degraded"
)

// PortLease is the metadata sidecar of a host port lock (<port>.lock). It lives
// next to the lock under PortsDir as <port>.lease.json.
type PortLease struct {
	Port         int            `json:"port"`
	OwnerID      string         `json:"owner_id"`
	Generation   string         `json:"generation,omitempty"`
	AllocationID string         `json:"allocation_id,omitempty"`
	Revision     int            `json:"revision,omitempty"`
	Phase        PortLeasePhase `json:"phase"`
	AcquiredAt   string         `json:"acquired_at"`
	UpdatedAt    string         `json:"updated_at"`
	HeartbeatAt  string         `json:"heartbeat_at,omitempty"`
	LastError    string         `json:"last_error,omitempty"`
}

// ErrLeaseConflict means a lease is held by a different owner/generation and
// must not be overwritten or released by the caller.
var ErrLeaseConflict = errors.New("端口租约属于其他 owner/generation，拒绝覆盖或释放")

// ErrLeaseGenerationRequired means a sidecar carrying a generation was asked
// to release/renew with an empty generation. Empty generation is only allowed
// for legacy lock-only records that never had a sidecar generation.
var ErrLeaseGenerationRequired = errors.New("端口租约代次缺失，拒绝释放或续期")

// ErrLeaseReleaseIncomplete means the lock or sidecar deletion failed; the
// lease stays in releasing/degraded and the caller must not claim released.
var ErrLeaseReleaseIncomplete = errors.New("端口锁或租约文件清理失败，未完成释放")

// ErrLeaseSidecarCorrupt means a lease sidecar could not be parsed; orphan
// sweep must surface it instead of silently skipping the port.
var ErrLeaseSidecarCorrupt = errors.New("端口租约 sidecar 损坏或不可读")

// allowedLeaseTransitions is the explicit state machine. Releasing can roll
// back to active when deletion fails and the original instance is restarted.
var allowedLeaseTransitions = map[PortLeasePhase]map[PortLeasePhase]bool{
	LeaseAcquired: {
		LeaseActive: true, LeaseReleasing: true, LeaseOrphan: true, LeaseReleased: true, LeaseDegraded: true,
	},
	LeaseActive: {
		LeaseReleasing: true, LeaseOrphan: true, LeaseDegraded: true,
	},
	LeaseReleasing: {
		LeaseReleased: true, LeaseActive: true, LeaseOrphan: true, LeaseDegraded: true,
	},
	LeaseOrphan: {
		LeaseReleased: true, LeaseActive: true, LeaseReleasing: true, LeaseDegraded: true,
	},
	LeaseDegraded: {
		LeaseReleasing: true, LeaseActive: true, LeaseReleased: true, LeaseOrphan: true,
	},
	LeaseReleased: {},
}

func leaseTransitionAllowed(from, to PortLeasePhase) bool {
	if from == to {
		return true
	}
	return allowedLeaseTransitions[from][to]
}

// leaseStore is the persistence boundary; tests use an in-memory store.
type leaseStore interface {
	get(port int) (*PortLease, error)
	list() ([]*PortLease, error)
	save(l *PortLease) error
	remove(port int) error
}

type memLeaseStore struct {
	mu     sync.Mutex
	leases map[int]*PortLease
}

func newMemLeaseStore() *memLeaseStore {
	return &memLeaseStore{leases: map[int]*PortLease{}}
}

func (m *memLeaseStore) get(port int) (*PortLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[port]
	if !ok {
		return nil, os.ErrNotExist
	}
	cp := *l
	return &cp, nil
}

func (m *memLeaseStore) list() ([]*PortLease, error) {
	leases, _, err := m.listDetail()
	return leases, err
}

func (m *memLeaseStore) listDetail() ([]*PortLease, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*PortLease, 0, len(m.leases))
	for _, l := range m.leases {
		cp := *l
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, nil, nil
}

func (m *memLeaseStore) save(l *PortLease) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *l
	m.leases[l.Port] = &cp
	return nil
}

func (m *memLeaseStore) remove(port int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.leases, port)
	return nil
}

// fileLeaseStore persists one JSON sidecar per port. Writes are atomic
// (temp file + rename); the lock file itself is still owned by the legacy
// AllocatePorts code path in singbox.go (N1-owned).
type fileLeaseStore struct {
	dir string
}

func newFileLeaseStore(dir string) *fileLeaseStore { return &fileLeaseStore{dir: dir} }

func (f *fileLeaseStore) path(port int) string {
	return filepath.Join(f.dir, fmt.Sprintf("%d.lease.json", port))
}

func (f *fileLeaseStore) get(port int) (*PortLease, error) {
	data, err := os.ReadFile(f.path(port))
	if err != nil {
		return nil, err
	}
	var l PortLease
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("租约文件损坏 %s: %w", f.path(port), err)
	}
	return &l, nil
}

func (f *fileLeaseStore) list() ([]*PortLease, error) {
	leases, _, err := f.listDetail()
	return leases, err
}

// listDetail returns valid leases plus the names of sidecars that could not
// be parsed/read. Diagnostic List() tolerates corrupt files, but orphan sweep
// must surface them instead of silently skipping the port.
func (f *fileLeaseStore) listDetail() ([]*PortLease, []string, error) {
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var out []*PortLease
	var bad []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".lease.json") {
			continue
		}
		l, err := f.get(parseLeasePort(e.Name()))
		if err != nil {
			bad = append(bad, e.Name())
			continue
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, bad, nil
}

func parseLeasePort(name string) int {
	// <port>.lease.json
	base := strings.TrimSuffix(name, ".lease.json")
	var n int
	for _, c := range base {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func (f *fileLeaseStore) save(l *PortLease) error {
	if err := os.MkdirAll(f.dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path(l.Port) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path(l.Port))
}

func (f *fileLeaseStore) remove(port int) error {
	err := os.Remove(f.path(port))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// PortLeaseManager serializes in-process lease transitions and persists them.
// Cross-process safety is provided by atomic file replacement and the legacy
// O_EXCL lock files; the owner/generation check is best-effort CAS.
type PortLeaseManager struct {
	store leaseStore
	now   func() time.Time
	mu    sync.Mutex
}

func NewPortLeaseManager(p Paths) *PortLeaseManager {
	return &PortLeaseManager{store: newFileLeaseStore(p.PortsDir()), now: time.Now}
}

// newPortLeaseManagerForTest uses an in-memory store.
func newPortLeaseManagerForTest() *PortLeaseManager {
	return &PortLeaseManager{store: newMemLeaseStore(), now: time.Now}
}

func (m *PortLeaseManager) stamp(l *PortLease) {
	now := m.now().UTC().Format(time.RFC3339)
	if l.AcquiredAt == "" {
		l.AcquiredAt = now
	}
	l.UpdatedAt = now
}

// Acquire records leases for ports whose legacy lock files were just
// allocated. Same owner+generation is idempotent (retry after a crash);
// same owner with a new generation upgrades the generation (stable ports
// across a rebuild). A different owner is a conflict.
func (m *PortLeaseManager) Acquire(ownerID, generation string, ports Ports) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if generation == "" {
		// New lease sidecars must carry a real generation. Legacy lock-only
		// records (no sidecar) are handled by the gated release path.
		return fmt.Errorf("%w: owner=%s", ErrLeaseGenerationRequired, ownerID)
	}
	for _, port := range ports.list() {
		if port == 0 {
			continue
		}
		existing, err := m.store.get(port)
		switch {
		case errors.Is(err, os.ErrNotExist):
			l := &PortLease{Port: port, OwnerID: ownerID, Generation: generation, AllocationID: newAllocationID(), Phase: LeaseAcquired}
			m.stamp(l)
			if err := m.store.save(l); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if existing.OwnerID != ownerID {
				return fmt.Errorf("%w: port %d owned by %s/%s", ErrLeaseConflict, port, existing.OwnerID, existing.Generation)
			}
			if existing.Phase == LeaseReleased || existing.Phase == LeaseOrphan || existing.Phase == LeaseDegraded {
				existing.Phase = LeaseAcquired
			}
			existing.Generation = generation
			if existing.AllocationID == "" {
				existing.AllocationID = newAllocationID()
			}
			existing.Revision++
			existing.LastError = ""
			m.stamp(existing)
			if err := m.store.save(existing); err != nil {
				return err
			}
		}
	}
	return nil
}

// Renew upgrades the generation and transitions the phase for an existing
// same-owner lease (stable ports across rebuild/start). Unknown ports are
// created as acquired. An empty generation never downgrades an existing
// non-empty generation: the caller may be a legacy start path that only wants
// to move phase, but it cannot erase the generation identity.
func (m *PortLeaseManager) Renew(ownerID, generation string, ports Ports, phase PortLeasePhase) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, port := range ports.list() {
		if port == 0 {
			continue
		}
		existing, err := m.store.get(port)
		if errors.Is(err, os.ErrNotExist) {
			if generation == "" {
				return fmt.Errorf("%w: cannot create lease for port %d without generation", ErrLeaseGenerationRequired, port)
			}
			l := &PortLease{Port: port, OwnerID: ownerID, Generation: generation, AllocationID: newAllocationID(), Phase: phase}
			m.stamp(l)
			if err := m.store.save(l); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if existing.OwnerID != ownerID {
			return fmt.Errorf("%w: port %d owned by %s", ErrLeaseConflict, port, existing.OwnerID)
		}
		// Renew is heartbeat-only. It must never rotate generation/allocation;
		// a new runtime generation goes through explicit Acquire.
		if generation != "" && existing.Generation != "" && generation != existing.Generation {
			return fmt.Errorf("%w: port %d renewal cannot change generation %q to %q",
				ErrLeaseConflict, port, existing.Generation, generation)
		}
		if !leaseTransitionAllowed(existing.Phase, phase) {
			return fmt.Errorf("端口 %d 租约状态 %s 不能转到 %s", port, existing.Phase, phase)
		}
		existing.Phase = phase
		existing.Revision++
		existing.LastError = ""
		m.stamp(existing)
		if err := m.store.save(existing); err != nil {
			return err
		}
	}
	return nil
}

// newAllocationID produces a per-allocation identity. It is not a generation;
// it only distinguishes two acquisitions of the same owner/generation after a
// crash/retry so a delayed release cannot remove a newer allocation.
func newAllocationID() string {
	return "alloc-" + randomHex(12)
}

// Transition performs a CAS-like phase change. generation may be empty to
// match any generation of the same owner.
func (m *PortLeaseManager) Transition(port int, ownerID, generation string, to PortLeasePhase) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.store.get(port)
	if err != nil {
		return err
	}
	if l.OwnerID != ownerID {
		return fmt.Errorf("%w: port %d owner mismatch", ErrLeaseConflict, port)
	}
	if generation != "" && l.Generation != generation {
		return fmt.Errorf("%w: port %d generation mismatch (%s != %s)", ErrLeaseConflict, port, l.Generation, generation)
	}
	if !leaseTransitionAllowed(l.Phase, to) {
		return fmt.Errorf("端口 %d 租约状态 %s 不能转到 %s", port, l.Phase, to)
	}
	l.Phase = to
	m.stamp(l)
	return m.store.save(l)
}

// MarkError records a diagnostic on the lease without changing phase.
func (m *PortLeaseManager) MarkError(ownerID, generation string, ports Ports, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, port := range ports.list() {
		l, err := m.store.get(port)
		if err != nil || l.OwnerID != ownerID {
			continue
		}
		if generation != "" && l.Generation != generation {
			continue
		}
		l.LastError = msg
		m.stamp(l)
		_ = m.store.save(l)
	}
}

// Release removes the legacy lock files and lease sidecars only when the
// caller confirms the instance is unregistered and no guest process is alive.
// Ports whose lease is foreign, whose generation does not match, or whose gone
// gate is false are blocked and kept. It returns the released ports and the
// blocked leases.
//
// A sidecar that already carries a non-empty generation cannot be released by
// a caller passing an empty generation: that is the old bypass that let a
// delayed cleanup remove a newer generation's lock. Legacy lock-only records
// (no sidecar) are still releasable after the gone gate.
func (m *PortLeaseManager) Release(ownerID, generation string, ports Ports, gone func(port int) bool) (released []int, blocked []PortLease, err error) {
	return m.releaseScoped(ownerID, generation, "", nil, ports.list(), gone, false)
}

// ReleaseScoped additionally checks allocationID when non-empty. It is used by
// delayed/old-generation cleanup so a retried release cannot remove a lock
// that a newer allocation already owns.
func (m *PortLeaseManager) ReleaseScoped(ownerID, generation, allocationID string, ports Ports, gone func(port int) bool) (released []int, blocked []PortLease, err error) {
	return m.releaseScoped(ownerID, generation, allocationID, nil, ports.list(), gone, false)
}

// ReleaseScopedAllocations releases each port only when its generation and
// exact allocation id match the lease captured by the caller. A nil map means
// no per-port allocation expectation; callers should capture the map before a
// destructive operation when delayed cleanup may race a newer allocation.
func (m *PortLeaseManager) ReleaseScopedAllocations(ownerID, generation string, allocations map[int]string, ports Ports, gone func(port int) bool) (released []int, blocked []PortLease, err error) {
	return m.releaseScoped(ownerID, generation, "", allocations, ports.list(), gone, false)
}

// ReleaseOwnerConfirmed is the terminal owner-scoped cleanup used only after
// the caller has held the per-sandbox operation lock and positively confirmed
// the runtime is absent/gone (uninstall of an already-absent distro, or delete
// after unregister+gone confirmation). It still verifies owner and gone and
// records every generation it removed, but it does not require the caller to
// name the current generation. It must NEVER be used by delayed old-generation
// cleanup (that path uses Release/ReleaseScoped).
func (m *PortLeaseManager) ReleaseOwnerConfirmed(ownerID string, portList []int, gone func(port int) bool) (released []int, blocked []PortLease, err error) {
	return m.releaseScoped(ownerID, "", "", nil, portList, gone, true)
}

func (m *PortLeaseManager) releaseScoped(ownerID, generation, allocationID string, allocations map[int]string, portList []int, gone func(port int) bool, ownerConfirmed bool) (released []int, blocked []PortLease, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	removeLock := func(port int) error {
		// Lock files live in the same PortsDir as the lease store.
		if fs, ok := m.store.(*fileLeaseStore); ok {
			if rerr := os.Remove(filepath.Join(fs.dir, fmt.Sprintf("%d.lock", port))); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return rerr
			}
		}
		return nil
	}
	markDegraded := func(l *PortLease, msg string) {
		if l == nil {
			return
		}
		l.Phase = LeaseDegraded
		l.LastError = msg
		l.Revision++
		m.stamp(l)
		_ = m.store.save(l)
	}
	for _, port := range portList {
		if port == 0 {
			continue
		}
		l, gerr := m.store.get(port)
		switch {
		case gerr == nil:
			if l.OwnerID != ownerID {
				blocked = append(blocked, *l)
				continue
			}
			if !ownerConfirmed && generation == "" && l.Generation != "" {
				// Empty caller generation against a real sidecar generation:
				// refuse rather than silently bypassing the generation check.
				blocked = append(blocked, *l)
				err = fmt.Errorf("%w: port %d lease %s requires the owning generation", ErrLeaseGenerationRequired, port, l.Generation)
				return released, blocked, err
			}
			if !ownerConfirmed && generation != "" && l.Generation != "" && l.Generation != generation {
				blocked = append(blocked, *l)
				continue
			}
			expectedAllocation := allocationID
			if allocations != nil {
				if a, ok := allocations[port]; ok {
					expectedAllocation = a
				}
			}
			if expectedAllocation != "" && l.AllocationID != expectedAllocation {
				blocked = append(blocked, *l)
				continue
			}
			if l.Phase != LeaseReleasing && l.Phase != LeaseReleased && l.Phase != LeaseOrphan && l.Phase != LeaseDegraded {
				if !leaseTransitionAllowed(l.Phase, LeaseReleasing) {
					blocked = append(blocked, *l)
					continue
				}
				l.Phase = LeaseReleasing
				m.stamp(l)
				if serr := m.store.save(l); serr != nil {
					err = serr
					return released, blocked, err
				}
			}
		case errors.Is(gerr, os.ErrNotExist):
			// Legacy lock without lease metadata: gate on gone too.
			l = nil
		default:
			err = gerr
			return released, blocked, err
		}
		if gone != nil && !gone(port) {
			if l != nil {
				l.LastError = "实例尚未确认注销/仍有进程，端口保留"
				if l.Phase != LeaseDegraded {
					l.Phase = LeaseReleasing
				}
				l.Revision++
				m.stamp(l)
				_ = m.store.save(l)
				blocked = append(blocked, *l)
			} else {
				// Legacy lock without sidecar metadata: still return a typed
				// blocked receipt instead of silently omitting the port.
				blocked = append(blocked, PortLease{Port: port, OwnerID: ownerID, Phase: LeaseDegraded, LastError: "旧版端口锁尚无归属元数据且实例未确认注销，保留端口"})
			}
			continue
		}
		// Deletion order: lock first, then sidecar. A lock removal failure keeps
		// the sidecar and reports degraded; nothing is counted as released.
		if rerr := removeLock(port); rerr != nil {
			receipt := l
			if receipt == nil {
				receipt = &PortLease{Port: port, OwnerID: ownerID, Phase: LeaseDegraded, LastError: "锁文件删除失败：" + rerr.Error()}
			} else {
				markDegraded(receipt, "锁文件删除失败："+rerr.Error())
			}
			blocked = append(blocked, *receipt)
			err = fmt.Errorf("%w: port %d lock: %v", ErrLeaseReleaseIncomplete, port, rerr)
			return released, blocked, err
		}
		if l != nil {
			if rerr := m.store.remove(port); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				markDegraded(l, "租约文件删除失败："+rerr.Error())
				blocked = append(blocked, *l)
				err = fmt.Errorf("%w: port %d sidecar: %v", ErrLeaseReleaseIncomplete, port, rerr)
				return released, blocked, err
			}
		}
		released = append(released, port)
	}
	return released, blocked, nil
}

// ListOwner returns all leases of one sandbox (terminal owner-scoped cleanup
// and diagnostics).
func (m *PortLeaseManager) ListOwner(ownerID string) ([]PortLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.store.list()
	if err != nil {
		return nil, err
	}
	out := make([]PortLease, 0, len(all))
	for _, l := range all {
		if l.OwnerID == ownerID {
			out = append(out, *l)
		}
	}
	return out, nil
}

// CurrentGeneration returns the first non-empty generation recorded for the
// given ports. Delete paths capture it once from the observed sidecars so the
// release is scoped to the generation that was actually running.
func (m *PortLeaseManager) CurrentGeneration(ownerID string, ports Ports) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, port := range ports.list() {
		l, err := m.store.get(port)
		if err == nil && l.OwnerID == ownerID && l.Generation != "" {
			return l.Generation
		}
	}
	return ""
}

// CurrentAllocations captures exact per-port allocation ids for the observed
// generation. The caller must invoke this before a delayed destructive
// cleanup; ReleaseScopedAllocations then rejects a lease whose allocation was
// replaced even if the owner/generation text is somehow still compatible.
func (m *PortLeaseManager) CurrentAllocations(ownerID, generation string, ports Ports) map[int]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[int]string)
	if generation == "" {
		return out
	}
	for _, port := range ports.list() {
		if port == 0 {
			continue
		}
		l, err := m.store.get(port)
		if err == nil && l.OwnerID == ownerID && l.Generation == generation && l.AllocationID != "" {
			out[port] = l.AllocationID
		}
	}
	return out
}

// SweepOrphans reaps lease records whose owner row no longer exists AND whose
// runtime is confirmed gone. Leases of existing owners, or owners whose runtime
// state is unknown, are always kept. Released tombstones are deleted.
func (m *PortLeaseManager) SweepOrphans(ownerExists func(ownerID string) bool, runtimeGone func(ownerID string) bool) (reaped []PortLease, kept []PortLease, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var all []*PortLease
	var bad []string
	if detail, ok := m.store.(interface {
		listDetail() ([]*PortLease, []string, error)
	}); ok {
		var lerr error
		all, bad, lerr = detail.listDetail()
		if lerr != nil {
			return nil, nil, lerr
		}
	} else {
		var lerr error
		all, lerr = m.store.list()
		if lerr != nil {
			return nil, nil, lerr
		}
	}
	if len(bad) > 0 {
		// A corrupt/unreadable sidecar is evidence we cannot trust; fail the
		// whole sweep and leave every lock/sidecar untouched.
		return nil, nil, fmt.Errorf("%w: %s", ErrLeaseSidecarCorrupt, strings.Join(bad, ", "))
	}
	for _, l := range all {
		if l.Phase == LeaseReleased {
			if rerr := m.store.remove(l.Port); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return reaped, kept, fmt.Errorf("%w: port %d: %v", ErrLeaseReleaseIncomplete, l.Port, rerr)
			}
			continue
		}
		if ownerExists != nil && ownerExists(l.OwnerID) {
			kept = append(kept, *l)
			continue
		}
		if runtimeGone != nil && !runtimeGone(l.OwnerID) {
			// Unknown runtime state (query error): keep the lease and lock.
			kept = append(kept, *l)
			continue
		}
		if l.Phase != LeaseOrphan {
			l.Phase = LeaseOrphan
			m.stamp(l)
			if serr := m.store.save(l); serr != nil {
				return reaped, kept, serr
			}
		}
		if fs, ok := m.store.(*fileLeaseStore); ok {
			if rerr := os.Remove(filepath.Join(fs.dir, fmt.Sprintf("%d.lock", l.Port))); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				l.Phase = LeaseDegraded
				l.LastError = "孤儿锁文件删除失败：" + rerr.Error()
				m.stamp(l)
				_ = m.store.save(l)
				kept = append(kept, *l)
				return reaped, kept, fmt.Errorf("%w: port %d lock: %v", ErrLeaseReleaseIncomplete, l.Port, rerr)
			}
		}
		if rerr := m.store.remove(l.Port); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			l.Phase = LeaseDegraded
			l.LastError = "孤儿租约删除失败：" + rerr.Error()
			m.stamp(l)
			_ = m.store.save(l)
			kept = append(kept, *l)
			return reaped, kept, fmt.Errorf("%w: port %d sidecar: %v", ErrLeaseReleaseIncomplete, l.Port, rerr)
		}
		reaped = append(reaped, *l)
	}
	return reaped, kept, nil
}

// lease returns one lease (test/diagnostic read).
func (m *PortLeaseManager) lease(port int) (*PortLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.get(port)
}

// List returns all current leases (diagnostics).
func (m *PortLeaseManager) List() ([]PortLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.store.list()
	if err != nil {
		return nil, err
	}
	out := make([]PortLease, 0, len(all))
	for _, l := range all {
		out = append(out, *l)
	}
	return out, nil
}

// leaseManagers shares one manager per PortsDir across Service instances in
// the same process (the Service struct itself is N1-owned and cannot gain a
// field).
var leaseManagers sync.Map

func (s *Service) portLeaseManager() *PortLeaseManager {
	key := s.Paths.PortsDir()
	if v, ok := leaseManagers.Load(key); ok {
		return v.(*PortLeaseManager)
	}
	m := NewPortLeaseManager(s.Paths)
	actual, _ := leaseManagers.LoadOrStore(key, m)
	return actual.(*PortLeaseManager)
}

// acquireSandboxLeases records owner/generation metadata for freshly
// allocated stable ports. An error is returned (and recorded on the leases) so
// create/clone callers can roll back ports instead of leaving an unowned
// allocation.
func (s *Service) acquireSandboxLeases(ownerID, generation string, ports Ports) error {
	m := s.portLeaseManager()
	if err := m.Acquire(ownerID, generation, ports); err != nil {
		m.MarkError(ownerID, generation, ports, err.Error())
		return err
	}
	return nil
}

// touchSandboxLeases renews phase/generation for existing stable ports. An
// empty generation preserves the recorded generation rather than clearing it.
func (s *Service) touchSandboxLeases(ownerID, generation string, ports Ports, phase PortLeasePhase) error {
	if ports.SSH == 0 {
		return nil
	}
	m := s.portLeaseManager()
	if err := m.Renew(ownerID, generation, ports, phase); err != nil {
		m.MarkError(ownerID, generation, ports, err.Error())
		return err
	}
	return nil
}

// currentLeaseGeneration captures the generation recorded for the sandbox's
// ports at delete time. Delete paths must not guess a generation.
func (s *Service) currentLeaseGeneration(id string, ports Ports) string {
	return s.portLeaseManager().CurrentGeneration(id, ports)
}

// releaseRuntimePorts is the generation-scoped gated release used by clone and
// library-restore cleanup (delayed old-generation cleanup). Ports are removed
// (locks, lease sidecars and both ports.json copies) only when gone is true and
// the generation matches. When gone is false the leases are moved to releasing
// and retained; blocked/err is returned and the caller must not delete the
// business DB row or claim success.
func (s *Service) releaseRuntimePorts(id, generation string, ports Ports, gone bool) (released []int, blocked []PortLease, err error) {
	// Capture allocation ids from the exact generation before release. This is
	// the production scoped path; old generation release cannot remove a lease
	// whose allocation id has changed.
	allocations := s.currentLeaseAllocations(id, generation, ports)
	return s.releaseRuntimePortsScoped(id, generation, allocations, ports, gone)
}

// releaseRuntimePortsWithAllocations is used by delete/uninstall paths that
// captured the allocation set before stopping/unregistering the runtime.
func (s *Service) releaseRuntimePortsWithAllocations(id, generation string, allocations map[int]string, ports Ports, gone bool) (released []int, blocked []PortLease, err error) {
	if allocations == nil {
		allocations = s.currentLeaseAllocations(id, generation, ports)
	}
	return s.releaseRuntimePortsScoped(id, generation, allocations, ports, gone)
}

func (s *Service) releaseRuntimePortsScoped(id, generation string, allocations map[int]string, ports Ports, gone bool) (released []int, blocked []PortLease, err error) {
	m := s.portLeaseManager()
	released, blocked, err = m.ReleaseScopedAllocations(id, generation, allocations, ports, func(int) bool { return gone })
	if err != nil {
		return released, blocked, err
	}
	// Only a confirmed-gone terminal release may remove records. A not-yet-gone
	// release must leave ports.json so the caller can retry the releasing phase.
	if gone && len(blocked) == 0 {
		if rerr := s.removePortRecordFiles(id); rerr != nil {
			return released, blocked, rerr
		}
	}
	return released, blocked, nil
}

func (s *Service) removePortRecordFiles(id string) error {
	if rerr := os.Remove(s.Paths.portsPath(id)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return fmt.Errorf("删除浏览器端口记录失败: %w", rerr)
	}
	if rerr := os.Remove(s.Paths.portsMirrorPath(id)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return fmt.Errorf("删除耐久端口记录失败: %w", rerr)
	}
	return nil
}

func (s *Service) currentLeaseAllocations(id, generation string, ports Ports) map[int]string {
	if generation == "" {
		return map[int]string{}
	}
	return s.portLeaseManager().CurrentAllocations(id, generation, ports)
}

// releaseOwnerPortsAfterGone is the terminal delete/uninstall cleanup. It is
// only called after the per-sandbox operation lock is held and the runtime has
// been positively confirmed absent/gone. It releases every generation owned
// by the sandbox (the caller is the terminal owner operation), but still
// verifies owner and gone and never removes a lock whose deletion failed.
func (s *Service) releaseOwnerPortsAfterGone(id string, ports Ports, gone bool) (released []int, blocked []PortLease, err error) {
	m := s.portLeaseManager()
	portList := ports.list()
	// Include any lease sidecars not present in the captured ports.json.
	all, lerr := m.ListOwner(id)
	if lerr == nil {
		seen := map[int]bool{}
		for _, p := range portList {
			seen[p] = true
		}
		for _, l := range all {
			if !seen[l.Port] && l.Port != 0 {
				portList = append(portList, l.Port)
				seen[l.Port] = true
			}
		}
	}
	released, blocked, err = m.ReleaseOwnerConfirmed(id, portList, func(int) bool { return gone })
	if err != nil {
		return released, blocked, err
	}
	if gone && len(blocked) == 0 {
		if rerr := s.removePortRecordFiles(id); rerr != nil {
			return released, blocked, rerr
		}
	}
	return released, blocked, nil
}

// sweepOrphanPortLeases reaps leases whose owner DB row is gone and whose
// runtime is confirmed absent. It is safe to call on every start; existing
// owners and Unknown runtimes are never touched.
func (s *Service) sweepOrphanPortLeases() (reaped []PortLease, kept []PortLease) {
	if s == nil || s.Store == nil {
		return nil, nil
	}
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return nil, nil
	}
	exists := make(map[string]bool, len(all))
	for _, sb := range all {
		exists[sb.ID] = true
	}
	gone := func(ownerID string) bool {
		if s.runtime == nil {
			return false // no runtime handle: cannot confirm, keep the lease
		}
		ok, gerr := s.runtime.ConfirmRuntimeGone(&Sandbox{ID: ownerID})
		return gerr == nil && ok
	}
	reaped, kept, _ = s.portLeaseManager().SweepOrphans(
		func(owner string) bool { return exists[owner] }, gone)
	return reaped, kept
}

// RecoverOrphanPortLeases is the exported startup hook. The automatic
// process-start wiring lives in the service opener (owned by the concurrent
// N1 change); this method is also invoked lazily from ensureRuntimeForStart so
// ordinary starts perform the sweep without a service.go edit.
func (s *Service) RecoverOrphanPortLeases() (reaped []PortLease, kept []PortLease) {
	return s.sweepOrphanPortLeases()
}
