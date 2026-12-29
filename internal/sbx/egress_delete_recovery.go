package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// EgressDeleteRecoveryTarget is one durable per-sandbox recovery checkpoint.
// OriginalActive is a pointer so an intentionally empty original active
// selection is distinguishable from a field that was never recorded.
type EgressDeleteRecoveryTarget struct {
	SandboxID         string   `json:"sandbox_id"`
	SandboxName       string   `json:"sandbox_name,omitempty"`
	OriginalPool      []string `json:"original_pool"`
	OriginalActive    *string  `json:"original_active"`
	OriginalMode      string   `json:"original_mode"`
	Kernel            string   `json:"kernel,omitempty"`
	BeforeRevision    string   `json:"before_revision,omitempty"`
	LastOwnedRevision string   `json:"last_owned_revision,omitempty"`
	// ExpectedRevision is the numeric CAS counter token the retry must still
	// own (parsed from Before/Owned when absent). MutationID is the durable
	// batch/recovery mutation recorded atomically with the line commit.
	ExpectedRevision string `json:"expected_revision,omitempty"`
	MutationID       string `json:"mutation_id,omitempty"`
	Phase            string `json:"phase,omitempty"`
	Error            string `json:"error,omitempty"`
	Conflict         bool   `json:"conflict,omitempty"`
	ManualAction     string `json:"manual_action,omitempty"`
	Done             bool   `json:"done"`
	DoneAt           string `json:"done_at,omitempty"`
}

// EgressDeleteRecoveryRecord is the restart-safe RecoveryID aggregate. A
// RecoveryID is generated for every forced delete; only fully completed
// records are archived. Partial records remain readable and retryable.
type EgressDeleteRecoveryRecord struct {
	RecoveryID string `json:"recovery_id"`
	EgressID   string `json:"egress_id"`
	// OperationID/JobID bind the RecoveryID to the originating forced-delete
	// operation and any batch job. Owner/LeaseEpoch are the lightweight
	// cross-process fencing tokens (full job lease/heartbeat is the F08
	// scheduler layer). GlobalEgressRevision records the deleted egress row's
	// revision at delete time so a later egress overwrite is detectable.
	OperationID          string                                 `json:"operation_id,omitempty"`
	JobID                string                                 `json:"job_id,omitempty"`
	Owner                string                                 `json:"owner,omitempty"`
	LeaseEpoch           int64                                  `json:"lease_epoch,omitempty"`
	GlobalEgressRevision string                                 `json:"global_egress_revision,omitempty"`
	Phase                string                                 `json:"phase,omitempty"`
	Error                string                                 `json:"error,omitempty"`
	BeforeRevision       string                                 `json:"before_revision,omitempty"`
	LastOwnedRevision    string                                 `json:"last_owned_revision,omitempty"`
	EgressJSON           string                                 `json:"egress_json,omitempty"`
	EgressMetaJSON       string                                 `json:"egress_meta_json,omitempty"`
	CreatedAt            string                                 `json:"created_at"`
	UpdatedAt            string                                 `json:"updated_at,omitempty"`
	Archived             bool                                   `json:"archived,omitempty"`
	ArchivedAt           string                                 `json:"archived_at,omitempty"`
	Targets              map[string]*EgressDeleteRecoveryTarget `json:"targets"`
}

// ErrRecoveryArchived means a completed/archived RecoveryID was replayed.
// Archive records are audit-only and must never perform destructive writes.
var ErrRecoveryArchived = errors.New("强删恢复记录已归档（只读审计），禁止自动重放")

const (
	egressRecoveryActivePrefix   = "egress_delete_recovery_v2:"
	egressRecoveryIndexPrefix    = "egress_delete_recovery_index:"
	egressRecoveryArchivePrefix  = "egress_delete_recovery_archive:"
	egressRecoveryPhasePrepared  = "prepared"
	egressRecoveryPhaseRunning   = "recovering"
	egressRecoveryPhaseCompleted = "completed"
)

func egressRecoveryKey(recoveryID string) string {
	return egressRecoveryActivePrefix + recoveryID
}

func egressRecoveryIndexKey(egressID string) string {
	return egressRecoveryIndexPrefix + egressID
}

func egressRecoveryArchiveKey(recoveryID string) string {
	return egressRecoveryArchivePrefix + recoveryID
}

func (s *Service) saveEgressDeleteRecoveryRecord(rec *EgressDeleteRecoveryRecord) error {
	if rec == nil || strings.TrimSpace(rec.RecoveryID) == "" {
		return errors.New("recovery id is required")
	}
	rec.UpdatedAt = now()
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := s.Store.SetSetting(egressRecoveryKey(rec.RecoveryID), string(data)); err != nil {
		return err
	}
	if rec.Archived {
		// Archive copy is retained for audit; the active key is removed by the
		// caller after the index is updated.
		return s.Store.SetSetting(egressRecoveryArchiveKey(rec.RecoveryID), string(data))
	}
	return nil
}

func (s *Service) loadEgressDeleteRecoveryRecord(recoveryID string) (*EgressDeleteRecoveryRecord, error) {
	raw, err := s.Store.Setting(egressRecoveryKey(recoveryID))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		raw, err = s.Store.Setting(egressRecoveryArchiveKey(recoveryID))
		if err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(raw) == "" {
		return nil, ErrNotFound
	}
	var rec EgressDeleteRecoveryRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, fmt.Errorf("解析强删 RecoveryID 记录失败: %w", err)
	}
	if rec.Targets == nil {
		rec.Targets = map[string]*EgressDeleteRecoveryTarget{}
	}
	return &rec, nil
}

// loadActiveEgressDeleteRecoveryRecord reads only the live (non-archived)
// RecoveryID key. An archived copy is detected and returned as
// ErrRecoveryArchived instead of being silently replayed; the archive key is
// never used as a retry source.
func (s *Service) loadActiveEgressDeleteRecoveryRecord(recoveryID string) (*EgressDeleteRecoveryRecord, error) {
	raw, err := s.Store.Setting(egressRecoveryKey(recoveryID))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		if arch, aerr := s.Store.Setting(egressRecoveryArchiveKey(recoveryID)); aerr == nil && strings.TrimSpace(arch) != "" {
			return nil, ErrRecoveryArchived
		}
		return nil, ErrNotFound
	}
	var rec EgressDeleteRecoveryRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, fmt.Errorf("解析强删 RecoveryID 记录失败: %w", err)
	}
	if rec.Archived {
		return nil, ErrRecoveryArchived
	}
	if rec.Targets == nil {
		rec.Targets = map[string]*EgressDeleteRecoveryTarget{}
	}
	return &rec, nil
}

// ClaimEgressDeleteRecovery records the operation owner and a monotonic lease
// epoch on a live recovery record. It is the lightweight fencing hook for the
// job scheduler; the full heartbeat/lease expiry layer is deferred to 0.3.0.
func (s *Service) ClaimEgressDeleteRecovery(recoveryID, owner string) (int64, error) {
	rec, err := s.loadActiveEgressDeleteRecoveryRecord(recoveryID)
	if err != nil {
		return 0, err
	}
	rec.LeaseEpoch++
	if strings.TrimSpace(owner) != "" {
		rec.Owner = owner
	}
	if err := s.saveEgressDeleteRecoveryRecord(rec); err != nil {
		return 0, err
	}
	return rec.LeaseEpoch, nil
}

func (s *Service) recoveryIndex(egressID string) ([]string, error) {
	raw, err := s.Store.Setting(egressRecoveryIndexKey(egressID))
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if strings.TrimSpace(id) != "" {
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *Service) saveRecoveryIndex(egressID string, ids []string) error {
	if len(ids) == 0 {
		return s.Store.SetSetting(egressRecoveryIndexKey(egressID), "")
	}
	data, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(egressRecoveryIndexKey(egressID), string(data))
}

func (s *Service) latestEgressDeleteRecoveryRecord(egressID string) (*EgressDeleteRecoveryRecord, error) {
	ids, err := s.recoveryIndex(egressID)
	if err != nil {
		return nil, err
	}
	for i := len(ids) - 1; i >= 0; i-- {
		rec, lerr := s.loadEgressDeleteRecoveryRecord(ids[i])
		if lerr == nil && rec != nil && rec.EgressID == egressID && !rec.Archived {
			return rec, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Service) createEgressDeleteRecoveryRecord(egressID string, snaps map[string]*egressDeleteSnapshot) (string, *EgressDeleteRecoveryRecord, error) {
	return s.createEgressDeleteRecoveryRecordForOperation(egressID, snaps, "", "")
}

// createEgressDeleteRecoveryRecordForOperation binds the new RecoveryID to
// the originating forced-delete operation and optional batch job. Every
// target also gets its own durable mutation token used for the line-state
// CAS commit.
func (s *Service) createEgressDeleteRecoveryRecordForOperation(egressID string, snaps map[string]*egressDeleteSnapshot, operationID, jobID string) (string, *EgressDeleteRecoveryRecord, error) {
	recoveryID := "edr_" + randomHex(8)
	rec := &EgressDeleteRecoveryRecord{
		RecoveryID:  recoveryID,
		EgressID:    egressID,
		OperationID: strings.TrimSpace(operationID),
		JobID:       strings.TrimSpace(jobID),
		Phase:       egressRecoveryPhasePrepared,
		CreatedAt:   now(),
		Targets:     map[string]*EgressDeleteRecoveryTarget{},
	}
	ids := make([]string, 0, len(snaps))
	for sbID := range snaps {
		ids = append(ids, sbID)
	}
	sort.Strings(ids)
	for _, sbID := range ids {
		sn := snaps[sbID]
		if sn == nil {
			continue
		}
		var active *string
		if sn.active != "" || sn.activeSet {
			v := sn.active
			active = &v
		}
		kernel := sn.kernel
		if kernel == "" && sn.before != nil {
			kernel = s.kernel(sn.before)
		}
		beforeRev := sn.beforeRevision
		if beforeRev == "" && sn.before != nil {
			beforeRev = s.lineRevision(sbID)
		}
		ownedRev := sn.lastOwnedRevision
		if ownedRev == "" {
			ownedRev = beforeRev
		}
		rec.Targets[sbID] = &EgressDeleteRecoveryTarget{
			SandboxID:         sbID,
			SandboxName:       sandboxName(sn.before),
			OriginalPool:      append([]string(nil), sn.pool...),
			OriginalActive:    active,
			OriginalMode:      sn.mode,
			Kernel:            kernel,
			BeforeRevision:    beforeRev,
			LastOwnedRevision: ownedRev,
			ExpectedRevision:  beforeRev,
			MutationID:        "mu_" + randomHex(8),
			Phase:             egressRecoveryPhasePrepared,
		}
		if rec.BeforeRevision == "" {
			rec.BeforeRevision = beforeRev
		}
		if rec.LastOwnedRevision == "" {
			rec.LastOwnedRevision = ownedRev
		}
	}
	if err := s.saveEgressDeleteRecoveryRecord(rec); err != nil {
		return "", nil, err
	}
	index, _ := s.recoveryIndex(egressID)
	index = append(index, recoveryID)
	if err := s.saveRecoveryIndex(egressID, index); err != nil {
		return "", nil, err
	}
	// Preserve the legacy egress-keyed snapshot used by older tests/processes.
	legacy := egressDeleteRecoveryState{EgressID: egressID, UpdatedAt: now(), Items: map[string]egressDeleteRecoveryEntry{}}
	for sbID, t := range rec.Targets {
		active := ""
		if t.OriginalActive != nil {
			active = *t.OriginalActive
		}
		legacy.Items[sbID] = egressDeleteRecoveryEntry{
			Pool:    append([]string(nil), t.OriginalPool...),
			Active:  active,
			Mode:    t.OriginalMode,
			Running: snRunning(snaps[sbID]),
		}
	}
	if raw, err := json.Marshal(&legacy); err == nil {
		_ = s.Store.SetSetting(egressDeleteRecoveryKey(egressID), string(raw))
	}
	return recoveryID, rec, nil
}

// persistEgressDeleteRecoveryEgress stores the exact deleted egress row and
// its metadata before the destructive delete reaches the egress table. A
// process restart after row deletion can therefore restore the global exit
// record before any per-sandbox pool/active reconciliation.
func (s *Service) persistEgressDeleteRecoveryEgress(recoveryID string, eg *Egress, metaRaw string) error {
	if strings.TrimSpace(recoveryID) == "" {
		return errors.New("recovery id is required")
	}
	rec, err := s.loadEgressDeleteRecoveryRecord(recoveryID)
	if err != nil {
		return err
	}
	if eg != nil {
		data, merr := json.Marshal(eg)
		if merr != nil {
			return merr
		}
		rec.EgressJSON = string(data)
		rec.GlobalEgressRevision = eg.UpdatedAt
	}
	rec.EgressMetaJSON = metaRaw
	return s.saveEgressDeleteRecoveryRecord(rec)
}

// restoreEgressDeleteRecoveryEgress restores the global egress row/metadata
// required by every target. Existing rows/metadata are never overwritten by
// a retry: a concurrent user recovery wins and the caller must resolve the
// mismatch manually.
func (s *Service) restoreEgressDeleteRecoveryEgress(rec *EgressDeleteRecoveryRecord) error {
	if rec == nil {
		return errors.New("recovery record is required")
	}
	if _, err := s.Store.GetEgress(rec.EgressID); err != nil {
		if strings.TrimSpace(rec.EgressJSON) == "" {
			return fmt.Errorf("出口 %s 记录不存在，且 RecoveryID %s 未持久化出口行，无法恢复", rec.EgressID, rec.RecoveryID)
		}
		var eg Egress
		if err := json.Unmarshal([]byte(rec.EgressJSON), &eg); err != nil {
			return fmt.Errorf("解析 RecoveryID %s 中的出口记录失败: %w", rec.RecoveryID, err)
		}
		if err := s.Store.CreateEgress(&eg); err != nil {
			return fmt.Errorf("恢复出口行 %s 失败: %w", rec.EgressID, err)
		}
	}
	if strings.TrimSpace(rec.EgressMetaJSON) != "" {
		current, err := s.Store.Setting(egressMetaKey(rec.EgressID))
		if err == nil && strings.TrimSpace(current) == "" {
			if err := s.Store.SetSetting(egressMetaKey(rec.EgressID), rec.EgressMetaJSON); err != nil {
				return fmt.Errorf("恢复出口元数据 %s 失败: %w", rec.EgressID, err)
			}
		}
	}
	return nil
}

func sandboxName(sb *Sandbox) string {
	if sb == nil {
		return ""
	}
	return sb.Name
}

func snRunning(sn *egressDeleteSnapshot) bool {
	return sn != nil && sn.running
}

func (s *Service) updateEgressRecoveryTarget(recoveryID, sbID, phase, errText string, mutate func(*EgressDeleteRecoveryTarget)) error {
	rec, err := s.loadEgressDeleteRecoveryRecord(recoveryID)
	if err != nil {
		return err
	}
	target, ok := rec.Targets[sbID]
	if !ok {
		return fmt.Errorf("recovery %s 不含目标 %s", recoveryID, sbID)
	}
	if phase != "" {
		target.Phase = phase
	}
	if errText != "" {
		target.Error = errText
	}
	if mutate != nil {
		mutate(target)
	}
	rec.UpdatedAt = now()
	return s.saveEgressDeleteRecoveryRecord(rec)
}

func (s *Service) markEgressRecoveryTargetDone(recoveryID, sbID, ownedRevision string) error {
	return s.updateEgressRecoveryTarget(recoveryID, sbID, "done", "", func(t *EgressDeleteRecoveryTarget) {
		t.Done = true
		t.DoneAt = now()
		t.Error = ""
		t.Conflict = false
		t.ManualAction = ""
		if ownedRevision != "" {
			t.LastOwnedRevision = ownedRevision
		}
	})
}

func (s *Service) archiveEgressDeleteRecoveryIfComplete(rec *EgressDeleteRecoveryRecord) (bool, error) {
	if rec == nil {
		return false, nil
	}
	for _, t := range rec.Targets {
		if t == nil || !t.Done {
			return false, nil
		}
	}
	rec.Phase = egressRecoveryPhaseCompleted
	rec.Archived = true
	rec.ArchivedAt = now()
	if err := s.saveEgressDeleteRecoveryRecord(rec); err != nil {
		return false, err
	}
	index, _ := s.recoveryIndex(rec.EgressID)
	next := index[:0]
	for _, id := range index {
		if id != rec.RecoveryID {
			next = append(next, id)
		}
	}
	if err := s.saveRecoveryIndex(rec.EgressID, next); err != nil {
		return false, err
	}
	_ = s.Store.SetSetting(egressDeleteRecoveryKey(rec.EgressID), "")
	return true, nil
}

// RetryEgressDeleteRecoveryByID resumes a strong-delete recovery using a
// durable RecoveryID. Explicit sandboxIDs must be a subset of that record;
// an empty list means every still-pending target in the record. Current line
// revisions are CAS-checked against the operation's before/owned revisions.
func (s *Service) RetryEgressDeleteRecoveryByID(ctx context.Context, recoveryID string, sandboxIDs []string) (*EgressDeleteRecoveryReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	return s.retryEgressDeleteRecoveryByIDLocked(ctx, recoveryID, sandboxIDs, "", "", 0)
}

// RetryEgressDeleteRecoveryByIDForOperation is the operation-bound retry entry.
// When the recovery record was created for a specific delete operation, the
// caller's operation token must match; a mismatch is rejected before any
// egress row or line write.
func (s *Service) RetryEgressDeleteRecoveryByIDForOperation(ctx context.Context, recoveryID string, sandboxIDs []string, operationID string) (*EgressDeleteRecoveryReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	return s.retryEgressDeleteRecoveryByIDLocked(ctx, recoveryID, sandboxIDs, operationID, "", 0)
}

// RetryEgressDeleteRecoveryByIDWithToken additionally enforces the lightweight
// owner/lease fencing token. The full lease heartbeat/scheduler layer is
// deferred to 0.3.0; mismatched non-empty tokens are refused now.
func (s *Service) RetryEgressDeleteRecoveryByIDWithToken(ctx context.Context, recoveryID string, sandboxIDs []string, operationID, owner string, leaseEpoch int64) (*EgressDeleteRecoveryReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	return s.retryEgressDeleteRecoveryByIDLocked(ctx, recoveryID, sandboxIDs, operationID, owner, leaseEpoch)
}

func (s *Service) retryEgressDeleteRecoveryByIDLocked(ctx context.Context, recoveryID string, sandboxIDs []string, operationID, owner string, leaseEpoch int64) (*EgressDeleteRecoveryReport, error) {
	recoveryID = strings.TrimSpace(recoveryID)
	if recoveryID == "" {
		return nil, fmt.Errorf("%w: 恢复请求必须带有效 RecoveryID", ErrInvalid)
	}
	// Active-only load: an archived/complete RecoveryID must never be replayed
	// and its archive copy is audit-only.
	rec, err := s.loadActiveEgressDeleteRecoveryRecord(recoveryID)
	if errors.Is(err, ErrRecoveryArchived) {
		return nil, fmt.Errorf("%w: RecoveryID %s 已归档完成，不能自动重放；归档记录仅可只读审计，如需再次恢复请创建新的强删任务/RecoveryID", ErrInvalid, recoveryID)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: 无有效强删恢复记录 %s: %v", ErrInvalid, recoveryID, err)
	}
	// Operation/job/owner/lease binding is validated before any side effect.
	if strings.TrimSpace(operationID) != "" && rec.OperationID != "" && operationID != rec.OperationID {
		return nil, fmt.Errorf("%w: 恢复操作 %s 与 RecoveryID %s 绑定的删除操作 %s 不一致，拒绝执行", ErrInvalid, operationID, recoveryID, rec.OperationID)
	}
	if strings.TrimSpace(owner) != "" && rec.Owner != "" && owner != rec.Owner {
		return nil, fmt.Errorf("%w: RecoveryID %s 已由其他 owner 持有，拒绝抢占恢复", ErrInvalid, recoveryID)
	}
	if leaseEpoch > 0 && rec.LeaseEpoch > 0 && leaseEpoch != rec.LeaseEpoch {
		return nil, fmt.Errorf("%w: RecoveryID %s 的 lease epoch 已变化（%d != %d），拒绝过期重试", ErrInvalid, recoveryID, leaseEpoch, rec.LeaseEpoch)
	}

	// Validate the requested subset BEFORE restoring the global egress row or
	// touching any sandbox line: an illegal target must leave zero writes.
	requested := map[string]bool{}
	for _, id := range sandboxIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := rec.Targets[id]; !ok {
			return nil, fmt.Errorf("%w: 目标 %s 不在 RecoveryID %s 的记录子集中，拒绝恢复", ErrInvalid, id, recoveryID)
		}
		requested[id] = true
	}
	if len(requested) == 0 {
		for id, t := range rec.Targets {
			if t != nil && !t.Done {
				requested[id] = true
			}
		}
	}
	targets := make([]string, 0, len(requested))
	for id := range requested {
		targets = append(targets, id)
	}
	sort.Strings(targets)

	// The deleted global egress row/meta is restored lazily, per target, only
	// after that target's revision/ownership gate passes. An archived replay,
	// illegal subset, stale revision or post-delete user change must therefore
	// leave zero egress-row writes. restoreEgressDeleteRecoveryEgress is
	// idempotent and never overwrites an existing row.
	egressRestored := false

	report := &EgressDeleteRecoveryReport{
		EgressID:       rec.EgressID,
		RecoveryID:     recoveryID,
		EgressRestored: false,
		Items:          []EgressDeleteRecoveryItem{},
	}

	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancel()
	rec.Phase = egressRecoveryPhaseRunning
	_ = s.saveEgressDeleteRecoveryRecord(rec)

	for _, sbID := range targets {
		target := rec.Targets[sbID]
		if target == nil {
			continue
		}
		item := EgressDeleteRecoveryItem{
			SandboxID:   sbID,
			SandboxName: target.SandboxName,
			Status:      "recovered",
			Retryable:   true,
			RecoveryID:  recoveryID,
		}
		if target.Done {
			item.Status = "recovered"
			item.Phase = "done"
			item.PoolRestored = true
			item.ActiveRestored = true
			report.Items = append(report.Items, item)
			report.Recovered++
			continue
		}

		sb, gerr := s.get(sbID)
		if gerr != nil {
			s.markRecoveryFailure(rec, target, &item, "read", gerr)
			report.Items = append(report.Items, item)
			report.Degraded++
			continue
		}
		item.SandboxName = sb.Name
		curRev := s.lineRevision(sbID)
		ownedRev := target.LastOwnedRevision
		if target.BeforeRevision != "" && curRev != target.BeforeRevision && (ownedRev == "" || curRev != ownedRev) {
			target.Conflict = true
			target.Phase = "conflict"
			target.Error = "当前线路版本已不由本次强删恢复操作拥有"
			target.ManualAction = "请核对当前线路池、活动节点与模式；若当前选择是用户有意修改，请保留并手动处理，或生成新的 RecoveryID/操作版本后再恢复。"
			_ = s.saveEgressDeleteRecoveryRecord(rec)
			item.Status = "conflict"
			item.Conflict = true
			item.Phase = "conflict"
			item.Reason = target.Error + "；" + target.ManualAction
			item.ManualAction = target.ManualAction
			report.Items = append(report.Items, item)
			report.Conflicts++
			continue
		}

		// This target passed membership + ownership + revision prevalidation;
		// only now restore its deleted global egress row/metadata. Idempotent.
		if !egressRestored {
			if rerr := s.restoreEgressDeleteRecoveryEgress(rec); rerr != nil {
				s.markRecoveryFailure(rec, target, &item, "egress_row", rerr)
				report.Items = append(report.Items, item)
				report.Degraded++
				continue
			}
			egressRestored = true
			report.EgressRestored = true
		}

		ids, _ := s.Store.listLineIDs(sbID)
		// Atomic pool/order/mode restore with the owned revision CAS. The
		// active column is intentionally untouched here; it is committed
		// only after the candidate kernel is built and verified.
		expectedFingerprint := target.LastOwnedRevision
		if expectedFingerprint == "" {
			expectedFingerprint = target.BeforeRevision
		}
		if _, rerr := s.restoreEgressPoolAndModeCAS(sbID, rec.EgressID, target.OriginalPool, ids, target.OriginalMode, expectedFingerprint, target.MutationID); rerr != nil {
			if errors.Is(rerr, ErrLineRevisionConflict) {
				target.Conflict = true
				target.Phase = "conflict"
				target.Error = "恢复写入时线路版本已被其他操作修改（CAS 拒绝）"
				target.ManualAction = "请核对当前线路池、活动节点与模式；若为用户有意修改，请保留并手动处理，或生成新的 RecoveryID 后重试。"
				_ = s.saveEgressDeleteRecoveryRecord(rec)
				item.Status = "conflict"
				item.Conflict = true
				item.Phase = "conflict"
				item.Reason = target.Error + "；" + target.ManualAction
				item.ManualAction = target.ManualAction
				report.Items = append(report.Items, item)
				report.Conflicts++
				continue
			}
			s.markRecoveryFailure(rec, target, &item, "db_pool", rerr)
			report.Items = append(report.Items, item)
			report.Degraded++
			continue
		}
		item.PoolRestored = true
		ownedRev = s.lineRevision(sbID)
		target.LastOwnedRevision = ownedRev
		target.ExpectedRevision = ownedRev
		target.Phase = "pool_restored"
		_ = s.saveEgressDeleteRecoveryRecord(rec)

		expectedActive := ""
		if target.OriginalActive != nil {
			expectedActive = *target.OriginalActive
		}
		materializeExpected := expectedActive
		if materializeExpected == "" {
			materializeExpected = rec.EgressID
		}
		// A pending active switch means the currently rendered sing-box
		// config points at the forward/alternative node, so reading it back
		// against the original server before building the candidate would
		// loop-fail. Mihomo has a pool selector and can be rebuilt/verified
		// first; for sing-box the candidate config is written, started and
		// verified inside applyLineSwitch before the active CAS commit.
		willSwitchActive := expectedActive != "" && sb.CustomEgressID != expectedActive
		kernel := target.Kernel
		if kernel == "" {
			kernel = s.kernel(sb)
		}
		if sb.Status == StatusRunning && (kernel == KernelClash || !willSwitchActive) {
			mat, merr := s.ProxyMaterialize(restoreCtx, s.proxySnapshot(sb, materializeExpected))
			if merr != nil || mat == nil || !mat.Verified {
				reason := "运行态物化/验证失败"
				if merr != nil {
					reason = merr.Error()
				} else if mat != nil && mat.Reason != "" {
					reason = mat.Reason
				}
				s.markRecoveryFailure(rec, target, &item, "runtime_pool", errors.New(reason))
				report.Items = append(report.Items, item)
				report.Degraded++
				continue
			}
			item.RuntimeReady = true
		} else if sb.Status == StatusRunning && kernel == KernelSingbox && willSwitchActive && s.materializeEgressPoolHook != nil {
			// Preserve the injected pool-runtime failure seam even when the
			// stale-config readback is intentionally deferred.
			if herr := s.materializeEgressPoolHook(sb, materializeExpected); herr != nil {
				s.markRecoveryFailure(rec, target, &item, "runtime_pool", herr)
				report.Items = append(report.Items, item)
				report.Degraded++
				continue
			}
		}

		if expectedActive == "" {
			// Original active was intentionally empty. Do not select the
			// deleted egress or any other node. If the current active is a
			// post-user modification the CAS above already rejected it.
			if sb.CustomEgressID != "" && sb.CustomEgressID == rec.EgressID {
				err := errors.New("原 active 为空，但当前仍指向被删出口；需人工确认是否清除运行态选择")
				s.markRecoveryFailure(rec, target, &item, "active_verify", err)
				report.Items = append(report.Items, item)
				report.Degraded++
				continue
			}
			item.ActiveRestored = true
		} else if sb.CustomEgressID != expectedActive {
			originalEg, eerr := s.Store.GetEgress(expectedActive)
			if eerr != nil {
				s.markRecoveryFailure(rec, target, &item, "active_switch", fmt.Errorf("读取原 active 出口 %s 失败: %w", expectedActive, eerr))
				report.Items = append(report.Items, item)
				report.Degraded++
				continue
			}
			sb.lineMutationID = target.MutationID
			if _, serr := s.switchEgress(restoreCtx, sb, originalEg, target.OriginalMode, nil); serr != nil {
				if errors.Is(serr, ErrLineRevisionConflict) {
					target.Conflict = true
					target.Phase = "conflict"
					target.Error = "活动提交时线路版本已被其他操作修改（CAS 拒绝）"
					target.ManualAction = "请核对当前活动节点与模式；若为用户有意修改，请保留并手动处理，或创建新的 RecoveryID。"
					_ = s.saveEgressDeleteRecoveryRecord(rec)
					item.Status = "conflict"
					item.Conflict = true
					item.Phase = "conflict"
					item.Reason = target.Error
					item.ManualAction = target.ManualAction
					report.Items = append(report.Items, item)
					report.Conflicts++
					continue
				}
				s.markRecoveryFailure(rec, target, &item, "active_switch", serr)
				report.Items = append(report.Items, item)
				report.Degraded++
				continue
			}
			ownedRev = s.lineRevision(sbID)
			target.LastOwnedRevision = ownedRev
			target.Phase = "active_switched"
			_ = s.saveEgressDeleteRecoveryRecord(rec)

			verify, verr := s.VerifyEffectiveSelection(restoreCtx, s.proxySnapshot(sb, expectedActive))
			if verr != nil || verify == nil || !verify.Verified {
				reason := "切换后实际选择校验失败"
				if verr != nil {
					reason = verr.Error()
				} else if verify != nil && verify.Reason != "" {
					reason = verify.Reason
				}
				s.markRecoveryFailure(rec, target, &item, "active_verify", errors.New(reason))
				report.Items = append(report.Items, item)
				report.Degraded++
				continue
			}
			item.ActiveRestored = true
		} else {
			verify, verr := s.VerifyEffectiveSelection(restoreCtx, s.proxySnapshot(sb, expectedActive))
			if verr != nil || verify == nil || !verify.Verified {
				reason := "当前 active 回读验证失败"
				if verr != nil {
					reason = verr.Error()
				} else if verify != nil && verify.Reason != "" {
					reason = verify.Reason
				}
				s.markRecoveryFailure(rec, target, &item, "active_verify", errors.New(reason))
				report.Items = append(report.Items, item)
				report.Degraded++
				continue
			}
			item.ActiveRestored = true
		}

		target.Done = true
		target.DoneAt = now()
		target.Error = ""
		target.Conflict = false
		target.ManualAction = ""
		target.Phase = "done"
		target.LastOwnedRevision = s.lineRevision(sbID)
		if err := s.saveEgressDeleteRecoveryRecord(rec); err != nil {
			return report, err
		}
		item.Status = "recovered"
		item.Phase = "done"
		report.Items = append(report.Items, item)
		report.Recovered++
	}

	allDone, _ := s.archiveEgressDeleteRecoveryIfComplete(rec)
	if !allDone {
		rec.Phase = egressRecoveryPhaseRunning
		_ = s.saveEgressDeleteRecoveryRecord(rec)
	}
	if report.Degraded > 0 || report.Conflicts > 0 {
		return report, &EgressDeleteCompensationError{
			EgressID: rec.EgressID,
			Cause:    errors.New("强删恢复存在失败或冲突项，剩余状态已持久化，可按 RecoveryID 重试"),
			Report:   report,
		}
	}
	return report, nil
}

// SubscriptionCommitFailureJob is an independent failure record. It is never
// written into the subscription node list and is not used as a rollback
// snapshot, so a CAS-lost transaction cannot erase the concurrent winner.
type SubscriptionCommitFailureJob struct {
	JobID          string `json:"job_id"`
	SubscriptionID string `json:"subscription_id"`
	Revision       string `json:"revision,omitempty"`
	Committed      bool   `json:"committed"`
	Phase          string `json:"phase"`
	Error          string `json:"error"`
	CreatedAt      string `json:"created_at"`
}

const subscriptionCommitJobPrefix = "subscription_commit_jobs:"

func (s *Service) recordSubscriptionCommitFailure(subscriptionID string, revision any, err error) {
	s.recordSubscriptionErrorEvent(subscriptionID, revision, "commit_failed_transaction_rolled_back", err)
}

// recordSubscriptionErrorEvent persists a subscription error that could not
// be written into the subscription row (CAS lost or transaction rolled back)
// as an independent job. It never mutates the subscription node list.
func (s *Service) recordSubscriptionErrorEvent(subscriptionID string, revision any, phase string, err error) {
	if err == nil {
		err = errors.New("unknown subscription error")
	}
	job := SubscriptionCommitFailureJob{
		JobID:          "sj_" + randomHex(8),
		SubscriptionID: subscriptionID,
		Revision:       fmt.Sprint(revision),
		Committed:      false,
		Phase:          phase,
		Error:          err.Error(),
		CreatedAt:      now(),
	}
	if data, merr := json.Marshal(job); merr == nil {
		_ = s.Store.SetSetting(subscriptionCommitJobPrefix+job.JobID, string(data))
	}
}

// CompensateCommittedSubscriptionRuntimeRefresh is the only permitted
// post-commit compensation entry point. The DB commit has already succeeded;
// if the external runtime refresh fails, record the error against the exact
// committed revision and refuse to restore an old subscription snapshot when
// a newer user/concurrent revision exists.
func (s *Service) CompensateCommittedSubscriptionRuntimeRefresh(subscriptionID string, committedRevision any, refreshErr error) (SubscriptionCommitFailureJob, error) {
	committedRev := fmt.Sprint(committedRevision)
	job := SubscriptionCommitFailureJob{
		JobID:          "sj_" + randomHex(8),
		SubscriptionID: subscriptionID,
		Revision:       committedRev,
		Committed:      true,
		Phase:          "committed_runtime_refresh_failed",
		Error:          refreshErr.Error(),
		CreatedAt:      now(),
	}
	sub, err := s.GetSubscription(subscriptionID)
	if err != nil {
		job.Error += "; reload subscription failed: " + err.Error()
	} else if committedRev != "" && fmt.Sprint(sub.Revision) != committedRev {
		job.Phase = "committed_runtime_refresh_conflict"
		job.Error = fmt.Sprintf("提交后刷新失败，但当前 revision=%v 已不同于已提交 revision=%s；不恢复旧快照，请人工处理", sub.Revision, committedRev)
	}
	if data, merr := json.Marshal(job); merr == nil {
		if serr := s.Store.SetSetting(subscriptionCommitJobPrefix+job.JobID, string(data)); serr != nil {
			return job, serr
		}
	}
	return job, nil
}

func (s *Service) markRecoveryFailure(rec *EgressDeleteRecoveryRecord, target *EgressDeleteRecoveryTarget, item *EgressDeleteRecoveryItem, phase string, err error) {
	target.Phase = phase
	target.Error = err.Error()
	target.Done = false
	target.Conflict = phase == "conflict"
	if target.Conflict {
		target.ManualAction = "当前 revision 已不属于本恢复操作；请人工核对，不要让自动重试覆盖用户修改。"
	}
	item.Status = "degraded"
	item.Phase = phase
	item.Reason = err.Error()
	item.Retryable = true
	_ = s.saveEgressDeleteRecoveryRecord(rec)
}
