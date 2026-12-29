package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// BatchAssignItem is the preview/execution outcome for one sandbox.
type BatchAssignItem struct {
	SandboxID        string           `json:"sandbox_id"`
	SandboxName      string           `json:"sandbox_name"`
	BeforeActive     string           `json:"before_active,omitempty"`
	BeforeRevision   string           `json:"before_revision,omitempty"`
	ExpectedRevision string           `json:"expected_revision,omitempty"`
	OwnedRevision    string           `json:"owned_revision,omitempty"`
	MutationID       string           `json:"mutation_id,omitempty"`
	AfterRevision    string           `json:"after_revision,omitempty"`
	InPoolBefore     bool             `json:"in_pool_before"`
	Action           string           `json:"action,omitempty"` // already_active | switch | add_and_switch | skipped
	Executable       bool             `json:"executable"`
	OK               bool             `json:"ok"`
	Reason           string           `json:"reason,omitempty"`
	Error            string           `json:"error,omitempty"`
	Undo             *BatchAssignUndo `json:"undo,omitempty"`
	RolledBack       bool             `json:"rolled_back,omitempty"`
	Conflict         bool             `json:"conflict,omitempty"`
	ManualAction     string           `json:"manual_action,omitempty"`
	RollbackError    string           `json:"rollback_error,omitempty"`
	// Resumable rollback: RollbackRevision records the line revision produced by
	// our own partial rollback steps, and RollbackPhase the last completed step.
	// A retry accepts either AfterRevision (no step done yet) or RollbackRevision
	// (our own progress) but still rejects any third-party change.
	RollbackRevision string `json:"rollback_revision,omitempty"`
	RollbackPhase    string `json:"rollback_phase,omitempty"`
	// Phase is the durable execution checkpoint for the forward assignment:
	// intent (undo/before_revision persisted before any external change),
	// adding, switching, done, failed. A crash between phases is reconciled by
	// ResumeBatchAssign using the real sandbox state and monotonic revision.
	Phase    string `json:"phase,omitempty"`
	IntentAt string `json:"intent_at,omitempty"`
}

type BatchAssignUndo struct {
	PreviousActive    string `json:"previous_active"`
	PreviousLabel     string `json:"previous_label"`
	PreviousProxyJSON string `json:"previous_proxy_json,omitempty"`
	PreviousMode      string `json:"previous_mode,omitempty"`
	AddedLine         bool   `json:"added_line"`
}

// BatchAssignReport is a persistent receipt for a batch line assignment.
type BatchAssignReport struct {
	ID          string            `json:"id"`
	EgressID    string            `json:"egress_id"`
	EgressName  string            `json:"egress_name"`
	Preview     bool              `json:"preview"`
	Status      string            `json:"status"` // preview | running | completed | partial | failed | rolled_back | partially_rolled_back | rollback_failed | rollback_conflict | receipt_write_failed
	PreviewID   string            `json:"preview_id,omitempty"`
	ParamsHash  string            `json:"params_hash,omitempty"`
	ExecutedAt  string            `json:"executed_at,omitempty"`
	CreatedAt   string            `json:"created_at"`
	UpdatedAt   string            `json:"updated_at,omitempty"`
	Total       int               `json:"total"`
	Executable  int               `json:"executable"`
	Succeeded   int               `json:"succeeded"`
	Failed      int               `json:"failed"`
	Skipped     int               `json:"skipped"`
	Conflicts   int               `json:"conflicts,omitempty"`
	Partial     bool              `json:"partial"`
	Items       []BatchAssignItem `json:"items"`
	RolledBack  bool              `json:"rolled_back,omitempty"`
	RollbackLog []string          `json:"rollback_log,omitempty"`
}

const batchAssignKey = "batch_assign:"

// lineRevision fingerprints the line state with a monotonic per-sandbox
// counter plus the content (selected egress, ordered pool, mode). The counter
// is bumped in the same SQLite transaction as every real membership/active/
// mode write, so an ABA return to identical content still yields a new
// revision and cannot be confused with the preview/after receipt. Ordinary
// sandbox changes such as rename, start or stop do not bump it.
func (s *Service) lineRevision(id string) string {
	sb, err := s.get(id)
	if err != nil {
		return ""
	}
	ids, _ := s.Store.listLineIDs(id)
	mode, _ := s.Store.lineMode(id)
	return fmt.Sprintf("rev=%d|%s|%s|%s", s.Store.lineRevisionCounter(id), sb.CustomEgressID, strings.Join(ids, ","), mode)
}

// parseLineRevisionCounter extracts the monotonic numeric counter from a
// lineRevision fingerprint. ok=false means the token carries no CAS counter
// (e.g. a legacy snapshot); callers disable the expected-revision fence in
// that case rather than treating it as revision 0.
func parseLineRevisionCounter(fp string) (int, bool) {
	if !strings.HasPrefix(fp, "rev=") {
		return 0, false
	}
	rest := strings.TrimPrefix(fp, "rev=")
	if i := strings.IndexByte(rest, '|'); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return 0, false
	}
	var n int
	if _, err := fmt.Sscanf(rest, "%d", &n); err != nil {
		return 0, false
	}
	return n, true
}

// expectedLineRevision returns the numeric CAS token for a sandbox's current
// fingerprint, or -1 when no counter is present so the write is not fenced.
func (s *Service) expectedLineRevision(id string) int {
	n, ok := parseLineRevisionCounter(s.lineRevision(id))
	if !ok {
		return -1
	}
	return n
}

// batchRevisionOwned reports whether cur is an accepted base/checkpoint of
// this mutation. BeforeRevision is the frozen preview/intent base;
// ExpectedRevision is the phase-specific CAS token; OwnedRevision is the last
// revision produced by this operation. Equal active egress content alone
// never proves ownership.
func batchRevisionOwned(it *BatchAssignItem, cur string) bool {
	if cur == "" {
		return false
	}
	if it.ExpectedRevision != "" && cur == it.ExpectedRevision {
		return true
	}
	if it.OwnedRevision != "" && cur == it.OwnedRevision {
		return true
	}
	if it.BeforeRevision != "" && cur == it.BeforeRevision {
		return true
	}
	return false
}

func (s *Service) saveBatchReport(rep *BatchAssignReport) error {
	if s.saveBatchReportHook != nil {
		return s.saveBatchReportHook(rep)
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(batchAssignKey+rep.ID, string(b))
}

// BatchAssignLines selects one egress for explicit sandboxes. preview=true
// reports planned changes and non-executable reasons without writing anything.
// Execution persists per-target intent/undo/before_revision/phase BEFORE the
// first external mutation, checkpoints every phase, and stops on receipt-write
// failure rather than continuing blind.
func (s *Service) BatchAssignLines(ctx context.Context, egressID string, sandboxIDs []string, preview bool, log func(string)) (BatchAssignReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	return s.batchAssign(ctx, egressID, sandboxIDs, "", preview, log)
}

// BatchAssignLinesBound executes a previously persisted preview receipt.
// previewID binds execution to the exact preview version: each target's
// before_revision is re-checked and a changed target is skipped as a conflict
// instead of being blindly executed.
type BatchExecuteRequest struct {
	PreviewID         string            `json:"preview_id,omitempty"`
	ParamsHash        string            `json:"params_hash,omitempty"`
	ExpectedRevisions map[string]string `json:"expected_revisions,omitempty"`
}

func batchParamsHash(egressID, previewID string, sandboxIDs []string, revisions map[string]string) string {
	ids := append([]string(nil), sandboxIDs...)
	sort.Strings(ids)
	keys := make([]string, 0, len(revisions))
	for id := range revisions {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("egress=" + egressID + "\npreview=" + previewID + "\nids=" + strings.Join(ids, ",") + "\n")
	for _, id := range keys {
		b.WriteString(id + "=" + revisions[id] + "\n")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func batchNormalizedIDs(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func batchPreviewItemByID(prev *BatchAssignReport) map[string]BatchAssignItem {
	out := map[string]BatchAssignItem{}
	if prev == nil {
		return out
	}
	for _, it := range prev.Items {
		out[it.SandboxID] = it
	}
	return out
}

// batchFrozenRevisions returns only revisions that the preview actually
// fingerprinted. A sandbox that disappeared during preview has no line
// revision and is still included in the canonical target set; its empty
// revision must not be sent as a required mutation CAS token.
func batchFrozenRevisions(prev *BatchAssignReport, ids []string) map[string]string {
	items := batchPreviewItemByID(prev)
	revisions := map[string]string{}
	for _, id := range ids {
		if it, ok := items[id]; ok && strings.TrimSpace(it.BeforeRevision) != "" {
			revisions[id] = it.BeforeRevision
		}
	}
	return revisions
}

func batchCanonicalParamsHash(egressID, previewID string, ids []string, prev *BatchAssignReport) string {
	ids = batchNormalizedIDs(ids)
	return batchParamsHash(egressID, previewID, ids, batchFrozenRevisions(prev, ids))
}

// batchBoundExecuteRequest builds the strict request used by trusted
// in-process callers and the compatibility BatchAssignLinesBound helper.
// Browser/API clients must independently send the same canonical hash and
// frozen revision map; the server does not trust a caller-supplied hash.
func batchBoundExecuteRequest(egressID string, prev *BatchAssignReport, requestedIDs []string) BatchExecuteRequest {
	ids := batchNormalizedIDs(requestedIDs)
	if len(ids) == 0 && prev != nil {
		for _, it := range prev.Items {
			ids = append(ids, it.SandboxID)
		}
		ids = batchNormalizedIDs(ids)
	}
	if prev == nil {
		return BatchExecuteRequest{PreviewID: "", ParamsHash: "", ExpectedRevisions: map[string]string{}}
	}
	return BatchExecuteRequest{
		PreviewID:         prev.PreviewID,
		ParamsHash:        batchCanonicalParamsHash(egressID, prev.PreviewID, ids, prev),
		ExpectedRevisions: batchFrozenRevisions(prev, ids),
	}
}

func (s *Service) BatchAssignLinesBound(ctx context.Context, egressID string, sandboxIDs []string, previewID string, log func(string)) (BatchAssignReport, error) {
	prev, err := s.GetBatchAssignReport(previewID)
	if err != nil {
		return BatchAssignReport{}, err
	}
	return s.BatchAssignLinesBoundWithRequest(ctx, egressID, sandboxIDs, batchBoundExecuteRequest(egressID, &prev, sandboxIDs), log)
}

func (s *Service) BatchAssignLinesBoundWithRequest(ctx context.Context, egressID string, sandboxIDs []string, req BatchExecuteRequest, log func(string)) (BatchAssignReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	previewID := strings.TrimSpace(req.PreviewID)
	if previewID == "" {
		// Legacy unbound direct-execution compatibility path. It intentionally
		// accepts no preview hash/revision token: old clients and direct service
		// callers retain the previous immediate-execute semantics. HTTP handlers
		// only enter this branch when preview_id was omitted.
		return s.batchAssign(ctx, egressID, sandboxIDs, "", false, log)
	}
	prev, err := s.GetBatchAssignReport(previewID)
	if err != nil {
		return BatchAssignReport{}, fmt.Errorf("%w: 预览回执不存在或已过期，请重新预览", ErrInvalid)
	}
	if !prev.Preview || prev.Status != "preview" {
		return BatchAssignReport{}, fmt.Errorf("%w: 预览 %s 已执行或已失效，请重新预览", ErrInvalid, previewID)
	}
	if prev.EgressID != egressID {
		return BatchAssignReport{}, fmt.Errorf("%w: 预览属于出口 %s，与请求出口 %s 不一致", ErrInvalid, prev.EgressID, egressID)
	}

	boundIDs := batchNormalizedIDs(sandboxIDs)
	if len(boundIDs) == 0 {
		for _, it := range prev.Items {
			boundIDs = append(boundIDs, it.SandboxID)
		}
		boundIDs = batchNormalizedIDs(boundIDs)
	}
	if len(boundIDs) == 0 {
		return BatchAssignReport{}, fmt.Errorf("%w: 预览没有可绑定的目标沙箱", ErrInvalid)
	}
	itemsByID := batchPreviewItemByID(&prev)
	boundSet := map[string]bool{}
	for _, id := range boundIDs {
		boundSet[id] = true
		it, ok := itemsByID[id]
		if !ok {
			return BatchAssignReport{}, fmt.Errorf("%w: 执行目标 %s 不属于预览 %s，请重新预览", ErrInvalid, id, previewID)
		}
		if it.Executable {
			rev, ok := req.ExpectedRevisions[id]
			if !ok || strings.TrimSpace(rev) == "" {
				return BatchAssignReport{}, fmt.Errorf("%w: 绑定预览执行必须携带目标 %s 的非空 expected_revision（当前为空），请重新预览", ErrInvalid, id)
			}
			if strings.TrimSpace(rev) != it.BeforeRevision {
				return BatchAssignReport{}, fmt.Errorf("%w: 执行携带的 %s revision 与预览冻结版本不一致，请重新预览", ErrInvalid, id)
			}
		} else if it.BeforeRevision != "" {
			if rev, ok := req.ExpectedRevisions[id]; ok && strings.TrimSpace(rev) != "" &&
				strings.TrimSpace(rev) != it.BeforeRevision {
				return BatchAssignReport{}, fmt.Errorf("%w: 执行携带的 %s revision 与预览冻结版本不一致，请重新预览", ErrInvalid, id)
			}
		}
	}
	for id, rev := range req.ExpectedRevisions {
		id = strings.TrimSpace(id)
		if strings.TrimSpace(rev) == "" {
			return BatchAssignReport{}, fmt.Errorf("%w: expected_revisions[%s] 不能为空，请重新预览", ErrInvalid, id)
		}
		if !boundSet[id] {
			return BatchAssignReport{}, fmt.Errorf("%w: expected_revisions 包含不属于本次预览的目标 %s，请重新预览", ErrInvalid, id)
		}
	}
	for _, it := range prev.Items {
		if !boundSet[it.SandboxID] {
			return BatchAssignReport{}, fmt.Errorf("%w: 执行目标集合与预览不一致（缺少 %s），请重新预览", ErrInvalid, it.SandboxID)
		}
	}

	wantHash := batchCanonicalParamsHash(egressID, previewID, boundIDs, &prev)
	if strings.TrimSpace(req.ParamsHash) == "" {
		return BatchAssignReport{}, fmt.Errorf("%w: 绑定预览执行必须携带 params_hash，请重新预览", ErrInvalid)
	}
	if !strings.EqualFold(strings.TrimSpace(req.ParamsHash), wantHash) {
		return BatchAssignReport{}, fmt.Errorf("%w: 执行 params_hash 与预览目标/冻结 revision 不一致，请重新预览", ErrInvalid)
	}
	if prev.ParamsHash != "" && !strings.EqualFold(strings.TrimSpace(prev.ParamsHash), wantHash) {
		return BatchAssignReport{}, fmt.Errorf("%w: 预览保存的参数哈希与冻结目标不一致，预览已损坏，请重新预览", ErrInvalid)
	}
	if prev.ParamsHash != "" && !strings.EqualFold(strings.TrimSpace(req.ParamsHash), strings.TrimSpace(prev.ParamsHash)) {
		return BatchAssignReport{}, fmt.Errorf("%w: 执行参数哈希与预览保存的 params_hash 不一致，请重新预览", ErrInvalid)
	}
	// Seed a fresh execution receipt from the bound preview. BeforeRevision /
	// InPoolBefore / Action are the preview's frozen version; execution must
	// still re-verify them against current state.
	rep := prev
	rep.ID = "ba_" + randomHex(6)
	rep.Preview = false
	rep.Status = "running"
	rep.PreviewID = previewID
	rep.ExecutedAt = now()
	rep.CreatedAt = now()
	rep.UpdatedAt = now()
	rep.RolledBack = false
	rep.RollbackLog = nil
	for i := range rep.Items {
		it := &rep.Items[i]
		it.OK = false
		it.Conflict = false
		it.Error = ""
		it.Reason = ""
		it.Undo = nil
		it.AfterRevision = ""
		it.RolledBack = false
		it.RollbackError = ""
		it.RollbackRevision = ""
		it.RollbackPhase = ""
		it.Phase = ""
		it.IntentAt = ""
	}
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return BatchAssignReport{}, err
	}
	byID := map[string]*Sandbox{}
	for _, sb := range all {
		cp := *sb
		byID[sb.ID] = &cp
	}
	if err := s.persistForwardIntents(&rep, byID); err != nil {
		// The preview must remain consumable: no execution receipt/intent was
		// durably written and no external mutation has started.
		return rep, err
	}
	// Consume the preview only after the execution receipt and per-target
	// intents are durable. The copy above is the execution receipt; the original
	// preview is retained only as a consumed history marker.
	prev.Status = "executed"
	prev.ExecutedAt = now()
	if err := s.saveBatchReport(&prev); err != nil {
		return rep, fmt.Errorf("执行回执已持久化，但标记预览已消费失败：%w", err)
	}
	return s.runForwardExecution(ctx, &rep, byID, log)
}

// batchAssign builds a fresh preview/execute report.
func (s *Service) batchAssign(ctx context.Context, egressID string, sandboxIDs []string, previewID string, preview bool, log func(string)) (BatchAssignReport, error) {
	if log == nil {
		log = func(string) {}
	}
	egressID = strings.TrimSpace(egressID)
	if len(sandboxIDs) == 0 {
		return BatchAssignReport{}, fmt.Errorf("%w: 必须明确指定至少一个目标沙箱（不支持空列表默认全部）", ErrInvalid)
	}
	eg, err := s.Store.GetEgress(egressID)
	if err != nil {
		return BatchAssignReport{}, fmt.Errorf("%w: 出口不存在（%s）", ErrNotFound, egressID)
	}
	if err := s.EgressUsable(egressID); err != nil {
		return BatchAssignReport{}, err
	}
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return BatchAssignReport{}, err
	}
	byID := map[string]*Sandbox{}
	for _, sb := range all {
		cp := *sb
		byID[sb.ID] = &cp
	}
	targets := []string{}
	seen := map[string]bool{}
	for _, id := range sandboxIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		targets = append(targets, id)
	}
	if len(targets) == 0 {
		return BatchAssignReport{}, fmt.Errorf("%w: 目标沙箱列表为空", ErrInvalid)
	}
	report := BatchAssignReport{
		ID: "ba_" + randomHex(6), EgressID: egressID, EgressName: eg.EgressLabel,
		Preview: preview, Status: "preview", CreatedAt: now(), Items: []BatchAssignItem{},
	}
	if report.EgressName == "" {
		report.EgressName = eg.Name
	}
	for _, id := range targets {
		item := BatchAssignItem{SandboxID: id}
		sb := byID[id]
		if sb == nil {
			item.Action = "skipped"
			item.Reason = "沙箱不存在（已删除或过期）"
			report.Skipped++
			report.Items = append(report.Items, item)
			continue
		}
		item.SandboxName = sb.Name
		item.BeforeActive = sb.CustomEgressID
		item.BeforeRevision = s.lineRevision(sb.ID)
		ids, _ := s.Store.listLineIDs(sb.ID)
		item.InPoolBefore = containsString(ids, egressID)
		if sb.CustomEgressID == egressID {
			item.Action = "already_active"
			item.Reason = "已是当前线路"
			report.Skipped++
			report.Items = append(report.Items, item)
			continue
		}
		if !item.InPoolBefore && len(ids) >= 8 {
			item.Action = "skipped"
			item.Reason = "线路池已满（最多 8 条）"
			report.Skipped++
			report.Items = append(report.Items, item)
			continue
		}
		if item.InPoolBefore {
			item.Action = "switch"
		} else {
			item.Action = "add_and_switch"
		}
		item.Executable = true
		item.MutationID = "bm_" + randomHex(6)
		item.ExpectedRevision = item.BeforeRevision
		report.Items = append(report.Items, item)
	}
	report.Total = len(report.Items)
	for _, it := range report.Items {
		if it.Executable {
			report.Executable++
		}
	}
	if preview {
		// Persist the preview so it has a stable version id and can be reopened
		// / bound at execution. ListBatchAssignReports hides preview receipts.
		report.PreviewID = report.ID
		report.ParamsHash = batchCanonicalParamsHash(egressID, report.ID, targets, &report)
		if err := s.saveBatchReport(&report); err != nil {
			return report, fmt.Errorf("写入预览回执失败：%w", err)
		}
		return report, nil
	}

	report.Status = "running"
	report.ExecutedAt = now()
	if err := s.persistForwardIntents(&report, byID); err != nil {
		return report, err
	}
	return s.runForwardExecution(ctx, &report, byID, log)
}

// persistForwardIntents writes Undo/before_revision/phase=intent for every
// executable target before any external mutation. A receipt write failure
// aborts with no line change.
func (s *Service) persistForwardIntents(report *BatchAssignReport, byID map[string]*Sandbox) error {
	for i := range report.Items {
		it := &report.Items[i]
		if !it.Executable {
			continue
		}
		sb := byID[it.SandboxID]
		if sb == nil {
			continue
		}
		mode, _ := s.Store.lineMode(sb.ID)
		// Never overwrite an intent/undo already persisted for a crash-retry:
		// the original previous-active snapshot is what rollback needs.
		if it.Undo == nil {
			it.Undo = &BatchAssignUndo{
				PreviousActive:    sb.CustomEgressID,
				PreviousLabel:     sb.EgressLabel,
				PreviousProxyJSON: sb.ProxyConfigJSON,
				PreviousMode:      mode,
				AddedLine:         !it.InPoolBefore,
			}
		}
		if it.BeforeRevision == "" {
			it.BeforeRevision = s.lineRevision(sb.ID)
		}
		if it.MutationID == "" {
			it.MutationID = "bm_" + randomHex(6)
		}
		if it.ExpectedRevision == "" {
			it.ExpectedRevision = it.BeforeRevision
		}
		if it.Phase == "" {
			it.Phase = "intent"
			it.IntentAt = now()
		}
	}
	return s.saveBatchReport(report)
}

// runForwardExecution performs the per-target revision guard and the
// add/switch state machine with durable phase checkpoints. A receipt
// persistence failure is fatal: execution stops rather than continuing to
// mutate sandboxes whose receipt cannot be recorded.
func (s *Service) runForwardExecution(ctx context.Context, report *BatchAssignReport, byID map[string]*Sandbox, log func(string)) (BatchAssignReport, error) {
	receiptFailed := false
	for i := range report.Items {
		it := &report.Items[i]
		if !it.Executable {
			continue
		}
		// Re-validate the frozen preview/owned revision chain. A monotonic
		// counter makes even an ABA content return a conflict. A current
		// revision that is neither the preview base nor an owned checkpoint
		// means a user/other operation changed the target after this intent.
		curRev := s.lineRevision(it.SandboxID)
		if !batchRevisionOwned(it, curRev) {
			it.Conflict = true
			it.Action = "skipped"
			it.Phase = "conflict"
			it.Reason = "预览版本已过期或线路被其他操作修改（revision 不属本 mutation），未执行，请重新预览或手动处理"
			it.ManualAction = "请核对当前 active、线路池与模式；若变更为用户有意修改，请保留现状并重新预览，或在确认属于本操作后使用带 owned revision 的恢复入口。"
			report.Skipped++
			report.Conflicts++
			if err := s.saveBatchReport(report); err != nil {
				receiptFailed = true
				break
			}
			continue
		}
		sb := byID[it.SandboxID]
		if sb == nil {
			it.Executable = false
			it.Action = "skipped"
			it.Reason = "沙箱在执行前已被删除"
			report.Skipped++
			if err := s.saveBatchReport(report); err != nil {
				receiptFailed = true
				break
			}
			continue
		}
		if fatal := s.executeOneForwardItem(ctx, report, i, sb, log); fatal {
			receiptFailed = true
			break
		}
	}
	if receiptFailed {
		report.Status = "receipt_write_failed"
		_ = s.saveBatchReport(report)
		return *report, errors.New("批量回执写入失败，已停止后续执行；请打开回执核对真实线路状态，或使用恢复/回滚入口")
	}
	switch {
	case report.Succeeded > 0 && (report.Failed > 0 || report.Conflicts > 0):
		report.Status = "partial"
		report.Partial = true
	case report.Succeeded > 0:
		report.Status = "completed"
	case report.Conflicts > 0:
		report.Status = "conflict"
		report.Partial = true
	case report.Failed > 0:
		report.Status = "failed"
	default:
		report.Status = "completed"
	}
	report.UpdatedAt = now()
	if err := s.saveBatchReport(report); err != nil {
		return *report, fmt.Errorf("批量执行完成但最终回执写入失败（结果请以当前线路为准）：%w", err)
	}
	return *report, nil
}

// executeOneForwardItem runs one target's add/switch with phase checkpoints.
// It records item-level failures in the receipt and returns fatal=true only
// when a receipt write fails (caller must stop).
func (s *Service) executeOneForwardItem(ctx context.Context, report *BatchAssignReport, idx int, sb *Sandbox, log func(string)) bool {
	it := &report.Items[idx]
	egressID := report.EgressID
	checkpoint := func(phase string) bool {
		it.Phase = phase
		if err := s.saveBatchReport(report); err != nil {
			return false
		}
		return true
	}
	if !it.InPoolBefore {
		if !checkpoint("adding") {
			return true
		}
		if _, aerr := s.addLineLocked(sb.ID, egressID); aerr != nil {
			it.Error = "加入线路池失败：" + aerr.Error()
			it.Phase = "failed"
			report.Failed++
			_ = s.saveBatchReport(report)
			return false
		}
		it.OwnedRevision = s.lineRevision(sb.ID)
		it.ExpectedRevision = it.OwnedRevision
		if err := s.saveBatchReport(report); err != nil {
			return true
		}
	}
	if !checkpoint("switching") {
		return true
	}
	if _, serr := s.selectLineLocked(ctx, sb.ID, egressID, LineModeManual, log, it.MutationID); serr != nil {
		it.Error = serr.Error()
		cleanupErrs := []string{}
		if !it.InPoolBefore {
			if rerr := s.Store.removeLine(sb.ID, egressID); rerr != nil {
				cleanupErrs = append(cleanupErrs, "移除新增线路失败："+rerr.Error())
			} else if old, gerr := s.get(sb.ID); gerr == nil && old.Status == StatusRunning {
				if rerr := s.refreshPool(old); rerr != nil {
					cleanupErrs = append(cleanupErrs, "刷新线路池失败："+rerr.Error())
				}
			}
		}
		if len(cleanupErrs) > 0 {
			it.Error += "；补偿异常：" + strings.Join(cleanupErrs, "；")
		}
		it.Phase = "failed"
		report.Failed++
		if err := s.saveBatchReport(report); err != nil {
			return true
		}
		return false
	}
	it.OK = true
	it.Phase = "done"
	it.AfterRevision = s.lineRevision(sb.ID)
	it.OwnedRevision = it.AfterRevision
	it.ExpectedRevision = it.AfterRevision
	report.Succeeded++
	if err := s.saveBatchReport(report); err != nil {
		return true
	}
	return false
}

// ResumeBatchAssign reconciles an interrupted forward execution. For each
// unfinished executable target it inspects the real DB/proxy state:
//   - the target is already active (external switch landed before the crash):
//     mark done with the current revision (idempotent continuation);
//   - the line state is unchanged since the persisted intent: run the
//     remaining add/switch with checkpoints;
//   - otherwise a third-party/partial revision mismatch is reported as a
//     conflict and the target is NOT blindly changed.
func (s *Service) ResumeBatchAssign(ctx context.Context, reportID string, log func(string)) (BatchAssignReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	if log == nil {
		log = func(string) {}
	}
	report, err := s.GetBatchAssignReport(reportID)
	if err != nil {
		return BatchAssignReport{}, err
	}
	if report.Status == "completed" || report.Status == "rolled_back" {
		return report, nil
	}
	all, _ := s.Store.ListSandboxes()
	byID := map[string]*Sandbox{}
	for _, sb := range all {
		cp := *sb
		byID[sb.ID] = &cp
	}
	// Ensure intents/undo exist for any item that crashed before the first
	// checkpoint (older receipts).
	if err := s.persistForwardIntents(&report, byID); err != nil {
		return report, err
	}
	for i := range report.Items {
		it := &report.Items[i]
		if !it.Executable || it.OK || it.Conflict {
			continue
		}
		sb := byID[it.SandboxID]
		if sb == nil {
			it.Executable = false
			it.Action = "skipped"
			it.Reason = "沙箱已不存在"
			if err := s.saveBatchReport(&report); err != nil {
				return report, err
			}
			continue
		}
		curRev := s.lineRevision(sb.ID)
		inPool, _ := s.Store.listLineIDs(sb.ID)
		inPoolNow := containsString(inPool, report.EgressID)
		ownedFinal := it.AfterRevision != "" && curRev == it.AfterRevision
		ownedCheckpoint := it.OwnedRevision != "" && curRev == it.OwnedRevision
		baseUnchanged := it.BeforeRevision != "" && curRev == it.BeforeRevision
		// Active equality alone is not attribution. The receipt must match a
		// revision produced by this mutation (final after-switch or an
		// intermediate add/switch checkpoint) before marking success.
		if sb.CustomEgressID == report.EgressID && (ownedFinal || ownedCheckpoint) {
			it.OK = true
			it.Phase = "done"
			it.AfterRevision = curRev
			it.OwnedRevision = curRev
			it.ExpectedRevision = curRev
			it.Action = "switch"
			report.Succeeded++
			if err := s.saveBatchReport(&report); err != nil {
				return report, err
			}
			continue
		}
		if !baseUnchanged && !ownedCheckpoint && !ownedFinal {
			it.Conflict = true
			it.Phase = "conflict"
			it.Reason = "中断后无法把当前 revision 归因给本 mutation（可能是用户手动改了同一节点/另一节点，或仅有 pool 成员变化）；为避免误判成功或覆盖修改，已停止自动续接，请人工核对"
			it.ManualAction = "请核对当前 active、池成员、模式和 mutation_id；若当前状态是用户有意修改，请保留并重新预览；若确认是本操作已提交但回执丢失，请由人工按 owned/after revision 核对后标记完成。"
			if it.MutationID != "" {
				it.Reason += "；mutation_id=" + it.MutationID
			}
			if err := s.saveBatchReport(&report); err != nil {
				return report, err
			}
			report.Skipped++
			report.Conflicts++
			continue
		}
		// Align InPoolBefore only when the membership change is owned by this
		// mutation's intermediate checkpoint. A user-added member is not an
		// idempotent retry of the batch add.
		if inPoolNow && ownedCheckpoint && it.Phase != "done" {
			it.InPoolBefore = true
			it.ExpectedRevision = curRev
		}
		if fatal := s.executeOneForwardItem(ctx, &report, i, sb, log); fatal {
			return report, errors.New("恢复执行时回执写入失败，已停止")
		}
	}
	switch {
	case report.Succeeded > 0 && (report.Failed > 0 || report.Conflicts > 0):
		report.Status = "partial"
		report.Partial = true
	case report.Succeeded > 0:
		report.Status = "completed"
	case report.Conflicts > 0:
		report.Status = "conflict"
		report.Partial = true
	case report.Failed > 0:
		report.Status = "failed"
	default:
		report.Status = "completed"
	}
	report.UpdatedAt = now()
	if err := s.saveBatchReport(&report); err != nil {
		return report, err
	}
	return report, nil
}

// GetBatchAssignReport returns a stored batch receipt.
func (s *Service) GetBatchAssignReport(id string) (BatchAssignReport, error) {
	raw, err := s.Store.Setting(batchAssignKey + id)
	if err != nil || strings.TrimSpace(raw) == "" {
		return BatchAssignReport{}, ErrNotFound
	}
	var rep BatchAssignReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		return BatchAssignReport{}, err
	}
	return rep, nil
}

// ListBatchAssignReports returns recent receipts newest first.
func (s *Service) ListBatchAssignReports() []BatchAssignReport {
	out := []BatchAssignReport{}
	vals, err := s.Store.listSettings(batchAssignKey)
	if err != nil {
		return out
	}
	for _, v := range vals {
		var rep BatchAssignReport
		if json.Unmarshal([]byte(v), &rep) == nil && rep.ID != "" && !rep.Preview {
			out = append(out, rep)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			if out[j-1].CreatedAt < out[j].CreatedAt || (out[j-1].CreatedAt == out[j].CreatedAt && out[j-1].ID < out[j].ID) {
				out[j-1], out[j] = out[j], out[j-1]
			} else {
				break
			}
		}
	}
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

// RollbackBatchAssign restores successful items only when the sandbox line
// state still equals the revision recorded after the batch executed. Conflicts
// are reported per item and never overwritten; failed items can be retried by
// calling rollback again.
func (s *Service) RollbackBatchAssign(ctx context.Context, reportID string, log func(string)) (BatchAssignReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	if log == nil {
		log = func(string) {}
	}
	rep, err := s.GetBatchAssignReport(reportID)
	if err != nil {
		return BatchAssignReport{}, err
	}
	if rep.Status == "rolled_back" || rep.RolledBack {
		return rep, nil
	}
	logs := append([]string{}, rep.RollbackLog...)
	for i := len(rep.Items) - 1; i >= 0; i-- {
		it := &rep.Items[i]
		if !it.OK || it.Undo == nil || it.RolledBack {
			continue
		}
		undo := it.Undo
		curRev := s.lineRevision(it.SandboxID)
		if it.AfterRevision == "" {
			it.Conflict = true
			it.RollbackError = "旧回执缺少执行后版本信息，无法安全判断是否被修改；请手动核对线路后处理"
			logs = append(logs, fmt.Sprintf("%s：旧回执无版本信息，拒绝自动覆盖", it.SandboxName))
			continue
		}
		ownPartial := it.RollbackRevision != "" && curRev == it.RollbackRevision
		if curRev != it.AfterRevision && !ownPartial {
			it.Conflict = true
			it.RollbackError = "沙箱线路在批量分配后已被修改，旧回执不会覆盖当前选择"
			logs = append(logs, fmt.Sprintf("%s：检测到后续修改，跳过回滚", it.SandboxName))
			continue
		}
		sb, gerr := s.get(it.SandboxID)
		if gerr != nil {
			it.RollbackError = "沙箱已不存在"
			logs = append(logs, fmt.Sprintf("%s：沙箱已不存在", it.SandboxName))
			continue
		}
		itemOK := true
		failures := []string{}
		it.Conflict = false
		// checkpoint persists our own partial progress after every successful
		// sub-step: the next retry accepts this revision as "own progress"
		// rather than mistaking it for a third-party change.
		checkpoint := func(phase string) error {
			it.RollbackPhase = phase
			it.RollbackRevision = s.lineRevision(sb.ID)
			if err := s.saveBatchReport(&rep); err != nil {
				return fmt.Errorf("回滚阶段 %s 写入回执失败：%w", phase, err)
			}
			return nil
		}
		if cur, cerr := s.get(sb.ID); cerr == nil {
			sb = cur
		}
		if undo.PreviousActive != "" && undo.PreviousActive != sb.CustomEgressID {
			if _, serr := s.selectLineLocked(ctx, sb.ID, undo.PreviousActive, undo.PreviousMode, log); serr != nil {
				failures = append(failures, "切回原线路失败（"+serr.Error()+"）")
				itemOK = false
			} else {
				logs = append(logs, fmt.Sprintf("%s：已切回原线路 %s", sb.Name, undo.PreviousActive))
				if err := checkpoint("switched"); err != nil {
					return rep, err
				}
			}
		} else if undo.PreviousActive == "" && sb.CustomEgressID != "" {
			if sb.Status == StatusRunning {
				failures = append(failures, "原状态无生效线路但沙箱正在运行，无法自动清空")
				itemOK = false
			} else {
				sb.CustomEgressID, sb.EgressLabel, sb.ProxyConfigJSON = undo.PreviousActive, undo.PreviousLabel, undo.PreviousProxyJSON
				if serr := s.Store.SaveSandbox(sb); serr != nil {
					failures = append(failures, "恢复原空线路失败（"+serr.Error()+"）")
					itemOK = false
				} else {
					logs = append(logs, fmt.Sprintf("%s：已恢复原空线路", sb.Name))
					if err := checkpoint("cleared"); err != nil {
						return rep, err
					}
				}
			}
		}
		if itemOK && undo.PreviousMode != "" {
			if curMode, _ := s.Store.lineMode(sb.ID); curMode != undo.PreviousMode {
				if serr := s.Store.SetLineMode(sb.ID, undo.PreviousMode); serr != nil {
					failures = append(failures, "恢复线路模式失败（"+serr.Error()+"）")
					itemOK = false
				} else if err := checkpoint("mode"); err != nil {
					return rep, err
				}
			} else if err := checkpoint("mode"); err != nil {
				return rep, err
			}
		}
		if itemOK && undo.AddedLine {
			ids, _ := s.Store.listLineIDs(sb.ID)
			if containsString(ids, rep.EgressID) {
				if serr := s.Store.removeLine(sb.ID, rep.EgressID); serr != nil {
					failures = append(failures, "移除批量添加的线路失败（"+serr.Error()+"）")
					itemOK = false
				} else {
					logs = append(logs, fmt.Sprintf("%s：已从线路池移除批量添加的线路", sb.Name))
					if err := checkpoint("pool"); err != nil {
						return rep, err
					}
				}
			}
			if itemOK {
				if cur, cerr := s.get(sb.ID); cerr == nil && cur.Status == StatusRunning {
					if rerr := s.refreshPool(cur); rerr != nil {
						failures = append(failures, "线路池代理刷新失败（"+rerr.Error()+"）")
						itemOK = false
					} else if err := checkpoint("refreshed"); err != nil {
						return rep, err
					}
				}
			}
		}
		if itemOK {
			it.RolledBack = true
			it.RollbackError = ""
			it.RollbackPhase = "done"
			it.RollbackRevision = s.lineRevision(sb.ID)
		} else {
			it.RollbackError = strings.Join(failures, "；")
			it.RollbackRevision = s.lineRevision(sb.ID)
			logs = append(logs, fmt.Sprintf("%s：%s", it.SandboxName, it.RollbackError))
		}
		if err := s.saveBatchReport(&rep); err != nil {
			return rep, fmt.Errorf("回执写入失败：%w", err)
		}
	}
	rep.RollbackLog = logs
	needRollback, pending, conflicts, failed, rolled := 0, 0, 0, 0, 0
	for _, it := range rep.Items {
		if it.OK && it.Undo != nil {
			needRollback++
			if it.RolledBack {
				rolled++
			} else {
				pending++
			}
		}
		if it.Conflict {
			conflicts++
		}
		if it.RollbackError != "" && !it.Conflict {
			failed++
		}
	}
	switch {
	case pending == 0:
		rep.Status = "rolled_back"
		rep.RolledBack = true
	case conflicts > 0 && conflicts == pending && rolled == 0:
		rep.Status = "rollback_conflict"
		rep.RolledBack = false
	case failed > 0 && failed == pending && rolled == 0:
		rep.Status = "rollback_failed"
		rep.RolledBack = false
	default:
		rep.Status = "partially_rolled_back"
		rep.RolledBack = false
	}
	_ = needRollback
	if err := s.saveBatchReport(&rep); err != nil {
		return rep, fmt.Errorf("回执写入失败：%w", err)
	}
	return rep, nil
}
