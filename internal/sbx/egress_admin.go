package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/leevir7777/Lee-sandbox/internal/managedproxy"
	"go.yaml.in/yaml/v3"
)

// EgressMeta stores admin metadata that is not part of the custom_egresses row.
type EgressMeta struct {
	Disabled       bool     `json:"disabled"`
	Tags           []string `json:"tags,omitempty"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	SubscriptionID string   `json:"subscription_id,omitempty"`
	LastCheckedAt  string   `json:"last_checked_at,omitempty"`
	LastCheckOK    bool     `json:"last_check_ok,omitempty"`
	LastCheckError string   `json:"last_check_error,omitempty"`
	LastExitIP     string   `json:"last_exit_ip,omitempty"`
}

func egressMetaKey(id string) string { return "egress_meta:" + id }

// egressMetaPrefix is the settings-key prefix for per-egress metadata.
const egressMetaPrefix = "egress_meta:"

func (s *Service) EgressMeta(id string) EgressMeta {
	var m EgressMeta
	if raw, err := s.Store.Setting(egressMetaKey(id)); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return m
}

func (s *Service) saveEgressMeta(id string, m EgressMeta) error {
	b, _ := json.Marshal(m)
	return s.Store.SetSetting(egressMetaKey(id), string(b))
}

// deleteEgressRow is the fault-injectable egress row delete.
func (s *Service) deleteEgressRow(id string) error {
	if s.deleteEgressHook != nil {
		return s.deleteEgressHook(id)
	}
	return s.Store.DeleteEgress(id)
}

// clearEgressMeta is the fault-injectable metadata cleanup.
func (s *Service) clearEgressMeta(id string) error {
	if s.clearEgressMetaHook != nil {
		return s.clearEgressMetaHook(id)
	}
	return s.Store.SetSetting(egressMetaKey(id), "")
}

// switchEgress is the fault-injectable active-line switch used by the strong
// delete forward and compensation paths. Production delegates to
// applyLineSwitch.
func (s *Service) switchEgress(ctx context.Context, sb *Sandbox, egress *Egress, mode string, log func(string)) (LinesReport, error) {
	if s.applySwitchHook != nil {
		return s.applySwitchHook(ctx, sb, egress, mode, log)
	}
	return s.applyLineSwitch(ctx, sb, egress, mode, log)
}

// EgressView is the admin-enriched API shape of an egress.
type EgressView2 struct {
	EgressView
	Disabled       bool     `json:"disabled"`
	Tags           []string `json:"tags,omitempty"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	SubscriptionID string   `json:"subscription_id,omitempty"`
	LastCheckedAt  string   `json:"last_checked_at,omitempty"`
	LastCheckOK    bool     `json:"last_check_ok"`
	LastCheckError string   `json:"last_check_error,omitempty"`
	LastExitIP     string   `json:"last_exit_ip,omitempty"`
	References     int      `json:"references"`
}

// ListEgressViews returns all egresses with admin metadata and reference counts.
func (s *Service) ListEgressViews() ([]EgressView2, error) {
	list, err := s.Store.ListEgresses()
	if err != nil {
		return nil, err
	}
	all, _ := s.Store.ListSandboxes()
	refs := map[string]int{}
	for _, sb := range all {
		used := map[string]bool{}
		if sb.CustomEgressID != "" {
			used[sb.CustomEgressID] = true
		}
		if ids, err := s.Store.listLineIDs(sb.ID); err == nil {
			for _, id := range ids {
				used[id] = true
			}
		}
		for id := range used {
			refs[id]++
		}
	}
	out := make([]EgressView2, 0, len(list))
	for _, e := range list {
		out = append(out, egressAdminView(e, s.EgressMeta(e.ID), refs[e.ID]))
	}
	return out, nil
}

func egressAdminView(e *Egress, m EgressMeta, refs int) EgressView2 {
	return EgressView2{
		EgressView: egressView(e), Disabled: m.Disabled, Tags: m.Tags, ExpiresAt: firstNonEmpty(m.ExpiresAt, e.ExpiresAt),
		SubscriptionID: m.SubscriptionID, LastCheckedAt: m.LastCheckedAt, LastCheckOK: m.LastCheckOK,
		LastCheckError: m.LastCheckError, LastExitIP: m.LastExitIP, References: refs,
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// UpdateEgress edits an egress name, share link and optional expiry. When the
// link changes it is re-parsed with the same import validation as a new node.
//
// The edit is transactional across every affected running sandbox: the old
// egress row and every affected sandbox record are snapshotted first, the
// candidate is applied to each host proxy, and only after all of them succeed
// are the sandbox rows committed. Any failure rolls the database and the
// already-switched proxies back to the exact old configuration; if a rollback
// itself fails the sandbox is left with an explicit degraded marker instead of
// reporting success.
func (s *Service) UpdateEgress(id, name, nodeLink, expiresAt string) (*Egress, error) {
	return s.updateEgress(id, name, nodeLink, expiresAt, defaultEgressEditOps())
}

func defaultEgressEditOps() egressEditOps {
	return egressEditOps{owner: ownedEditProxy, stop: stopEditProxy, probe: (*Service).probeSandboxProxyStrict}
}

// UpdateEgressWithMeta applies a single form submission as one transaction.
func (s *Service) UpdateEgressWithMeta(id, name, nodeLink, expiresAt string, tags []string, disabled *bool) (EgressView2, error) {
	edit := &egressEditMetadata{tags: tags, disabled: disabled}
	_, err := s.updateEgressFields(id, name, nodeLink, expiresAt, defaultEgressEditOps(), edit)
	if err != nil {
		return EgressView2{}, err
	}
	return edit.view, nil
}

func (s *Service) updateEgress(id, name, nodeLink, expiresAt string, ops egressEditOps) (*Egress, error) {
	return s.updateEgressFields(id, name, nodeLink, expiresAt, ops, &egressEditMetadata{})
}

func (s *Service) updateEgressFields(id, name, nodeLink, expiresAt string, ops egressEditOps, edit *egressEditMetadata) (*Egress, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()

	e, err := s.Store.GetEgress(id)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	nodeLink = strings.TrimSpace(nodeLink)
	expiresAt = strings.TrimSpace(expiresAt)
	if expiresAt != "" {
		if _, err := time.Parse("2006-01-02", expiresAt); err != nil {
			if _, err2 := time.Parse(time.RFC3339, expiresAt); err2 != nil {
				return nil, fmt.Errorf("%w: 到期时间应为 YYYY-MM-DD 或 ISO8601", ErrInvalid)
			}
		}
	}
	before := *e // all fields are values; this is the complete pre-edit snapshot
	cand := *e
	if nodeLink != "" && nodeLink != e.NodeLink {
		ne, nerr := NewEgress("", nodeLink)
		if nerr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidLink, nerr)
		}
		cand.NodeLink, cand.ProxyConfigJSON, cand.EgressLabel = ne.NodeLink, ne.ProxyConfigJSON, ne.EgressLabel
	}
	if name != "" {
		cand.Name = name
		if strings.TrimSpace(cand.EgressLabel) == "" {
			cand.EgressLabel = name
		}
	}
	cand.ExpiresAt = expiresAt
	cand.UpdatedAt = now()

	if _, err := edit.prepare(s.Store.db, &cand); err != nil {
		return nil, err
	}
	if err := s.applyEgressEdit(before, cand, ops, edit); err != nil {
		return nil, err
	}
	return &cand, nil
}

func (s *Service) saveEgressRow(e *Egress) error {
	return s.Store.updateRow("custom_egresses", egressFields, e, e.ID)
}

// egressLibSnapshot captures every egress row and its metadata so a bulk
// subscription transaction can be rolled back completely (created rows
// removed, renamed rows restored, metadata and ownership restored).
type egressLibSnapshot struct {
	rows  map[string]Egress
	metas map[string]EgressMeta
	order []string
}

func (s *Service) snapshotEgressLibrary() (egressLibSnapshot, error) {
	snap := egressLibSnapshot{rows: map[string]Egress{}, metas: map[string]EgressMeta{}}
	list, err := s.Store.ListEgresses()
	if err != nil {
		return snap, err
	}
	for _, e := range list {
		if e == nil {
			continue
		}
		snap.rows[e.ID] = *e
		snap.metas[e.ID] = s.EgressMeta(e.ID)
		snap.order = append(snap.order, e.ID)
	}
	return snap, nil
}

func (s *Service) restoreEgressLibrary(snap egressLibSnapshot) error {
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	current, _ := s.Store.ListEgresses()
	for _, e := range current {
		if e == nil {
			continue
		}
		if _, ok := snap.rows[e.ID]; !ok {
			note(s.Store.DeleteEgress(e.ID))
			note(s.Store.SetSetting(egressMetaKey(e.ID), ""))
		}
	}
	for id, row := range snap.rows {
		cp := row
		note(s.saveEgressRow(&cp))
		note(s.saveEgressMeta(id, snap.metas[id]))
	}
	return firstErr
}

// snapshotSubscription captures only the rows and metadata that belong to one
// subscription, so rolling back a failed refresh never deletes or rewrites
// unrelated manual nodes or nodes of another subscription.
func (s *Service) snapshotSubscription(subID string) (egressLibSnapshot, error) {
	snap := egressLibSnapshot{rows: map[string]Egress{}, metas: map[string]EgressMeta{}}
	list, err := s.Store.ListEgresses()
	if err != nil {
		return snap, err
	}
	for _, e := range list {
		if e == nil {
			continue
		}
		m := s.EgressMeta(e.ID)
		if m.SubscriptionID != subID {
			continue
		}
		snap.rows[e.ID] = *e
		snap.metas[e.ID] = m
		snap.order = append(snap.order, e.ID)
	}
	return snap, nil
}

// restoreSubscriptionSnapshot removes rows created for subID during a failed
// transaction and restores that subscription's previous rows and metadata.
// Nodes that do not belong to subID are never touched.
func (s *Service) restoreSubscriptionSnapshot(subID string, snap egressLibSnapshot) error {
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	current, _ := s.Store.ListEgresses()
	for _, e := range current {
		if e == nil {
			continue
		}
		if s.EgressMeta(e.ID).SubscriptionID != subID {
			continue
		}
		if _, ok := snap.rows[e.ID]; !ok {
			note(s.Store.DeleteEgress(e.ID))
			note(s.Store.SetSetting(egressMetaKey(e.ID), ""))
		}
	}
	for id, row := range snap.rows {
		cp := row
		note(s.saveEgressRow(&cp))
		note(s.saveEgressMeta(id, snap.metas[id]))
	}
	return firstErr
}

// SetEgressDisabled marks an egress unusable for new selections. Existing
// sandboxes keep their configuration until the user chooses another line.
func (s *Service) SetEgressDisabled(id string, disabled bool) error {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	if _, err := s.Store.GetEgress(id); err != nil {
		return err
	}
	if disabled {
		if err := s.ensureEgressNotActive(id, "禁用"); err != nil {
			return err
		}
	}
	m := s.EgressMeta(id)
	m.Disabled = disabled
	return s.saveEgressMeta(id, m)
}

// SetEgressMeta updates tags, expiry and disabled flag for an egress.
func (s *Service) SetEgressMeta(id string, tags []string, expiresAt string, disabled *bool) (EgressView2, error) {
	return s.UpdateEgressWithMeta(id, "", "", expiresAt, tags, disabled)
}

// EgressReference names one sandbox that uses an egress.
type EgressReference struct {
	SandboxID   string `json:"sandbox_id"`
	SandboxName string `json:"sandbox_name"`
	Active      bool   `json:"active"`
	InPool      bool   `json:"in_pool"`
}

// EgressReferences lists every sandbox referring to an egress.
func (s *Service) EgressReferences(id string) ([]EgressReference, error) {
	if _, err := s.Store.GetEgress(id); err != nil {
		return nil, err
	}
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return nil, err
	}
	out := []EgressReference{}
	for _, sb := range all {
		ids, _ := s.Store.listLineIDs(sb.ID)
		active := sb.CustomEgressID == id
		inPool := containsString(ids, id)
		if active || inPool {
			out = append(out, EgressReference{SandboxID: sb.ID, SandboxName: sb.Name, Active: active, InPool: inPool})
		}
	}
	return out, nil
}

// ensureEgressNotActive refuses to disable an egress that is the active line
// of any sandbox, so the database and the running proxy never drift apart.
func (s *Service) ensureEgressNotActive(id, action string) error {
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return err
	}
	for _, sb := range all {
		if sb.CustomEgressID == id {
			return fmt.Errorf("%w: 出口正被沙箱「%s」用作当前线路，请先切换到其他线路后再%s", ErrEgressInUse, sb.Name, action)
		}
	}
	return nil
}

// egressDeleteSnapshot records everything needed to reverse a strong delete
// for one sandbox: the original ordered pool, active selection, line mode,
// and which forward operations already committed.
type egressDeleteSnapshot struct {
	sbID              string
	before            *Sandbox
	oldEgress         *Egress
	mode              string
	pool              []string
	active            string
	activeSet         bool
	activeChanged     bool // active switch or stopped clear committed
	membershipRemoved bool
	refreshAttempted  bool
	running           bool
	kernel            string
	beforeRevision    string
	lastOwnedRevision string
	recoveryID        string
}

// egressDeleteRecoveryEntry is the process-restart-safe subset of an
// egressDeleteSnapshot needed by RetryEgressDeleteRecovery. The in-memory
// snapshot is sufficient for immediate compensation, but an explicit retry
// after a restart must recover the original pool order.
type egressDeleteRecoveryEntry struct {
	Pool    []string `json:"pool,omitempty"`
	Active  string   `json:"active,omitempty"`
	Mode    string   `json:"mode,omitempty"`
	Running bool     `json:"running,omitempty"`
}

type egressDeleteRecoveryState struct {
	EgressID  string                               `json:"egress_id"`
	UpdatedAt string                               `json:"updated_at,omitempty"`
	Items     map[string]egressDeleteRecoveryEntry `json:"items"`
}

const egressDeleteRecoveryPrefix = "egress_delete_recovery:"

func egressDeleteRecoveryKey(id string) string {
	return egressDeleteRecoveryPrefix + id
}

func (s *Service) persistEgressDeleteRecovery(id string, snaps map[string]*egressDeleteSnapshot) error {
	_, _, err := s.createEgressDeleteRecoveryRecord(id, snaps)
	return err
}

func (s *Service) persistEgressDeleteRecoveryWithID(id string, snaps map[string]*egressDeleteSnapshot) (string, error) {
	rid, _, err := s.createEgressDeleteRecoveryRecord(id, snaps)
	return rid, err
}

func (s *Service) loadEgressDeleteRecovery(id string) (*egressDeleteRecoveryState, error) {
	raw, err := s.Store.Setting(egressDeleteRecoveryKey(id))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var state egressDeleteRecoveryState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return nil, fmt.Errorf("解析强删恢复快照失败: %w", err)
	}
	if state.EgressID == "" {
		state.EgressID = id
	}
	return &state, nil
}

func (s *Service) clearEgressDeleteRecovery(id string) error {
	if err := s.Store.SetSetting(egressDeleteRecoveryKey(id), ""); err != nil {
		return err
	}
	ids, err := s.recoveryIndex(id)
	if err != nil {
		return err
	}
	for _, rid := range ids {
		_ = s.Store.SetSetting(egressRecoveryKey(rid), "")
	}
	return s.saveRecoveryIndex(id, nil)
}

// DeleteEgressSafe removes an egress only when it has no references, or when
// force is set. Forced deletion first switches running sandboxes to another
// usable line; if a running sandbox has no alternative the delete is refused
// rather than leaving its proxy pointing at a deleted node.
func (s *Service) DeleteEgressSafe(id string, force bool) error {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	refs, err := s.EgressReferences(id)
	if err != nil {
		return err
	}
	if len(refs) > 0 && !force {
		return fmt.Errorf("%w: 仍有 %d 个沙箱引用该出口", ErrEgressInUse, len(refs))
	}
	ctx := context.Background()
	eg, _ := s.Store.GetEgress(id)
	egressMetaRaw, _ := s.Store.Setting(egressMetaKey(id))
	// Preflight every affected sandbox before changing anything: each active
	// reference needs a usable alternative, and a running sandbox without one
	// blocks the delete up front (never after other sandboxes were switched).
	plan := map[string]string{}
	oldEgress := map[string]*Egress{}
	for _, ref := range refs {
		if !ref.Active {
			continue
		}
		sb, gerr := s.Store.GetSandbox(ref.SandboxID)
		if gerr != nil {
			continue
		}
		ids, _ := s.Store.listLineIDs(sb.ID)
		alt := ""
		for _, cid := range ids {
			if cid != id && s.EgressUsable(cid) == nil {
				alt = cid
				break
			}
		}
		running := sb.Status == StatusRunning || (s.runtime != nil && s.runtime.Running(sb))
		if alt == "" && running {
			return fmt.Errorf("%w: 沙箱「%s」正在运行且没有其他可用线路，请先停止或添加替代线路后再强制删除", ErrEgressInUse, sb.Name)
		}
		if alt != "" {
			if _, eerr := s.Store.GetEgress(alt); eerr != nil {
				return fmt.Errorf("备用线路 %s 不可读取，未删除出口：%w", alt, eerr)
			}
		}
		plan[sb.ID] = alt
		if sb.CustomEgressID != "" {
			if old, oerr := s.Store.GetEgress(sb.CustomEgressID); oerr == nil {
				oldEgress[sb.ID] = old
			}
		}
	}
	// Snapshot the ordered pool/active/mode for every sandbox that references
	// the egress through its line pool. Read-only, after preflight, so a
	// refused delete leaves no state changed.
	all, _ := s.Store.ListSandboxes()
	snaps := map[string]*egressDeleteSnapshot{}
	removalOrder := []string{}
	for _, sb := range all {
		ids, _ := s.Store.listLineIDs(sb.ID)
		if indexOfString(ids, id) < 0 {
			continue
		}
		mode, _ := s.Store.lineMode(sb.ID)
		if mode == "" {
			mode = LineModeManual
		}
		snaps[sb.ID] = &egressDeleteSnapshot{
			sbID:              sb.ID,
			before:            sb,
			oldEgress:         oldEgress[sb.ID],
			mode:              mode,
			pool:              append([]string(nil), ids...),
			active:            sb.CustomEgressID,
			activeSet:         true,
			running:           sb.Status == StatusRunning,
			kernel:            s.kernel(sb),
			beforeRevision:    s.lineRevision(sb.ID),
			lastOwnedRevision: s.lineRevision(sb.ID),
		}
		removalOrder = append(removalOrder, sb.ID)
	}

	activeOrder := []string{}
	rollback := func(cause error, egressDeleted bool, oldMetaRaw string) error {
		return s.compensateEgressDelete(ctx, id, eg, egressDeleted, oldMetaRaw, snaps, removalOrder, activeOrder, cause)
	}
	recoveryID, err := s.persistEgressDeleteRecoveryWithID(id, snaps)
	if err != nil {
		return fmt.Errorf("持久化强删恢复顺序失败，已中止删除：%w", err)
	}
	if err := s.persistEgressDeleteRecoveryEgress(recoveryID, eg, egressMetaRaw); err != nil {
		return fmt.Errorf("持久化强删出口行/元数据失败，已中止删除：%w", err)
	}
	for _, sn := range snaps {
		if sn != nil {
			sn.recoveryID = recoveryID
		}
	}

	for _, ref := range refs {
		if !ref.Active {
			continue
		}
		sb, gerr := s.Store.GetSandbox(ref.SandboxID)
		if gerr != nil {
			continue
		}
		alt := plan[sb.ID]
		sn := snaps[sb.ID]
		if sn == nil {
			sn = &egressDeleteSnapshot{
				sbID: sb.ID, before: sb, oldEgress: oldEgress[sb.ID],
				mode: LineModeManual, active: sb.CustomEgressID, running: sb.Status == StatusRunning,
			}
			snaps[sb.ID] = sn
		}
		if alt != "" {
			aeg, eerr := s.Store.GetEgress(alt)
			if eerr != nil {
				return rollback(fmt.Errorf("无法读取备用线路 %s：%w", alt, eerr), false, "")
			}
			if _, serr := s.switchEgress(ctx, sb, aeg, sn.mode, nil); serr != nil {
				return rollback(fmt.Errorf("无法把沙箱「%s」切换到备用线路 %s：%w", sb.Name, alt, serr), false, "")
			}
		} else {
			// Stopped sandbox with no alternative: clear the active reference.
			sb.CustomEgressID, sb.EgressLabel, sb.ProxyConfigJSON = "", "", ""
			if serr := s.Store.SaveSandbox(sb); serr != nil {
				return rollback(fmt.Errorf("清除沙箱「%s」的已删线路失败：%w", sb.Name, serr), false, "")
			}
		}
		sn.activeChanged = true
		sn.lastOwnedRevision = s.lineRevision(sb.ID)
		if sn.recoveryID != "" {
			_ = s.updateEgressRecoveryTarget(sn.recoveryID, sb.ID, "forward_switched", "", func(t *EgressDeleteRecoveryTarget) {
				t.LastOwnedRevision = sn.lastOwnedRevision
				if sn.active != "" || sn.activeSet {
					active := sn.active
					t.OriginalActive = &active
				}
			})
		}
		activeOrder = append(activeOrder, sb.ID)
	}

	// Phase 2: remove pool members and refresh running proxies.
	for _, sbID := range removalOrder {
		sn := snaps[sbID]
		sb, gerr := s.Store.GetSandbox(sbID)
		if gerr != nil {
			return rollback(fmt.Errorf("读取沙箱「%s」失败：%w", sbID, gerr), false, "")
		}
		if err := s.removeLineMember(sbID, id); err != nil {
			return rollback(fmt.Errorf("从沙箱「%s」线路池移除出口失败：%w", sb.Name, err), false, "")
		}
		sn.membershipRemoved = true
		sn.lastOwnedRevision = s.lineRevision(sb.ID)
		if sn.recoveryID != "" {
			_ = s.updateEgressRecoveryTarget(sn.recoveryID, sb.ID, "forward_pool_removed", "", func(t *EgressDeleteRecoveryTarget) {
				t.LastOwnedRevision = sn.lastOwnedRevision
			})
		}
		if sn.running {
			if err := s.refreshPool(sb); err != nil {
				sn.refreshAttempted = true
				return rollback(fmt.Errorf("刷新沙箱「%s」线路池失败：%w", sb.Name, err), false, "")
			}
		}
	}

	// Phase 3: delete the egress row and its admin metadata.
	oldMetaRaw := egressMetaRaw
	if err := s.deleteEgressRow(id); err != nil {
		return rollback(fmt.Errorf("删除出口失败：%w", err), false, oldMetaRaw)
	}
	if err := s.clearEgressMeta(id); err != nil {
		return rollback(fmt.Errorf("清除出口元数据失败：%w", err), true, oldMetaRaw)
	}
	_ = s.clearEgressDeleteRecovery(id)
	return nil
}

// EgressDeleteRecoveryItem records one sandbox's compensation outcome.
// Status is "recovered" only when the DB pool/order, active selection, mode
// and (for running proxies) the actual selectable node were all confirmed;
// otherwise it is "degraded" with a phase and a retryable recovery entry.
type EgressDeleteRecoveryItem struct {
	SandboxID      string `json:"sandbox_id"`
	SandboxName    string `json:"sandbox_name,omitempty"`
	Status         string `json:"status"` // recovered | degraded | conflict
	Phase          string `json:"phase,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Retryable      bool   `json:"retryable"`
	Conflict       bool   `json:"conflict,omitempty"`
	ManualAction   string `json:"manual_action,omitempty"`
	RecoveryID     string `json:"recovery_id,omitempty"`
	PoolRestored   bool   `json:"pool_restored"`
	RuntimeReady   bool   `json:"runtime_ready,omitempty"` // running: old node verified selectable after rebuild
	ActiveRestored bool   `json:"active_restored"`
}

// EgressDeleteRecoveryReport is the per-instance receipt of a strong-delete
// compensation (or an explicit retry). It is serialized in the delete error
// response and can be handed to RetryEgressDeleteRecovery.
type EgressDeleteRecoveryReport struct {
	EgressID       string                     `json:"egress_id"`
	RecoveryID     string                     `json:"recovery_id,omitempty"`
	EgressRestored bool                       `json:"egress_restored"`
	Cause          string                     `json:"cause,omitempty"`
	RestoreErrors  []string                   `json:"restore_errors,omitempty"`
	Items          []EgressDeleteRecoveryItem `json:"items"`
	Recovered      int                        `json:"recovered"`
	Degraded       int                        `json:"degraded"`
	Conflicts      int                        `json:"conflicts,omitempty"`
}

// EgressDeleteCompensationError wraps the original delete failure together
// with the structured per-instance recovery result. Callers may type-assert
// it to offer a retry action without parsing the Chinese error text.
type EgressDeleteCompensationError struct {
	EgressID string
	Cause    error
	Report   *EgressDeleteRecoveryReport
}

func (e *EgressDeleteCompensationError) Error() string {
	if e == nil {
		return "egress delete compensation failed"
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("删除出口 %s 失败", e.EgressID))
	if e.Cause != nil {
		b.WriteString(fmt.Sprintf("（原始错误：%v）", e.Cause))
	}
	if e.Report != nil {
		if len(e.Report.RestoreErrors) > 0 {
			b.WriteString("；出口记录/元数据恢复失败：" + strings.Join(e.Report.RestoreErrors, "；"))
		}
		degraded := []string{}
		for _, it := range e.Report.Items {
			if it.Status == "degraded" {
				name := it.SandboxName
				if name == "" {
					name = it.SandboxID
				}
				msg := fmt.Sprintf("沙箱 %s（%s）", name, it.Phase)
				if it.Reason != "" {
					msg += "：" + it.Reason
				}
				if it.Retryable {
					msg += "；可调用重试恢复入口（POST /api/egresses/" + e.EgressID + "/recover-delete）"
				}
				degraded = append(degraded, msg)
			}
		}
		if len(degraded) > 0 {
			b.WriteString("；补偿未完全恢复（degraded）：" + strings.Join(degraded, "；"))
		}
	}
	return b.String()
}

func (e *EgressDeleteCompensationError) Unwrap() error { return e.Cause }

// materializeEgressPool rebuilds a running sandbox's proxy from the restored
// DB pool and proves the old egress node is actually present in the selector
// before any switch is attempted. A stopped sandbox has no runtime to
// materialize. Test seams replace the restart and/or the control-plane read.
func (s *Service) materializeEgressPool(sb *Sandbox, egressID string) error {
	if s.materializeEgressPoolHook != nil {
		return s.materializeEgressPoolHook(sb, egressID)
	}
	if sb.Status != StatusRunning {
		return nil
	}
	mat, err := s.ProxyMaterialize(context.Background(), s.proxySnapshot(sb, egressID))
	if err != nil {
		return err
	}
	if mat == nil || !mat.Verified {
		reason := "运行态物化/回读未确认"
		if mat != nil && mat.Reason != "" {
			reason = mat.Reason
		}
		return errors.New(reason)
	}
	return nil
}

// verifyEgressActive reads the running proxy's actual selected node after a
// reverse switch. For mihomo this is a control-plane readback; a failed read
// is reported as degraded rather than assuming the DB commit means traffic
// moved. Test seams replace the check.
func (s *Service) verifyEgressActive(sb *Sandbox, egressID string) error {
	if s.verifyEgressActiveHook != nil {
		return s.verifyEgressActiveHook(sb, egressID)
	}
	if sb.Status != StatusRunning {
		return nil
	}
	// The deterministic switch seam replaces the live kernel transition;
	// there is no real Clash/sing-box control endpoint to read back. The
	// production path below always performs a real verification.
	if s.applySwitchHook != nil {
		return nil
	}
	verification, err := s.VerifyEffectiveSelection(context.Background(), s.proxySnapshot(sb, egressID))
	if err != nil {
		return err
	}
	if verification == nil || !verification.Verified {
		reason := "切换后实际选择回读未确认"
		if verification != nil && verification.Reason != "" {
			reason = verification.Reason
		}
		return errors.New(reason)
	}
	return nil
}

// compensateEgressDelete reverses a failed DeleteEgressSafe in explicit
// phases. The egress row/meta are restored first, then DB membership and
// exact order. For every running instance the restored full pool is
// re-materialized into the actual proxy and the old node is verified
// selectable BEFORE the active line is switched back. Only then is
// switchEgress called, followed by an actual-selection readback. Instances
// whose pool cannot be materialized are left on the forward alternative
// and reported degraded with a retry entry instead of selecting a node
// absent from the running config.
func (s *Service) compensateEgressDelete(ctx context.Context, id string, eg *Egress, egressDeleted bool, oldMetaRaw string, snaps map[string]*egressDeleteSnapshot, removalOrder, activeOrder []string, cause error) error {
	causeErr := cause
	if causeErr == nil {
		causeErr = errors.New("unknown delete failure")
	}
	recoveryID := ""
	for _, sn := range snaps {
		if sn != nil && strings.TrimSpace(sn.recoveryID) != "" {
			recoveryID = sn.recoveryID
			break
		}
	}
	report := &EgressDeleteRecoveryReport{
		EgressID:       id,
		RecoveryID:     recoveryID,
		EgressRestored: !egressDeleted,
		Cause:          causeErr.Error(),
		Items:          []EgressDeleteRecoveryItem{},
	}
	items := map[string]*EgressDeleteRecoveryItem{}
	ensureItem := func(sbID string) *EgressDeleteRecoveryItem {
		if it, ok := items[sbID]; ok {
			return it
		}
		name := sbID
		if sn := snaps[sbID]; sn != nil && sn.before != nil && sn.before.Name != "" {
			name = sn.before.Name
		}
		it := &EgressDeleteRecoveryItem{SandboxID: sbID, SandboxName: name, Status: "recovered", Retryable: true}
		items[sbID] = it
		return it
	}
	markDegraded := func(sbID, phase string, err error) {
		it := ensureItem(sbID)
		it.Status = "degraded"
		it.Phase = phase
		if err != nil {
			it.Reason = err.Error()
		}
		it.Retryable = true
		if recoveryID != "" {
			_ = s.updateEgressRecoveryTarget(recoveryID, sbID, phase, it.Reason, func(t *EgressDeleteRecoveryTarget) {
				t.Done = false
				t.Conflict = false
				t.LastOwnedRevision = s.lineRevision(sbID)
			})
		}
	}

	// 0) Restore the deleted egress row and metadata before anything can
	// reference it. A failure here is global and blocks active switches.
	if egressDeleted {
		if eg != nil {
			if err := s.Store.CreateEgress(eg); err != nil {
				report.EgressRestored = false
				report.RestoreErrors = append(report.RestoreErrors, "恢复出口记录失败: "+err.Error())
			} else {
				report.EgressRestored = true
			}
		}
		if oldMetaRaw != "" {
			if err := s.Store.SetSetting(egressMetaKey(id), oldMetaRaw); err != nil {
				report.RestoreErrors = append(report.RestoreErrors, "恢复出口元数据失败: "+err.Error())
			}
		}
	}

	// 1) Re-add removed pool members at their original index and rewrite every
	// position so the exact order is restored. Reverse removal order.
	for i := len(removalOrder) - 1; i >= 0; i-- {
		sbID := removalOrder[i]
		sn := snaps[sbID]
		if sn == nil {
			continue
		}
		it := ensureItem(sbID)
		pos := indexOfString(sn.pool, id)
		if pos < 0 {
			pos = len(sn.pool) - 1
		}
		if err := s.addLineMember(sbID, id, pos); err != nil {
			markDegraded(sbID, "db_pool", fmt.Errorf("恢复线路成员失败: %w", err))
			continue
		}
		if err := s.Store.reorderLinePositions(sbID, sn.pool); err != nil {
			markDegraded(sbID, "db_pool", fmt.Errorf("恢复线路顺序失败: %w", err))
			continue
		}
		it.PoolRestored = true
		sn.lastOwnedRevision = s.lineRevision(sbID)
		if recoveryID != "" {
			_ = s.updateEgressRecoveryTarget(recoveryID, sbID, "pool_restored", "", func(t *EgressDeleteRecoveryTarget) {
				t.LastOwnedRevision = sn.lastOwnedRevision
			})
		}
	}

	// 2) Materialize the restored pool into every affected RUNNING proxy and
	// verify the old node is selectable. This must finish before any reverse
	// active switch: a selector that lost the node during a successful
	// forward refresh cannot be selected until the proxy is rebuilt.
	for _, sbID := range removalOrder {
		sn := snaps[sbID]
		if sn == nil || !sn.running {
			continue
		}
		it := ensureItem(sbID)
		if !it.PoolRestored {
			markDegraded(sbID, "db_pool", errors.New("线路成员/顺序未恢复，跳过运行态重建"))
			continue
		}
		sb, err := s.get(sbID)
		if err != nil {
			markDegraded(sbID, "runtime_pool", fmt.Errorf("读取沙箱失败: %w", err))
			continue
		}
		if err := s.materializeEgressPool(sb, id); err != nil {
			markDegraded(sbID, "runtime_pool", fmt.Errorf("重建/校验旧节点池失败: %w", err))
			continue
		}
		// Runtime selector now contains and can select the old node.
		it.RuntimeReady = true
		if sn.activeSet && sn.active == "" {
			// The original active selection was intentionally empty. Materializing
			// the restored pool is sufficient; do not select the deleted egress.
			it.ActiveRestored = true
		}
	}

	// 3) Reverse active switches/clears in reverse switch order. Running
	// instances are switched only after phase 2 proved the old node exists
	// in the running selector; the post-switch readback confirms the actual
	// proxy selection. A failure leaves the instance degraded and retryable
	// rather than claiming a successful rollback.
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	for i := len(activeOrder) - 1; i >= 0; i-- {
		sbID := activeOrder[i]
		sn := snaps[sbID]
		if sn == nil {
			continue
		}
		it := ensureItem(sbID)
		if sn.oldEgress == nil {
			markDegraded(sbID, "active_switch", errors.New("缺少原出口记录，无法恢复活动线路"))
			continue
		}
		// A running instance may only switch after phase 2 proved the old
		// node is materialized and selectable; a DB-only pool restore is not
		// enough because the live selector may have dropped the node.
		if sn.running && !it.RuntimeReady {
			if it.Status != "degraded" {
				markDegraded(sbID, "runtime_pool", errors.New("旧节点池未完成物化/选择校验，拒绝切到可能不存在的节点"))
			}
			continue
		}
		sb, err := s.get(sbID)
		if err != nil {
			markDegraded(sbID, "active_switch", fmt.Errorf("读取沙箱失败: %w", err))
			continue
		}
		if _, err := s.switchEgress(restoreCtx, sb, sn.oldEgress, sn.mode, nil); err != nil {
			markDegraded(sbID, "active_switch", fmt.Errorf("恢复活动线路/代理失败: %w", err))
			continue
		}
		if err := s.verifyEgressActive(sb, id); err != nil {
			markDegraded(sbID, "active_verify", fmt.Errorf("切换后实际选择校验失败: %w", err))
			continue
		}
		it.ActiveRestored = true
		if it.Status == "recovered" {
			it.Phase = ""
		}
		sn.lastOwnedRevision = s.lineRevision(sbID)
		if recoveryID != "" {
			_ = s.markEgressRecoveryTargetDone(recoveryID, sbID, sn.lastOwnedRevision)
		}
	}

	// Build the deterministic per-instance report: removal order first, then
	// active-only instances, deduped.
	ordered := []string{}
	seen := map[string]bool{}
	for _, sbID := range append(append([]string{}, removalOrder...), activeOrder...) {
		if sbID == "" || seen[sbID] {
			continue
		}
		seen[sbID] = true
		ordered = append(ordered, sbID)
	}
	for _, sbID := range ordered {
		it := ensureItem(sbID)
		if it.Status == "" {
			it.Status = "recovered"
		}
		report.Items = append(report.Items, *it)
		if it.Status == "degraded" {
			report.Degraded++
		} else {
			report.Recovered++
		}
	}
	for _, it := range report.Items {
		if it.Status != "recovered" || !it.PoolRestored || it.ActiveRestored {
			continue
		}
		sn := snaps[it.SandboxID]
		if sn != nil && sn.activeSet && sn.active == "" {
			it.ActiveRestored = true
		}
	}
	if recoveryID != "" {
		for _, it := range report.Items {
			if it.Status == "recovered" && it.PoolRestored && it.ActiveRestored {
				sn := snaps[it.SandboxID]
				ownedRev := ""
				if sn != nil {
					ownedRev = sn.lastOwnedRevision
				}
				_ = s.markEgressRecoveryTargetDone(recoveryID, it.SandboxID, ownedRev)
			}
		}
		if rec, lerr := s.loadEgressDeleteRecoveryRecord(recoveryID); lerr == nil {
			if len(report.RestoreErrors) > 0 || report.Degraded > 0 {
				rec.Phase = "compensation_failed"
				rec.Error = causeErr.Error()
				_ = s.saveEgressDeleteRecoveryRecord(rec)
			}
		}
	}
	if len(report.RestoreErrors) > 0 || report.Degraded > 0 {
		return &EgressDeleteCompensationError{EgressID: id, Cause: causeErr, Report: report}
	}
	if recoveryID != "" {
		if rec, lerr := s.loadEgressDeleteRecoveryRecord(recoveryID); lerr == nil {
			_, _ = s.archiveEgressDeleteRecoveryIfComplete(rec)
		}
	}
	_ = s.clearEgressDeleteRecovery(id)
	details := []string{}
	for _, it := range report.Items {
		name := it.SandboxName
		if name == "" {
			name = it.SandboxID
		}
		details = append(details, fmt.Sprintf("%s=%s", name, it.Status))
	}
	msg := fmt.Sprintf("删除出口 %s 失败（原始错误：%v）；已回滚线路池成员与顺序、活动选择、line_mode 及运行中代理", id, cause)
	if len(details) > 0 {
		msg += "；逐实例恢复结果：" + strings.Join(details, ", ")
	}
	return errors.New(msg)
}

// restoreEgressPoolOrder re-adds missing members at their persisted original
// positions and rewrites all positions in one pass. Members added after the
// failed delete are preserved after the original ordered pool. When no durable
// snapshot exists, the current order is normalized rather than appending the
// retried egress at the end.
func (s *Service) restoreEgressPoolOrder(sandboxID, egressID string, original, current []string) ([]string, error) {
	ordered := append([]string(nil), original...)
	known := map[string]bool{}
	for _, id := range ordered {
		known[id] = true
	}
	for _, id := range current {
		if id == "" || known[id] {
			continue
		}
		ordered = append(ordered, id)
		known[id] = true
	}
	for pos, memberID := range original {
		if memberID == "" || containsString(current, memberID) {
			continue
		}
		if err := s.addLineMember(sandboxID, memberID, pos); err != nil {
			return nil, err
		}
	}
	if !containsString(ordered, egressID) {
		pos := indexOfString(original, egressID)
		if pos < 0 {
			pos = len(ordered)
		}
		if err := s.addLineMember(sandboxID, egressID, pos); err != nil {
			return nil, err
		}
		ordered = append(ordered[:pos], append([]string{egressID}, ordered[pos:]...)...)
	}
	if err := s.Store.reorderLinePositions(sandboxID, ordered); err != nil {
		return nil, err
	}
	return ordered, nil
}

// mergeRecoveryPool computes the restored pool order: the persisted original
// order first, followed by members the user added after the snapshot, and the
// deleted egress re-inserted at its original position when the legacy snapshot
// did not contain it.
func mergeRecoveryPool(original, current []string, egressID string) []string {
	ordered := append([]string(nil), original...)
	known := map[string]bool{}
	for _, id := range ordered {
		known[id] = true
	}
	for _, id := range current {
		if id == "" || known[id] {
			continue
		}
		ordered = append(ordered, id)
		known[id] = true
	}
	if egressID != "" && !containsString(ordered, egressID) {
		pos := indexOfString(original, egressID)
		if pos < 0 {
			pos = len(ordered)
		}
		ordered = append(ordered[:pos], append([]string{egressID}, ordered[pos:]...)...)
	}
	return ordered
}

// restoreEgressPoolAndModeCAS atomically restores pool membership/order and the
// original line mode in a single SQLite transaction, fenced by the owned
// revision counter. It never touches the active selection (that is committed
// separately only after runtime candidate verification). A lost revision race
// returns ErrLineRevisionConflict without writing pool/mode.
func (s *Service) restoreEgressPoolAndModeCAS(sandboxID, egressID string, original, current []string, mode, expectedFingerprint, mutationID string) ([]string, error) {
	ordered := mergeRecoveryPool(original, current, egressID)
	expected := -1
	if n, ok := parseLineRevisionCounter(expectedFingerprint); ok {
		expected = n
	}
	if _, _, err := s.Store.CommitLineState(LineStateCommit{
		SandboxID:        sandboxID,
		PoolOrder:        ordered,
		Mode:             mode,
		ExpectedRevision: expected,
		MutationID:       mutationID,
	}); err != nil {
		return nil, err
	}
	return ordered, nil
}

// RetryEgressDeleteRecovery is the compatibility entry point. The first
// argument may be either a RecoveryID or a legacy egress ID whose active
// recovery index is still present. New callers should use
// RetryEgressDeleteRecoveryByID explicitly.
func (s *Service) RetryEgressDeleteRecovery(ctx context.Context, egressID string, sandboxIDs []string) (*EgressDeleteRecoveryReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	recoveryID := strings.TrimSpace(egressID)
	if _, err := s.loadEgressDeleteRecoveryRecord(recoveryID); err != nil {
		if rec, lerr := s.latestEgressDeleteRecoveryRecord(egressID); lerr == nil && rec != nil {
			recoveryID = rec.RecoveryID
		} else if legacy, lerr := s.loadEgressDeleteRecovery(egressID); lerr == nil && legacy != nil && len(legacy.Items) > 0 {
			// Pre-R05 egress-keyed snapshots remain readable for old callers.
			return s.legacyRetryEgressDeleteRecoveryLocked(ctx, egressID, sandboxIDs)
		} else {
			return nil, fmt.Errorf("%w: 无有效 RecoveryID/强删恢复记录（%s），拒绝重试", ErrInvalid, egressID)
		}
	}
	return s.retryEgressDeleteRecoveryByIDLocked(ctx, recoveryID, sandboxIDs, "", "", 0)
}

// legacyRetryEgressDeleteRecovery is retained for old in-process callers and
// tests that construct the pre-R05 egress-keyed snapshot directly.
func (s *Service) legacyRetryEgressDeleteRecovery(ctx context.Context, egressID string, sandboxIDs []string) (*EgressDeleteRecoveryReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	return s.legacyRetryEgressDeleteRecoveryLocked(ctx, egressID, sandboxIDs)
}

// legacyRetryEgressDeleteRecoveryLocked is intentionally disabled for
// destructive recovery. Pre-R05 egress-keyed snapshots carry no per-target
// revision/active/mode evidence and no RecoveryID/operation binding, so they
// must not auto-switch to the deleted node or choose an arbitrary target.
// The raw legacy state stays readable via loadEgressDeleteRecovery for
// migration/export display; operators restore manually or create a new
// evidence-backed RecoveryID/batch job.
func (s *Service) legacyRetryEgressDeleteRecoveryLocked(ctx context.Context, egressID string, sandboxIDs []string) (*EgressDeleteRecoveryReport, error) {
	return nil, fmt.Errorf("%w: 旧版无版本证据的强删快照（egress=%s）已禁用自动破坏性恢复；请在出口页手动重建/选择，或基于当前线路状态创建新的 RecoveryID/批量任务后重试。历史快照仍可只读查看/导出", ErrInvalid, egressID)
}

// ErrEgressInUse is wrapped when an egress is still referenced.
var ErrEgressInUse = errors.New("egress in use")

// ImportItem is one line/node outcome of a bulk import.
type ImportItem struct {
	Index    int    `json:"index"`
	Line     int    `json:"line,omitempty"`
	Source   string `json:"source,omitempty"`
	Raw      string `json:"raw,omitempty"`
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind"` // valid | duplicate | invalid | saved
	Reason   string `json:"reason,omitempty"`
	EgressID string `json:"egress_id,omitempty"`
}

// ImportReport summarises a preview or committed import.
type ImportReport struct {
	Total     int          `json:"total"`
	Valid     int          `json:"valid"`
	Duplicate int          `json:"duplicate"`
	Invalid   int          `json:"invalid"`
	Saved     int          `json:"saved"`
	Items     []ImportItem `json:"items"`
	Issues    []ImportItem `json:"issues"`
}

type candidate struct {
	Index                   int
	Line                    int
	Source                  string
	Name, Text, Raw, Reason string
	OK                      bool
	Notice                  bool
}

func yamlNodeText(cfg map[string]any) string {
	b, _ := yaml.Marshal(map[string]any{"proxies": []any{cfg}})
	return string(b)
}

const maxEgressBatch = 3000

// Decode at most one subscription envelope. Some providers use the
// unpadded URL alphabet, some wrap the Base64 over several lines.
func importPayload(content string) (string, bool) {
	clean := func(s string) string {
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")), "\ufeff"))
	}
	content = clean(content)
	if strings.Contains(content, ":") {
		return content, false
	}
	compact := strings.Join(strings.Fields(content), "")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		raw, err := enc.DecodeString(compact)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		text := clean(string(raw))
		if strings.Contains(text, "://") || strings.Contains(text, "proxies:") || strings.Contains(text, "payload:") || strings.Contains(text, "proxy-providers:") {
			return text, true
		}
	}
	return content, false
}

func isShareLine(line string) bool {
	scheme, _, ok := strings.Cut(line, "://")
	return ok && scheme != "" && !strings.ContainsAny(scheme, " \t/:")
}

// parseCandidates must distinguish the original representation before the
// general-purpose parser turns both URI lists and YAML into proxy maps.
// A map is not a lossless representation of the original Xray outbound.
func parseCandidates(content string) ([]candidate, error) {
	if len(content) > managedproxy.MaxImport {
		return nil, fmt.Errorf("%w: 导入内容超过 8 MiB", ErrInvalid)
	}
	content, encoded := importPayload(content)
	if content == "" {
		return nil, fmt.Errorf("%w: 内容为空", ErrInvalid)
	}
	var inputs []candidate
	hasLinks := false
	for i, ln := range strings.Split(content, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if isShareLine(ln) {
			hasLinks = true
		}
		if len(inputs) <= maxEgressBatch {
			inputs = append(inputs, candidate{Index: len(inputs) + 1, Line: i + 1, Text: ln})
		}
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("%w: 内容只有注释，没有可导入的节点", ErrInvalid)
	}
	mark := func(c *candidate) {
		if encoded {
			c.Source = "base64"
			c.Line = 0
			c.Raw = fmt.Sprintf("Base64 第 %d 项", c.Index)
		}
	}
	if hasLinks {
		if len(inputs) > maxEgressBatch {
			return nil, fmt.Errorf("%w: 一次最多导入 3000 个节点", ErrInvalid)
		}
		for i := range inputs {
			c := &inputs[i]
			c.Raw = fmt.Sprintf("第 %d 行", c.Line)
			mark(c)
			if !isShareLine(c.Text) {
				c.Text = ""
				c.Reason = "需要节点分享链接"
				continue
			}
			eg, err := newEgressEntry("", c.Text)
			if err != nil {
				c.Text = ""
				c.Reason = "分享链接或节点参数无效"
				if errors.Is(err, errSubscriptionNotice) {
					c.Notice, c.Reason = true, errSubscriptionNotice.Error()
				}
				continue
			}
			c.Text, c.Name, c.OK = eg.NodeLink, eg.Name, true
		}
		return inputs, nil
	}
	// A YAML proxy may span several lines. Keep the managed parser's
	// protocol validation, provider support and per-node issues.
	nodes, issues, err := managedParseNodesDetailed([]byte(content))
	if len(nodes) == 0 && len(issues) == 0 {
		if err == nil {
			err = errors.New("没有可导入的节点")
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	out := make([]candidate, 0, len(nodes)+len(issues))
	lines := strings.Split(content, "\n")
	searchFrom := 0
	for _, node := range nodes {
		name, _ := node["name"].(string)
		lineNo := searchFrom + 1
		if name != "" {
			for i := searchFrom; i < len(lines); i++ {
				if strings.Contains(lines[i], name) && strings.Contains(lines[i], ":") {
					lineNo = i + 1
					searchFrom = i + 1
					break
				}
			}
		}
		c := candidate{Index: len(out) + 1, Line: lineNo, Name: name, Text: yamlNodeText(node), OK: true}
		c.Raw = fmt.Sprintf("YAML 第 %d 项", c.Index)
		mark(&c)
		out = append(out, c)
	}
	for _, issue := range issues {
		line := 1
		if issue.Name != "" {
			for i, ln := range lines {
				if strings.Contains(ln, issue.Name) {
					line = i + 1
					break
				}
			}
		}
		c := candidate{Index: len(out) + 1, Line: line, Name: issue.Name, Raw: fmt.Sprintf("YAML 第 %d 项", issue.Index), Reason: issue.Reason}
		c.Notice = issue.Reason == errSubscriptionNotice.Error()
		mark(&c)
		out = append(out, c)
	}
	return out, nil
}

func managedParseNodes(data []byte) ([]map[string]any, error) {
	nodes, _, err := managedParseNodesDetailed(data)
	return nodes, err
}

func managedParseNodesDetailed(data []byte) ([]map[string]any, []managedproxy.NodeIssue, error) {
	// Kept in a small wrapper so tests and imports share one parser entry and
	// keep the full per-node issue list instead of only the first error.
	parsed, issues, err := managedproxy.ParseWithIssues(data, "egress")
	out := make([]map[string]any, 0, len(parsed))
	for _, n := range parsed {
		cfg := n.Config
		if n.Name != "" {
			cfg = cloneMap(cfg)
			cfg["name"] = n.Name
		}
		out = append(out, cfg)
	}
	return out, issues, err
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// ImportEgresses previews (save=false) or commits (save=true) a mixed batch.
func (s *Service) ImportEgresses(namePrefix, content string, save bool) (ImportReport, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	cands, err := parseCandidates(content)
	if err != nil {
		return ImportReport{}, err
	}
	existing, err := s.Store.ListEgresses()
	if err != nil {
		return ImportReport{}, err
	}
	seenLink := map[string]bool{}
	seenCfg := map[string]bool{}
	for _, e := range existing {
		seenLink[e.NodeLink] = true
		seenCfg[egressFingerprint(e)] = true
	}
	report := ImportReport{Total: len(cands), Items: []ImportItem{}, Issues: []ImportItem{}}
	addIssue := func(it ImportItem) { report.Issues = append(report.Issues, it) }
	for i, c := range cands {
		item := ImportItem{Index: i + 1, Line: c.Line, Source: c.Source, Raw: c.Raw, Name: c.Name}
		if !c.OK {
			item.Kind = "invalid"
			item.Reason = c.Reason
			report.Invalid++
			report.Items = append(report.Items, item)
			addIssue(item)
			continue
		}
		e, nerr := NewEgress("", c.Text)
		if nerr != nil {
			item.Kind = "invalid"
			item.Reason = nerr.Error()
			report.Invalid++
			report.Items = append(report.Items, item)
			addIssue(item)
			continue
		}
		label := e.Name
		if namePrefix != "" {
			label = strings.TrimSpace(namePrefix) + " · " + label
		}
		item.Name = label
		if seenLink[e.NodeLink] || seenCfg[egressFingerprint(e)] {
			item.Kind = "duplicate"
			item.Reason = "与已有出口或本批前面节点重复"
			report.Duplicate++
			report.Items = append(report.Items, item)
			addIssue(item)
			continue
		}
		seenLink[e.NodeLink] = true
		seenCfg[egressFingerprint(e)] = true
		e.Name = label
		e.EgressLabel = label
		if save {
			if err := s.Store.CreateEgress(e); err != nil {
				item.Kind = "invalid"
				item.Reason = err.Error()
				report.Invalid++
				report.Items = append(report.Items, item)
				addIssue(item)
				continue
			}
			item.Kind = "saved"
			item.EgressID = e.ID
			report.Saved++
		} else {
			item.Kind = "valid"
			report.Valid++
		}
		report.Items = append(report.Items, item)
	}
	return report, nil
}

// Subscription is a user-owned URL whose parsed nodes are refreshed on demand.
type Subscription struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	URL         string   `json:"url"`
	LastSuccess string   `json:"last_success,omitempty"`
	LastAttempt string   `json:"last_attempt,omitempty"`
	LastError   string   `json:"last_error,omitempty"`
	EgressIDs   []string `json:"egress_ids"`
	NodeCount   int      `json:"node_count"`
	// Revision is the optimistic concurrency token for the subscription
	// snapshot. Every successful atomic refresh increments it; a stale
	// commit is rejected instead of overwriting a concurrent refresh.
	Revision  int    `json:"revision,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

// SubscriptionNodeChange is one row of the human-readable reconciliation
// preview. Type is one of added|updated|removed|conflict|unchanged.
type SubscriptionNodeChange struct {
	Type   string `json:"type"`
	Name   string `json:"name"`
	Link   string `json:"-"` // Never serialize a node URI into a preview.
	Detail string `json:"detail,omitempty"`
}

type SubscriptionDiff struct {
	Subscription Subscription `json:"subscription"`
	Added        int          `json:"added"`
	Updated      int          `json:"updated"`
	Removed      int          `json:"removed"`
	Conflicts    int          `json:"conflicts,omitempty"`
	TotalNodes   int          `json:"total_nodes"`
	Preview      bool         `json:"preview"`
	// PreviewRevision is the subscription revision the preview was computed
	// against. The confirm endpoint rejects a stale revision so the UI must
	// re-preview instead of applying an outdated plan.
	PreviewRevision int                      `json:"preview_revision,omitempty"`
	PreviewDigest   string                   `json:"preview_digest,omitempty"`
	Changes         []SubscriptionNodeChange `json:"changes,omitempty"`
}

// Only serialized views are masked. Refresh and persistence still use the
// complete original address. Subscription tokens often live in the path.
func publicSubscription(sub Subscription) Subscription {
	raw := sub.URL
	sub.URL = ""
	if u, err := url.Parse(raw); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
		sub.URL = u.Scheme + "://" + u.Host + "/…"
	}
	if sub.LastError != "" {
		if raw != "" {
			sub.LastError = strings.ReplaceAll(sub.LastError, raw, sub.URL)
		}
		sub.LastError = redactSecretText(sub.LastError)
	}
	return sub
}

func (d SubscriptionDiff) MarshalJSON() ([]byte, error) {
	type view SubscriptionDiff
	d.Subscription = publicSubscription(d.Subscription)
	return json.Marshal(view(d))
}

// ErrSubscriptionRevisionStale is returned when a confirm applies against a
// revision that changed after the preview.
var ErrSubscriptionRevisionStale = errors.New("订阅预览已过期：订阅内容或版本已变化，请重新预览后再确认")

const subscriptionKey = "subscription:"

func fetchSubscriptionContent(rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: 订阅地址必须是 http/https URL", ErrInvalid)
	}
	client := &http.Client{Timeout: 25 * time.Second}
	res, err := client.Get(rawURL)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			if urlErr.Timeout() {
				return nil, errors.New("订阅服务器请求超时")
			}
			return nil, errors.New("无法获取订阅，请检查订阅地址和网络设置")
		}
		return nil, errors.New("无法读取订阅内容")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("订阅服务器返回 HTTP %d", res.StatusCode)
	}
	const maxSubscriptionBytes = 8 << 20
	// Read limit+1 so exceeding the cap is detected and rejected explicitly:
	// a silently truncated subscription would look valid and detach nodes.
	body, err := io.ReadAll(io.LimitReader(res.Body, maxSubscriptionBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxSubscriptionBytes {
		return nil, fmt.Errorf("订阅内容超过 %d MiB 上限，已拒绝且未修改任何节点", maxSubscriptionBytes>>20)
	}
	if len(body) == 0 {
		return nil, errors.New("订阅内容为空")
	}
	return body, nil
}

// AddSubscription registers a URL and imports its current nodes. On fetch
// failure no partial subscription is saved.
func (s *Service) AddSubscription(name, rawURL string) (SubscriptionDiff, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	rawURL = strings.TrimSpace(rawURL)
	name = strings.TrimSpace(name)
	if name == "" {
		name = "订阅"
	}
	body, err := fetchSubscriptionContent(rawURL)
	if err != nil {
		return SubscriptionDiff{}, err
	}
	subID := NewID()
	sub := Subscription{ID: subID, Name: name, URL: rawURL, EgressIDs: []string{}, UpdatedAt: now()}
	sub.LastSuccess = now()
	diff, err := s.applySubscriptionBody(&sub, body, false)
	if err != nil {
		// CommitSubscriptionRefresh's transaction has already rolled every
		// write back. Restoring the old egress snapshot here can overwrite a
		// concurrent winner's committed nodes/settings, so it is forbidden.
		s.recordSubscriptionCommitFailure(subID, sub.Revision, err)
		return SubscriptionDiff{}, err
	}
	diff.Subscription = sub
	return diff, nil
}

// ListSubscriptions returns all stored subscriptions.
func (s *Service) ListSubscriptions() ([]Subscription, error) {
	rows, err := s.Store.listSettings(subscriptionKey)
	if err != nil {
		return nil, err
	}
	out := []Subscription{}
	var lastErr error
	for _, raw := range rows {
		var sub Subscription
		if json.Unmarshal([]byte(raw), &sub) == nil && sub.ID != "" {
			out = append(out, sub)
		} else if raw != "" {
			lastErr = fmt.Errorf("跳过一条无法解析的订阅记录")
		}
	}
	_ = lastErr
	return out, nil
}

// GetSubscription returns one subscription.
func (s *Service) GetSubscription(id string) (Subscription, error) {
	raw, err := s.Store.Setting(subscriptionKey + id)
	if err != nil || raw == "" {
		return Subscription{}, ErrNotFound
	}
	var sub Subscription
	if err := json.Unmarshal([]byte(raw), &sub); err != nil {
		return Subscription{}, err
	}
	return sub, nil
}

// DeleteSubscription removes a subscription record and detaches its imported
// egresses from the source (SubscriptionID cleared) while keeping the egress
// rows so existing sandbox references never break.
func (s *Service) DeleteSubscription(id string) error {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	if _, err := s.GetSubscription(id); err != nil {
		return err
	}
	// All owned-node detaches and the subscription-row deletion commit in a
	// single transaction. A detach failure is returned and the subscription
	// record is left intact so the operation can be retried; no partial
	// metadata clearing is visible.
	if _, err := s.Store.DetachSubscription(id); err != nil {
		return fmt.Errorf("删除订阅 %s 失败: %w", id, err)
	}
	return nil
}

// RefreshSubscription fetches the URL and reconciles nodes by stable content
// identity. A failed fetch keeps the previous nodes untouched. When preview is
// true nothing is written.
func (s *Service) RefreshSubscription(id string, preview bool) (SubscriptionDiff, error) {
	return s.refreshSubscription(id, preview, nil, fetchSubscriptionContent)
}

type subscriptionExpectation struct {
	revision int
	digest   string
}

func (s *Service) refreshSubscription(id string, preview bool, expect *subscriptionExpectation, fetch func(string) ([]byte, error)) (SubscriptionDiff, error) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	sub, err := s.GetSubscription(id)
	if err != nil {
		if expect != nil && errors.Is(err, ErrNotFound) {
			return SubscriptionDiff{}, ErrSubscriptionRevisionStale
		}
		return SubscriptionDiff{}, err
	}
	if sub.ID != id {
		return SubscriptionDiff{}, ErrSubscriptionRevisionStale
	}
	// Revision zero is a real snapshot for older subscriptions. Check it
	// under the same lock as the fetch, reconciliation and transaction.
	var receipt *subscriptionReceipt
	if expect != nil {
		r, ok := s.Store.subscriptionPreviews.lookup(&sub, *expect)
		if !ok {
			return SubscriptionDiff{Subscription: sub}, ErrSubscriptionRevisionStale
		}
		receipt = &r
	}
	sub.LastAttempt = now()
	expectedRev := sub.Revision
	body, ferr := fetch(sub.URL)
	if ferr != nil {
		sub.LastError = ferr.Error()
		if preview {
			s.Store.subscriptionPreviews.expire(id, expectedRev)
		} else if expect == nil {
			// Conditional error marker: only write when the subscription
			// revision is still the one this fetch started from. A concurrent
			// successful commit must not have its node list/LastSuccess or
			// error state overwritten by a stale fetch failure.
			ok, werr := s.Store.SetSubscriptionErrorMarker(sub.ID, expectedRev, sub.LastAttempt, ferr.Error())
			if werr != nil {
				return SubscriptionDiff{Subscription: sub, Preview: preview},
					fmt.Errorf("订阅刷新失败: %v；且失败状态写入失败: %w", ferr, werr)
			}
			if !ok {
				// Lost the revision race: record the failed fetch as an
				// independent job and never overwrite the winner's row.
				s.recordSubscriptionErrorEvent(sub.ID, expectedRev, "fetch_error_marker_cas_lost", ferr)
				if latest, gerr := s.GetSubscription(sub.ID); gerr == nil {
					sub = latest
				}
			}
		}
		return SubscriptionDiff{Subscription: sub, Preview: preview}, ferr
	}
	if receipt != nil && (receipt.content != sha256.Sum256(body) || !time.Now().Before(receipt.until)) {
		return SubscriptionDiff{Subscription: sub}, ErrSubscriptionRevisionStale
	}
	if !preview {
		// The pre-request snapshot is retained only for diagnostics. The
		// transaction rollback must not be followed by an old-state restore.
		if _, err = s.snapshotSubscription(sub.ID); err != nil {
			return SubscriptionDiff{Subscription: sub, Preview: preview}, err
		}
	}
	// Clear the previous error and stamp success before the atomic commit so
	// the persisted snapshot carries the final refresh state.
	sub.LastError = ""
	sub.LastSuccess = now()
	diff, err := s.reconcileSubscriptionBody(&sub, body, preview, true, receipt)
	if err != nil {
		if preview {
			s.Store.subscriptionPreviews.expire(id, expectedRev)
		} else if expect != nil && (errors.Is(err, ErrSubscriptionRevisionStale) || errors.Is(err, ErrSubscriptionRevisionConflict)) {
			persisted, _ := s.GetSubscription(id)
			return SubscriptionDiff{Subscription: persisted}, ErrSubscriptionRevisionStale
		} else {
			// CommitSubscriptionRefresh owns the transaction rollback. Do not
			// restore the pre-request snapshot: a concurrent winner may have
			// committed while this CAS lost, and an old snapshot would erase it.
			s.recordSubscriptionCommitFailure(sub.ID, expectedRev, err)
			// Reload the rolled-back subscription row before writing the error
			// marker: the in-memory sub carries planned (uncommitted) EgressIDs
			// and a bumped revision, and persisting it would leave a dangling
			// node list after the atomic commit failed.
			if persisted, gerr := s.GetSubscription(sub.ID); gerr == nil {
				// Never apply an old failure to a newer winner's revision.
				if expect != nil && persisted.Revision != expectedRev {
					return SubscriptionDiff{Subscription: persisted}, ErrSubscriptionRevisionStale
				}
				ok, werr := s.Store.SetSubscriptionErrorMarker(sub.ID, expectedRev, sub.LastAttempt, err.Error())
				if werr != nil {
					return SubscriptionDiff{Subscription: persisted, Preview: preview},
						fmt.Errorf("%v；且错误标记写入失败: %w", err, werr)
				}
				if !ok {
					s.recordSubscriptionErrorEvent(sub.ID, expectedRev, "commit_error_marker_cas_lost", err)
				} else {
					persisted.LastAttempt = sub.LastAttempt
					persisted.LastError = err.Error()
				}
				sub = persisted
			}
		}
		return SubscriptionDiff{Subscription: sub, Preview: preview}, err
	}
	diff.Subscription = sub
	return diff, nil
}

// Revision-only clients must have one unambiguous, current preview in this
// instance. Never interpret an absent digest as permission to apply latest.
func (s *Service) ConfirmSubscriptionRefresh(id string, expectedRevision int) (SubscriptionDiff, error) {
	return s.refreshSubscription(id, false, &subscriptionExpectation{revision: expectedRevision}, fetchSubscriptionContent)
}

// ConfirmSubscriptionPreview explicitly identifies the displayed preview.
func (s *Service) ConfirmSubscriptionPreview(id string, revision int, digest string) (SubscriptionDiff, error) {
	if len(digest) != 2*sha256.Size {
		return SubscriptionDiff{}, ErrSubscriptionRevisionStale
	}
	return s.refreshSubscription(id, false, &subscriptionExpectation{revision, digest}, fetchSubscriptionContent)
}

// egressFingerprint identifies a node by its connection config ignoring the
// display name, so renaming a node in a subscription keeps its egress id.
func egressFingerprint(e *Egress) string {
	// The compatibility JSON is not sufficient for Xray. Prefer the same
	// normalized parameters used by the resident relay, including pqv/spx.
	if isVLESSLink(e.NodeLink) {
		if outbound, err := vlessOutbound(e.NodeLink); err == nil {
			return "xray:" + jsonText(outbound)
		}
		return "invalid:" + e.NodeLink
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(e.ProxyConfigJSON), &m); err != nil || len(m) == 0 {
		return e.ProxyConfigJSON
	}
	delete(m, "name")
	b, _ := json.Marshal(m)
	return string(b)
}

func (s *Service) applySubscriptionBody(sub *Subscription, body []byte, preview bool) (SubscriptionDiff, error) {
	return s.reconcileSubscriptionBody(sub, body, preview, false, nil)
}

func (s *Service) reconcileSubscriptionBody(sub *Subscription, body []byte, preview, existingOnly bool, receipt *subscriptionReceipt) (SubscriptionDiff, error) {
	cands, err := parseCandidates(string(body))
	if err != nil {
		return SubscriptionDiff{}, err
	}
	existing, err := s.Store.ListEgresses()
	if err != nil {
		return SubscriptionDiff{}, err
	}
	// Only nodes that already belong to THIS subscription may be reused. A
	// manual node or another subscription's node with the same link must never
	// be silently reassigned or overwritten.
	ownByLink := map[string]*Egress{}
	ownByCfg := map[string]*Egress{}
	for _, e := range existing {
		if s.EgressMeta(e.ID).SubscriptionID != sub.ID {
			continue
		}
		ownByLink[e.NodeLink] = e
		ownByCfg[egressFingerprint(e)] = e
	}
	// Global link ownership for conflict reporting, and id->egress for the
	// removed-node names in the human-readable diff.
	ownerByLink := map[string]string{}
	oldEgressByID := map[string]*Egress{}
	for _, e := range existing {
		ownerByLink[e.NodeLink] = s.EgressMeta(e.ID).SubscriptionID
		oldEgressByID[e.ID] = e
	}
	diff := SubscriptionDiff{Preview: preview}
	oldIDs := append([]string{}, sub.EgressIDs...)
	newIDs := []string{}
	seenNew := map[string]bool{}
	// All mutations are planned first and committed in one SQLite
	// transaction (see CommitSubscriptionRefresh). A parse/validation
	// failure or commit error leaves the previous nodes and detach state
	// untouched; no partial membership/metadata writes are possible.
	writes := []subEgressWrite{}
	detachIDs := []string{}
	isNew := false
	if !preview && !existingOnly {
		if _, err := s.GetSubscription(sub.ID); errors.Is(err, ErrNotFound) {
			isNew = true
		}
	}
	for i, c := range cands {
		if c.Notice {
			continue
		}
		var e *Egress
		if c.OK {
			e, _ = NewEgress(c.Name, c.Text)
		}
		if e == nil {
			// A partially damaged response is not proof that missing nodes
			// were removed. Do not detach previously usable routes.
			if existingOnly || len(oldIDs) > 0 {
				return SubscriptionDiff{}, fmt.Errorf("%w: 订阅第 %d 项无效，已保留上次可用版本", ErrInvalid, c.Index)
			}
			continue
		}
		if e.Name == "" || e.Name == "egress" {
			e.Name = fmt.Sprintf("%s-%d", sub.Name, i+1)
			e.EgressLabel = e.Name
		}
		fp := egressFingerprint(e)
		if seenNew[e.NodeLink] || seenNew[fp] {
			continue
		}
		seenNew[e.NodeLink] = true
		seenNew[fp] = true
		var match *Egress
		if old := ownByLink[e.NodeLink]; old != nil {
			match = old
		} else if old := ownByCfg[fp]; old != nil {
			match = old
		}
		if match != nil {
			newIDs = append(newIDs, match.ID)
			before := *match
			if match.Name != e.Name {
				diff.Updated++
				diff.Changes = append(diff.Changes, SubscriptionNodeChange{Type: "updated", Name: e.Name, Detail: match.Name + " → " + e.Name})
				if !preview {
					match.Name, match.EgressLabel, match.UpdatedAt = e.Name, e.Name, now()
					// The outbound identity already matched. Preserve its exact
					// projection (including any non-routing display metadata) for
					// running kernels that verify the complete configuration.
					match.NodeLink = e.NodeLink
				}
			} else {
				diff.Changes = append(diff.Changes, SubscriptionNodeChange{Type: "unchanged", Name: e.Name})
			}
			if !preview {
				m := s.EgressMeta(match.ID)
				if m.SubscriptionID != sub.ID {
					m.SubscriptionID = sub.ID
				}
				// Upsert the row and its (possibly re-attached) metadata in
				// the atomic commit even when nothing changed.
				writes = append(writes, subEgressWrite{Egress: match, Meta: m, before: &before})
			}
			continue
		}
		conflictOwner := ownerByLink[e.NodeLink]
		if conflictOwner != "" && conflictOwner != sub.ID {
			// Same link is already owned by another subscription. Report the
			// conflict but keep the existing import behavior (the new node is
			// still created); the UI must surface it before confirm.
			diff.Conflicts++
			diff.Changes = append(diff.Changes, SubscriptionNodeChange{Type: "conflict", Name: e.Name, Detail: "该链接已属于另一个订阅（" + conflictOwner + "）"})
		} else {
			diff.Changes = append(diff.Changes, SubscriptionNodeChange{Type: "added", Name: e.Name})
		}
		diff.Added++
		if preview {
			newIDs = append(newIDs, fmt.Sprintf("#new-%d", i))
			continue
		}
		e.ID = NewEgressID()
		e.CreatedAt, e.UpdatedAt = now(), now()
		writes = append(writes, subEgressWrite{
			Egress: e,
			Meta:   EgressMeta{SubscriptionID: sub.ID},
		})
		newIDs = append(newIDs, e.ID)
	}
	validNodes := len(newIDs)
	if validNodes == 0 {
		return SubscriptionDiff{}, fmt.Errorf("%w: 订阅中没有可用节点，已保留上次可用版本", ErrInvalid)
	}
	newSet := map[string]bool{}
	for _, id := range newIDs {
		newSet[id] = true
	}
	removed := []string{}
	for _, oldID := range oldIDs {
		if !newSet[oldID] {
			removed = append(removed, oldID)
			if oe := oldEgressByID[oldID]; oe != nil {
				diff.Changes = append(diff.Changes, SubscriptionNodeChange{Type: "removed", Name: oe.Name})
			} else {
				diff.Changes = append(diff.Changes, SubscriptionNodeChange{Type: "removed", Name: oldID})
			}
		}
	}
	diff.Removed = len(removed)
	diff.TotalNodes = validNodes
	if preview {
		diff.Subscription = *sub
		diff.Subscription.NodeCount = len(oldIDs)
		diff.PreviewRevision = sub.Revision
		diff.PreviewDigest = s.Store.subscriptionPreviews.issue(sub, body, diff)
		return diff, nil
	}
	if receipt != nil && receipt.plan != subscriptionPlan(diff) {
		return SubscriptionDiff{}, ErrSubscriptionRevisionStale
	}
	// Detach removed nodes from this subscription but keep the egress rows so
	// sandboxes still referencing them never break. The actual metadata
	// clear happens in the same transaction as the node replacement and the
	// subscription snapshot, so a commit failure cannot leave a partial
	// detach.
	detachIDs = append(detachIDs, removed...)
	sub.EgressIDs = newIDs
	sub.NodeCount = len(newIDs)
	sub.UpdatedAt = now()
	expectedRevision := sub.Revision
	if s.subscriptionCommitHook != nil {
		if err := s.subscriptionCommitHook(sub, expectedRevision, isNew, writes, detachIDs); err != nil {
			return diff, err
		}
	} else if err := s.Store.commitSubscriptionRefresh(sub, expectedRevision, isNew, writes, detachIDs, receipt); err != nil {
		return diff, err
	}
	diff.Subscription = *sub
	return diff, nil
}

func contentHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// EgressUsable rejects disabled or expired egresses for new selections.
func parseEgressExpiry(exp string) (time.Time, error) {
	exp = strings.TrimSpace(exp)
	for _, layout := range []string{"2006-01-02", time.RFC3339, "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, exp, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid expiry")
}

func (s *Service) EgressUsable(id string) error {
	m := s.EgressMeta(id)
	if m.Disabled {
		return fmt.Errorf("%w: 出口「%s」已禁用，请启用后再使用", ErrInvalid, id)
	}
	exp := strings.TrimSpace(m.ExpiresAt)
	if exp == "" {
		if e, err := s.Store.GetEgress(id); err == nil {
			exp = strings.TrimSpace(e.ExpiresAt)
		}
	}
	if exp != "" {
		for _, layout := range []string{"2006-01-02", time.RFC3339, "2006-01-02 15:04"} {
			if t, err := time.ParseInLocation(layout, exp, time.Local); err == nil {
				if t.Before(time.Now()) {
					return fmt.Errorf("%w: 出口「%s」已于 %s 过期", ErrInvalid, id, exp)
				}
				break
			}
		}
	}
	return nil
}
