package sbx

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type egressEditOps struct {
	owner func(*Service, *Sandbox) (liveProxyIdentity, error)
	stop  func(*Service, *Sandbox, liveProxyIdentity) error
	probe func(*Service, context.Context, *Sandbox) ExitIPInfo
}

var errEditOwner = errors.New("代理归属或进程代次已变化，已停止编辑")
var errEditChanged = errors.New("出口或沙箱状态已变化，请刷新后重试")

type egressEditMetadata struct {
	tags     []string
	disabled *bool
	view     EgressView2
}

type egressEditReader interface {
	QueryRow(string, ...any) *sql.Row
}

func readEgressEditMeta(q egressEditReader, id string) (EgressMeta, error) {
	var m EgressMeta
	var raw string
	err := q.QueryRow("SELECT value FROM settings WHERE key=?", egressMetaKey(id)).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return m, err
	}
	if raw != "" && (strings.TrimSpace(raw) == "null" || json.Unmarshal([]byte(raw), &m) != nil) {
		return EgressMeta{}, errors.New("出口属性记录损坏，未覆盖原有设置")
	}
	return m, nil
}

// Validate before touching a proxy and again under SQLite's write lock.
// Read the latest metadata each time, so untouched fields survive an edit.
func (edit *egressEditMetadata) prepare(q egressEditReader, candidate *Egress) (EgressMeta, error) {
	m, err := readEgressEditMeta(q, candidate.ID)
	if err != nil {
		return m, err
	}
	if edit.disabled != nil {
		m.Disabled = *edit.disabled
	}
	if edit.tags != nil {
		m.Tags = normalizeTags(edit.tags)
	}
	m.ExpiresAt = candidate.ExpiresAt // An explicit empty date clears both sources.
	expiry, _ := parseEgressExpiry(m.ExpiresAt)
	if m.Disabled || (m.ExpiresAt != "" && !expiry.After(time.Now())) {
		var used bool
		if err := q.QueryRow("SELECT EXISTS(SELECT 1 FROM sandboxes WHERE custom_egress_id=?)", candidate.ID).Scan(&used); err != nil {
			return m, err
		}
		if used {
			return m, fmt.Errorf("%w: 该出口仍是沙箱的当前线路，请先切换其他线路后再禁用或设为过期", ErrEgressInUse)
		}
	}
	return m, nil
}

func setEditJSON(tx *sql.Tx, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, key, string(raw), now())
	return err
}

func ownedEditProxy(s *Service, sb *Sandbox) (liveProxyIdentity, error) {
	id := s.liveProxy(sb)
	p, err := s.Paths.LookupPorts(sb.ID)
	if err != nil || id.Process.PID <= 0 || p.BrowserSocks <= 0 || p.VMSocks <= 0 || p.ClashAPI <= 0 ||
		!s.proxyIdentityMatches(p, sb, id.ActualKernel) || s.liveProxy(sb) != id {
		return liveProxyIdentity{}, errEditOwner
	}
	return id, nil
}

// Refuse the whole stop before terminating any process when even one record
// is foreign or unverifiable. stopProxyPID rechecks each live process.
func stopEditProxy(s *Service, sb *Sandbox, expected liveProxyIdentity) error {
	dir := s.Paths.BrowserDir(sb.ID)
	files, err := filepath.Glob(filepath.Join(dir, "host-xray-*.pid"))
	if err != nil {
		return err
	}
	files = append(files, proxyPIDPath(dir), clashPIDPath(dir))
	for _, file := range files {
		rec, err := readProxyPIDRecord(file)
		if err != nil {
			return errEditOwner
		}
		if rec == nil {
			continue
		}
		state, _ := classifyProxyPID(rec, file)
		if state == proxyStateExited {
			continue
		}
		if state != proxyStateOwn || rec.SandboxID != sb.ID || rec.Generation != proxyGeneration(sb) ||
			rec.Role != proxyRoleFromPath(file) || filepath.Dir(rec.ConfigPath) != dir {
			return errEditOwner
		}
	}
	if current, err := ownedEditProxy(s, sb); err != nil || current != expected {
		return errEditOwner
	}
	return stopProxyPIDFiles(files)
}

// An interrupted sandbox may retain a live proxy independently of WSL.
// Only a positively stopped, unambiguous instance may be updated offline.
func (s *Service) confirmIdleEdit(sb *Sandbox) error {
	if running, err := s.runtime.Observe(sb); err != nil || running {
		return errors.New("无法确认异常沙箱已停机，未修改线路")
	}
	dir := s.Paths.BrowserDir(sb.ID)
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errEditOwner
	}
	configured := false
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if !strings.HasPrefix(name, "host-") {
			continue
		}
		if strings.HasSuffix(name, ".pid") {
			return errEditOwner
		}
		if strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".yaml") {
			configured = true
		}
	}
	p, err := s.Paths.LookupPorts(sb.ID)
	if errors.Is(err, ErrPortsNotAllocated) && !configured {
		return nil
	}
	if err != nil || !idleEditPorts(p) {
		return errEditOwner
	}
	return nil
}

type egressEditBox struct {
	original Sandbox
	next     Sandbox
	revision string
	kernel   string
	before   Egress
	identity liveProxyIdentity
	guard    guardRefresh
	proof    ExitIPInfo
	started  bool
}

// Staging uses only the egress pool and settings needed by the normal proxy
// launcher and strict probe. No cloned Service, persistent DB or login copies.
func (s *Service) stageEgressEdit(boxes []*egressEditBox, candidate Egress) (*Service, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	stage := &Service{Paths: s.Paths, Store: &Store{db: db}, startProxyHook: s.startProxyHook}
	ready := false
	defer func() {
		if !ready {
			_ = db.Close()
		}
	}()
	for _, statement := range schema {
		if _, err := db.Exec(statement); err != nil {
			return nil, err
		}
	}
	if err := stage.Store.CreateEgress(&candidate); err != nil {
		return nil, err
	}
	seen := map[string]bool{candidate.ID: true}
	for _, b := range boxes {
		sb := &b.next
		// Do not accidentally rotate a legacy credential in a temporary DB.
		if sb.GuestProxyPassword == "" {
			return nil, errors.New("请先重新启动沙箱，确认独立代理凭据后再编辑线路")
		}
		for _, key := range []string{"bypass_rules", guestProxyCredentialSettingPrefix + sb.ID} {
			v, err := s.Store.Setting(key)
			if err != nil {
				return nil, err
			}
			if err := stage.Store.SetSetting(key, v); err != nil {
				return nil, err
			}
		}
		if err := stage.Store.SetSetting(kernelSettingKey(sb.ID), b.identity.ActualKernel); err != nil {
			return nil, err
		}
		ids, err := s.Store.listLineIDs(sb.ID)
		if err != nil {
			return nil, err
		}
		for i, id := range ids {
			if !seen[id] {
				e, err := s.Store.GetEgress(id)
				if err != nil {
					return nil, err
				}
				if err := stage.Store.CreateEgress(e); err != nil {
					return nil, err
				}
				seen[id] = true
			}
			if err := stage.Store.addLine(sb.ID, id, i); err != nil {
				return nil, err
			}
		}
	}
	ready = true
	return stage, nil
}

func (s *Service) applyEgressEdit(before, candidate Egress, ops egressEditOps, edit *egressEditMetadata) error {
	if err := s.Store.beginStateWrite(); err != nil {
		return err
	}
	defer s.Store.endStateWrite()
	// Expiry and tag changes do not alter the rendered runtime.
	if before.Name == candidate.Name && before.NodeLink == candidate.NodeLink {
		return s.Store.commitEgressEdit(before, candidate, nil, edit)
	}
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	var boxes []*egressEditBox
	var runtime []*egressEditBox
	for _, sb := range all {
		ids, err := s.Store.listLineIDs(sb.ID)
		if err != nil {
			return err
		}
		active := sb.CustomEgressID == before.ID
		if !active && !containsString(ids, before.ID) {
			continue
		}
		unlock, err := s.acquireSandboxOpLock(sb.ID, "edit-egress", "")
		if err != nil {
			return err
		}
		defer unlock()
		fresh, err := s.Store.GetSandbox(sb.ID)
		if err != nil || fresh.CreatedAt != sb.CreatedAt || fresh.Mode != sb.Mode || fresh.Status != sb.Status || fresh.CustomEgressID != sb.CustomEgressID {
			return errEditChanged
		}
		rev, err := s.Store.Setting(lineRevKey(sb.ID))
		if err != nil {
			return err
		}
		kernel, err := s.Store.Setting(kernelSettingKey(sb.ID))
		if err != nil {
			return err
		}
		b := &egressEditBox{original: *fresh, next: *fresh, revision: rev, kernel: kernel, before: before}
		if active {
			b.next.ProxyConfigJSON, b.next.EgressLabel = candidate.ProxyConfigJSON, candidate.EgressLabel
		}
		boxes = append(boxes, b)
		if sb.Status == StatusError {
			if err := s.confirmIdleEdit(fresh); err != nil {
				return err
			}
			continue
		}
		if sb.Status == StatusStopped || (sb.Status == StatusRunning && !active && s.kernel(sb) == KernelSingbox) {
			continue
		}
		if sb.Status != StatusRunning {
			return errEditChanged
		}
		b.identity, err = ops.owner(s, &b.original)
		if err != nil {
			return err
		}
		runtime = append(runtime, b)
	}
	if len(runtime) > 0 {
		stage, err := s.stageEgressEdit(runtime, candidate)
		if err != nil {
			return err
		}
		defer stage.Store.Close()
		for i, b := range runtime {
			sb := &b.original
			if live, err := ops.owner(s, sb); err != nil || live != b.identity {
				return s.restoreEditedProxies(runtime[:i], ops, errEditOwner)
			}
			b.guard, err = beginGuardRefresh(s.Paths, sb, b.identity.Socks)
			if err != nil {
				return s.restoreEditedProxies(runtime[:i], ops, err)
			}
			s.invalidateSandboxExit(sb.ID)
			if err = ops.stop(s, sb, b.identity); err != nil {
				return s.restoreEditedProxies(runtime[:i], ops, errors.Join(err, s.markEditDegraded(b)))
			}
			if err = b.startAndVerify(stage, &b.next, ops); err != nil {
				return s.restoreEditedProxies(runtime[:i+1], ops, err)
			}
		}
		for _, b := range runtime {
			if live, err := ops.owner(stage, &b.next); err != nil || live != b.identity {
				return s.restoreEditedProxies(runtime, ops, errEditOwner)
			}
		}
	}
	for _, b := range boxes {
		if b.original.Status == StatusError {
			if err := s.confirmIdleEdit(&b.original); err != nil {
				return s.restoreEditedProxies(runtime, ops, err)
			}
		}
	}
	if err := s.Store.commitEgressEdit(before, candidate, boxes, edit); err != nil {
		return s.restoreEditedProxies(runtime, ops, err)
	}
	for _, b := range runtime {
		s.invalidateSandboxExit(b.original.ID)
		b.guard.complete(&b.next, b.proof)
	}
	s.exitMu.Lock()
	delete(exitCacheOf(s), "eg:"+before.ID)
	s.exitMu.Unlock()
	return nil
}

func (b *egressEditBox) startAndVerify(s *Service, sb *Sandbox, ops egressEditOps) error {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := s.startProxy(ctx, sb, nil); err != nil {
		return fmt.Errorf("线路代理启动失败: %w", err)
	}
	b.started = true
	live, err := ops.owner(s, sb)
	if err != nil {
		b.identity = liveProxyIdentity{}
		return errEditOwner
	}
	b.identity = live
	b.proof = ops.probe(s, ctx, sb)
	p := b.proof
	if ctx.Err() != nil || !p.OK || p.Degraded || p.Source != "sandbox-strict" || p.ErrorClass != "" || p.Error != "" ||
		p.ProxyKind != "socks5" || p.Endpoint != net.JoinHostPort("127.0.0.1", strconv.Itoa(live.Socks)) ||
		p.SandboxID != sb.ID || p.EgressID != sb.CustomEgressID || publicGuardIP(p.IP) == "" {
		return errors.New("沙箱实际代理出口未通过验证")
	}
	if after, err := ops.owner(s, sb); err != nil || after != live {
		return errEditOwner
	}
	return nil
}

func (s *Service) restoreEditedProxies(applied []*egressEditBox, ops egressEditOps, cause error) error {
	var failed []error
	for i := len(applied) - 1; i >= 0; i-- {
		b := applied[i]
		sb := &b.original
		s.invalidateSandboxExit(sb.ID)
		err := func() error {
			var same bool
			if err := s.Store.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM sandboxes WHERE `+editInstanceWhere+`)`,
				b.instanceArgs()...).Scan(&same); err != nil || !same {
				return errEditChanged
			}
			old, err := s.Store.GetEgress(b.before.ID)
			if err != nil || *old != b.before {
				return errEditChanged
			}
			if b.started {
				if owner, err := ops.owner(s, sb); err != nil || owner != b.identity {
					return errEditOwner
				}
				if err := ops.stop(s, sb, b.identity); err != nil {
					return err
				}
			}
			if err := b.startAndVerify(s, sb, ops); err != nil {
				return err
			}
			b.guard.complete(sb, b.proof)
			return nil
		}()
		if err != nil {
			failed = append(failed, err, s.markEditDegraded(b))
		}
	}
	if len(failed) != 0 || errors.Is(cause, errEditDegraded) {
		return fmt.Errorf("出口编辑失败，部分代理未恢复（degraded）: %w", errors.Join(cause, errors.Join(failed...)))
	}
	if len(applied) > 0 {
		return fmt.Errorf("出口编辑失败，已恢复并确认原线路: %w", cause)
	}
	return cause
}

// Limit compensation to the status fields of this same runtime. A snapshot
// of an older sandbox row must never overwrite logins or concurrent edits.
var errEditDegraded = errors.New("degraded: 出口编辑后代理状态无法确认，请检查并重新启动沙箱")

func (s *Service) markEditDegraded(b *egressEditBox) error {
	_, err := s.Store.db.Exec(`UPDATE sandboxes SET status=?,last_error=?,updated_at=? WHERE `+editInstanceWhere,
		append([]any{StatusError, errEditDegraded.Error(), now()}, b.instanceArgs()...)...)
	return errors.Join(errEditDegraded, err)
}

const editInstanceWhere = `id=? AND created_at=? AND status=? AND custom_egress_id=? AND
proxy_config_json=? AND egress_label=? AND COALESCE((SELECT value FROM settings WHERE key=?),'')=? AND
COALESCE((SELECT value FROM settings WHERE key=?),'')=?`

func (b *egressEditBox) instanceArgs() []any {
	sb := b.original
	return []any{sb.ID, sb.CreatedAt, sb.Status, sb.CustomEgressID, sb.ProxyConfigJSON, sb.EgressLabel,
		lineRevKey(sb.ID), b.revision, kernelSettingKey(sb.ID), b.kernel}
}

func (st *Store) commitEgressEdit(before, candidate Egress, boxes []*egressEditBox, edit *egressEditMetadata) error {
	tx, err := st.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`UPDATE custom_egresses SET name=?,node_link=?,proxy_config_json=?,egress_label=?,expires_at=?,updated_at=?
WHERE id=? AND created_at=? AND updated_at=? AND node_link=? AND name=? AND expires_at=?`,
		candidate.Name, candidate.NodeLink, candidate.ProxyConfigJSON, candidate.EgressLabel, candidate.ExpiresAt, candidate.UpdatedAt,
		before.ID, before.CreatedAt, before.UpdatedAt, before.NodeLink, before.Name, before.ExpiresAt)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errEditChanged
	}
	// The write lock is held. Count references as well as validating every
	// captured instance, so new pool members cannot silently miss the switch.
	var count int
	if err := tx.QueryRow(`SELECT count(*) FROM sandboxes WHERE custom_egress_id=? OR
id IN (SELECT sandbox_id FROM sandbox_lines WHERE egress_id=?)`, before.ID, before.ID).Scan(&count); err != nil {
		return err
	}
	if (before.Name != candidate.Name || before.NodeLink != candidate.NodeLink) && count != len(boxes) {
		return errEditChanged
	}
	for _, b := range boxes {
		sb := b.next
		if sb.CustomEgressID == before.ID {
			result, err := tx.Exec(`UPDATE sandboxes SET proxy_config_json=?,egress_label=?,updated_at=? WHERE `+editInstanceWhere,
				append([]any{sb.ProxyConfigJSON, sb.EgressLabel, now()}, b.instanceArgs()...)...)
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				return errEditChanged
			}
		} else {
			var found bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sandboxes WHERE `+editInstanceWhere+
				` AND id IN (SELECT sandbox_id FROM sandbox_lines WHERE egress_id=?))`, append(b.instanceArgs(), before.ID)...).Scan(&found); err != nil {
				return err
			}
			if !found {
				return errEditChanged
			}
		}
		if err := bumpLineRevisionTx(tx, sb.ID); err != nil {
			return err
		}
	}
	m, err := edit.prepare(tx, &candidate)
	if err != nil {
		return err
	}
	if before.NodeLink != candidate.NodeLink {
		m.LastCheckedAt, m.LastCheckOK, m.LastCheckError, m.LastExitIP = "", false, "", ""
		if _, err := tx.Exec("DELETE FROM settings WHERE key=?", lineHealthKey(before.ID)); err != nil {
			return err
		}
	}
	if err := setEditJSON(tx, egressMetaKey(before.ID), m); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	edit.view = egressAdminView(&candidate, m, count)
	return nil
}
