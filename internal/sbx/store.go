package sbx

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when no row has the requested id.
var ErrNotFound = errors.New("record not found")

// Store is the state database. It holds the same three tables Code Sandbox
// keeps: sandboxes, custom_egresses and settings.
type Store struct {
	db                   *sql.DB
	subscriptionPreviews subscriptionPreviewCache

	// F03: update write barrier. writeGate serializes the transition from
	// "accepting writers" to "draining"; writeWG tracks in-flight writes.
	// The persistent marker file (checked by beginStateWrite) covers separate
	// CLI/worker processes that opened their own Store.
	writeGate    sync.RWMutex
	writeBlocked atomic.Bool
	writeWG      sync.WaitGroup
}

// ErrUpdateMaintenance is returned by state writes while the update switch
// is draining writers and snapshotting the database.
var ErrUpdateMaintenance = errors.New("更新切换维护中：写入已被拒绝，请稍后重试")

// beginStateWrite must be paired with endStateWrite for every state mutation.
// The candidate/update process itself sets LEE_SANDBOX_CANDIDATE=1 and bypasses
// the barrier because it is the migration writer.
func (s *Store) beginStateWrite() error {
	if s == nil || s.db == nil {
		return errors.New("database is not open")
	}
	if os.Getenv("LEE_SANDBOX_CANDIDATE") == "1" || os.Getenv("LEE_SANDBOX_UPDATER") == "1" {
		// Candidate/updater bypasses the maintenance barrier, but still must
		// pair with endStateWrite(): defer s.endStateWrite() calls Done()
		// unconditionally, so a bypass without Add would panic with a negative
		// WaitGroup counter on the first state write after an upgrade.
		s.writeWG.Add(1)
		return nil
	}
	if s.writeBlocked.Load() || updateMaintenanceMarkerActive() {
		return ErrUpdateMaintenance
	}
	s.writeGate.RLock()
	defer s.writeGate.RUnlock()
	if s.writeBlocked.Load() || updateMaintenanceMarkerActive() {
		return ErrUpdateMaintenance
	}
	s.writeWG.Add(1)
	return nil
}

func (s *Store) endStateWrite() {
	if s != nil {
		s.writeWG.Done()
	}
}

// blockWrites enters the in-process barrier and waits for in-flight writers
// up to timeout. It also persists the cross-process maintenance marker.
func (s *Store) blockWrites(marker *MaintenanceMarker, timeout time.Duration) error {
	if s == nil {
		return nil
	}
	s.writeGate.Lock()
	s.writeBlocked.Store(true)
	s.writeGate.Unlock()
	if marker != nil {
		_ = writeMaintenanceMarker(marker)
	}
	done := make(chan struct{})
	go func() { s.writeWG.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("等待写入者排空超时（%s），仍有写操作未结束", timeout)
	}
}

func (s *Store) unblockWrites() {
	if s == nil {
		return
	}
	s.writeBlocked.Store(false)
	clearMaintenanceMarker()
}

// OpenStore opens (creating if needed) the state database at path.
func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("sbx: create state dir: %w", err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	// F03: cross-process maintenance marker lives next to the DB.
	setMaintenanceRoot(filepath.Dir(path))
	for _, stmt := range schema {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return nil, fmt.Errorf("sbx: init state db: %w", err)
		}
	}
	return &Store{db: db}, nil
}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS sandboxes (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'stopped',
		mode TEXT NOT NULL DEFAULT 'sandbox',
		claude_integration_mode TEXT NOT NULL DEFAULT 'isolated',
		runtime TEXT NOT NULL DEFAULT 'wsl2',
		timezone TEXT NOT NULL DEFAULT '',
		locale TEXT NOT NULL DEFAULT '',
		egress_label TEXT NOT NULL DEFAULT '',
		egress_source TEXT NOT NULL DEFAULT '',
		managed_egress_id TEXT NOT NULL DEFAULT '',
		managed_config_revision INTEGER NOT NULL DEFAULT 0,
		custom_egress_id TEXT NOT NULL DEFAULT '',
		bypass_mode TEXT NOT NULL DEFAULT 'inherit',
		proxy_config_json TEXT NOT NULL DEFAULT '',
		proxy_sanitized_json TEXT NOT NULL DEFAULT '',
		directory_maps_json TEXT NOT NULL DEFAULT '',
		persistent_port_attachments_json TEXT NOT NULL DEFAULT '',
		port_maps_json TEXT NOT NULL DEFAULT '',
		ssh_keys_json TEXT NOT NULL DEFAULT '',
		ssh_configs_json TEXT NOT NULL DEFAULT '',
		git_identity_json TEXT NOT NULL DEFAULT '',
		bypass_rules_json TEXT NOT NULL DEFAULT '',
		telemetry_block_rules_json TEXT NOT NULL DEFAULT '',
		claude_config_json TEXT NOT NULL DEFAULT '',
		browser_profile_json TEXT NOT NULL DEFAULT '',
		lima_resources_json TEXT NOT NULL DEFAULT '',
		rebuild_preservation_json TEXT NOT NULL DEFAULT '',
		root_password TEXT NOT NULL DEFAULT '',
		workspace_password TEXT NOT NULL DEFAULT '',
		ssh_access_json TEXT NOT NULL DEFAULT '',
		identity_epoch INTEGER NOT NULL DEFAULT 0,
		fingerprint_seed TEXT NOT NULL DEFAULT '',
		last_egress_json TEXT NOT NULL DEFAULT '',
		last_error TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS custom_egresses (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL DEFAULT '',
		node_link TEXT NOT NULL DEFAULT '',
		proxy_config_json TEXT NOT NULL DEFAULT '',
		proxy_sanitized_json TEXT NOT NULL DEFAULT '',
		egress_label TEXT NOT NULL DEFAULT '',
		expires_at TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL DEFAULT ''
	)`,
	// 出口流量按天分桶，与 Code Sandbox 的 egresstraffic 一致：上行、下行分开记，
	// 同一个出口上的沙箱共用一条线路，所以按出口也能汇总。
	`CREATE TABLE IF NOT EXISTS egress_traffic_buckets (
		sandbox_id TEXT NOT NULL,
		egress_id TEXT NOT NULL DEFAULT '',
		bucket_day TEXT NOT NULL,
		up_bytes INTEGER NOT NULL DEFAULT 0,
		down_bytes INTEGER NOT NULL DEFAULT 0,
		updated_at TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (sandbox_id, egress_id, bucket_day)
	)`,
	// 会话组与会话归属：会话本身是沙箱里的文件，这里只记归类。
	`CREATE TABLE IF NOT EXISTS claude_session_groups (
		id TEXT PRIMARY KEY,
		sandbox_id TEXT NOT NULL,
		name TEXT NOT NULL DEFAULT '',
		color TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS claude_session_group_links (
		sandbox_id TEXT NOT NULL,
		session_id TEXT NOT NULL,
		group_id TEXT NOT NULL,
		updated_at TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (sandbox_id, session_id)
	)`,
	// 线路池：一个沙箱挂多条出口，按 position 排序。
	`CREATE TABLE IF NOT EXISTS sandbox_lines (
		sandbox_id TEXT NOT NULL,
		egress_id TEXT NOT NULL,
		position INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (sandbox_id, egress_id)
	)`,
}

// field binds a struct member to a table column of the same snake_case name.
type field struct {
	column string
	ptr    func(any) any
}

// sandboxFields lists every column of the sandboxes table with the Sandbox
// member it maps to, in schema order.
var sandboxFields = []field{
	{"id", func(v any) any { return &v.(*Sandbox).ID }},
	{"name", func(v any) any { return &v.(*Sandbox).Name }},
	{"status", func(v any) any { return &v.(*Sandbox).Status }},
	{"mode", func(v any) any { return &v.(*Sandbox).Mode }},
	{"claude_integration_mode", func(v any) any { return &v.(*Sandbox).ClaudeIntegrationMode }},
	{"runtime", func(v any) any { return &v.(*Sandbox).Runtime }},
	{"timezone", func(v any) any { return &v.(*Sandbox).Timezone }},
	{"locale", func(v any) any { return &v.(*Sandbox).Locale }},
	{"egress_label", func(v any) any { return &v.(*Sandbox).EgressLabel }},
	{"egress_source", func(v any) any { return &v.(*Sandbox).EgressSource }},
	{"managed_egress_id", func(v any) any { return &v.(*Sandbox).ManagedEgressID }},
	{"managed_config_revision", func(v any) any { return &v.(*Sandbox).ManagedConfigRevision }},
	{"custom_egress_id", func(v any) any { return &v.(*Sandbox).CustomEgressID }},
	{"bypass_mode", func(v any) any { return &v.(*Sandbox).BypassMode }},
	{"proxy_config_json", func(v any) any { return &v.(*Sandbox).ProxyConfigJSON }},
	{"proxy_sanitized_json", func(v any) any { return &v.(*Sandbox).ProxySanitizedJSON }},
	{"directory_maps_json", func(v any) any { return &v.(*Sandbox).DirectoryMapsJSON }},
	{"persistent_port_attachments_json", func(v any) any { return &v.(*Sandbox).PersistentPortAttachmentsJSON }},
	{"port_maps_json", func(v any) any { return &v.(*Sandbox).PortMapsJSON }},
	{"ssh_keys_json", func(v any) any { return &v.(*Sandbox).SSHKeysJSON }},
	{"ssh_configs_json", func(v any) any { return &v.(*Sandbox).SSHConfigsJSON }},
	{"git_identity_json", func(v any) any { return &v.(*Sandbox).GitIdentityJSON }},
	{"bypass_rules_json", func(v any) any { return &v.(*Sandbox).BypassRulesJSON }},
	{"telemetry_block_rules_json", func(v any) any { return &v.(*Sandbox).TelemetryBlockRulesJSON }},
	{"claude_config_json", func(v any) any { return &v.(*Sandbox).ClaudeConfigJSON }},
	{"browser_profile_json", func(v any) any { return &v.(*Sandbox).BrowserProfileJSON }},
	{"lima_resources_json", func(v any) any { return &v.(*Sandbox).LimaResourcesJSON }},
	{"rebuild_preservation_json", func(v any) any { return &v.(*Sandbox).RebuildPreservationJSON }},
	{"root_password", func(v any) any { return &v.(*Sandbox).RootPassword }},
	{"workspace_password", func(v any) any { return &v.(*Sandbox).WorkspacePassword }},
	{"ssh_access_json", func(v any) any { return &v.(*Sandbox).SSHAccessJSON }},
	{"identity_epoch", func(v any) any { return &v.(*Sandbox).IdentityEpoch }},
	{"fingerprint_seed", func(v any) any { return &v.(*Sandbox).FingerprintSeed }},
	{"last_egress_json", func(v any) any { return &v.(*Sandbox).LastEgressJSON }},
	{"last_error", func(v any) any { return &v.(*Sandbox).LastError }},
	{"created_at", func(v any) any { return &v.(*Sandbox).CreatedAt }},
	{"updated_at", func(v any) any { return &v.(*Sandbox).UpdatedAt }},
}

var egressFields = []field{
	{"id", func(v any) any { return &v.(*Egress).ID }},
	{"name", func(v any) any { return &v.(*Egress).Name }},
	{"node_link", func(v any) any { return &v.(*Egress).NodeLink }},
	{"proxy_config_json", func(v any) any { return &v.(*Egress).ProxyConfigJSON }},
	{"proxy_sanitized_json", func(v any) any { return &v.(*Egress).ProxySanitizedJSON }},
	{"egress_label", func(v any) any { return &v.(*Egress).EgressLabel }},
	{"expires_at", func(v any) any { return &v.(*Egress).ExpiresAt }},
	{"created_at", func(v any) any { return &v.(*Egress).CreatedAt }},
	{"updated_at", func(v any) any { return &v.(*Egress).UpdatedAt }},
}

// The optional key is created only when a subscription renames an existing
// node. Older databases and read-only clients need no migration or backfill.
const selectorBasePrefix = "egress_selector_base:"

var egressReadFields = append(egressFields, field{
	"COALESCE((SELECT value FROM settings WHERE key = '" + selectorBasePrefix + "' || custom_egresses.id), '')",
	func(v any) any { return &v.(*Egress).selectorBase },
})

func columns(fields []field) string {
	out := ""
	for i, f := range fields {
		if i > 0 {
			out += ", "
		}
		out += f.column
	}
	return out
}

func values(fields []field, row any) []any {
	out := make([]any, len(fields))
	for i, f := range fields {
		out[i] = f.ptr(row)
	}
	return out
}

func placeholders(n int) string {
	out := ""
	for i := 0; i < n; i++ {
		if i > 0 {
			out += ", "
		}
		out += "?"
	}
	return out
}

// insertRow writes one row bound through fields into table.
func (s *Store) insertRow(table string, fields []field, row any) error {
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	_, err := s.db.Exec(
		"INSERT INTO "+table+" ("+columns(fields)+") VALUES ("+placeholders(len(fields))+")",
		values(fields, row)...,
	)
	return err
}

// updateRow rewrites every column of the row with the given id.
func (s *Store) updateRow(table string, fields []field, row any, id string) error {
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	set := ""
	for i, f := range fields {
		if i > 0 {
			set += ", "
		}
		set += f.column + " = ?"
	}
	vals := append(values(fields, row), id)
	// A full-row background save must not undo a newer, transactional
	// Mac mode change. Legacy modes and the Windows store remain unchanged.
	if sb, ok := row.(*Sandbox); usesLima && ok && table == "sandboxes" && (sb.Mode == ModeSandbox || sb.Mode == ModeWebOnly) {
		res, err := s.db.Exec("UPDATE sandboxes SET "+set+" WHERE id = ? AND mode = ? AND lima_resources_json = ?",
			append(vals, sb.Mode, sb.LimaResourcesJSON)...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return fmt.Errorf("%w: 沙箱模式或资源设置已变化，请刷新后重试", ErrInvalid)
		}
		return nil
	}
	_, err := s.db.Exec("UPDATE "+table+" SET "+set+" WHERE id = ?", vals...)
	return err
}

func (s *Store) getRow(query string, fields []field, row any, id string) error {
	dest := values(fields, row)
	err := s.db.QueryRow(query, id).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// CreateSandbox records a new sandbox.
func (s *Store) CreateSandbox(sb *Sandbox) error {
	safe, e := s.saveLoginCopy(sb)
	if e != nil {
		return e
	}
	return s.insertRow("sandboxes", sandboxFields, safe)
}

// SaveSandbox rewrites a sandbox row.
func (s *Store) SaveSandbox(sb *Sandbox) error {
	sb.UpdatedAt = now()
	safe, e := s.saveLoginCopy(sb)
	if e != nil {
		return e
	}
	return s.updateRow("sandboxes", sandboxFields, safe, sb.ID)
}

// GetSandbox returns the sandbox with the id.
func (s *Store) GetSandbox(id string) (*Sandbox, error) {
	var sb Sandbox
	if err := s.getRow("SELECT "+columns(sandboxFields)+" FROM sandboxes WHERE id = ?", sandboxFields, &sb, id); err != nil {
		return nil, err
	}
	if err := transformLogins(&sb, false); err != nil {
		return nil, err
	}
	if err := s.loadGuestCredential(&sb); err != nil {
		return nil, err
	}
	return &sb, nil
}

// ListSandboxes returns every sandbox, newest first.
func (s *Store) ListSandboxes() ([]*Sandbox, error) {
	rows, err := s.db.Query("SELECT " + columns(sandboxFields) + " FROM sandboxes ORDER BY created_at DESC, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Sandbox
	for rows.Next() {
		var sb Sandbox
		if err := rows.Scan(values(sandboxFields, &sb)...); err != nil {
			return nil, err
		}
		out = append(out, &sb)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, box := range out {
		if err := transformLogins(box, false); err != nil {
			return nil, err
		}
		if err := s.loadGuestCredential(box); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DeleteSandbox removes the sandbox row.
func (s *Store) DeleteSandbox(id string) error {
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM sandboxes WHERE id = ?", id); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM settings WHERE key IN (?,?,?,?)", wslPlacementPrefix+id, resourceAdmissionPrefix+id, sandboxFeaturesPrefix+id, firstLimaPrefix+id); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateEgress records a new egress.
func (s *Store) CreateEgress(e *Egress) error {
	if e.selectorBase == "" {
		return s.insertRow("custom_egresses", egressFields, e)
	}
	// A staged copy used to validate a manual edit must render exactly the
	// same selector names as the original database.
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT INTO custom_egresses ("+columns(egressFields)+") VALUES ("+placeholders(len(egressFields))+")", values(egressFields, e)...); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO settings(key,value,updated_at) VALUES (?,?,?)", selectorBasePrefix+e.ID, e.selectorBase, now()); err != nil {
		return err
	}
	return tx.Commit()
}

// GetEgress returns the egress with the id.
func (s *Store) GetEgress(id string) (*Egress, error) {
	var e Egress
	if err := s.getRow("SELECT "+columns(egressReadFields)+" FROM custom_egresses WHERE id = ?", egressReadFields, &e, id); err != nil {
		return nil, err
	}
	return &e, nil
}

// ListEgresses returns every egress, newest first.
func (s *Store) ListEgresses() ([]*Egress, error) {
	rows, err := s.db.Query("SELECT " + columns(egressReadFields) + " FROM custom_egresses ORDER BY created_at DESC, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Egress
	for rows.Next() {
		var e Egress
		if err := rows.Scan(values(egressReadFields, &e)...); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// DeleteEgress removes the egress row.
func (s *Store) DeleteEgress(id string) error {
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM custom_egresses WHERE id = ?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM settings WHERE key = ?", selectorBasePrefix+id); err != nil {
		return err
	}
	return tx.Commit()
}

// Setting returns a settings value, or "" when unset.
func (s *Store) Setting(key string) (string, error) {
	var value string
	err := s.db.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// ErrLineRevisionConflict is returned when an expected line revision no
// longer matches the committed counter. A concurrent batch/recovery/user
// write won the race; the caller must not overwrite the winner.
var ErrLineRevisionConflict = errors.New("线路版本冲突：线路已被其他操作修改，拒绝用旧版本覆盖")

// isSQLiteBusyError recognizes the modernc SQLite lock/snapshot-busy errors
// that a lost cross-connection write race produces. Such a transaction is
// rolled back by the driver; mapping it to the CAS conflict lets callers
// retry/report deterministically instead of overwriting the winner.
func isSQLiteBusyError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "sqlITE_busy") ||
		strings.Contains(msg, "busy snapshot") ||
		strings.Contains(msg, "database table is locked")
}

func lineRevKey(sandboxID string) string  { return "line_rev:" + sandboxID }
func lineModeKey(sandboxID string) string { return "line_mode:" + sandboxID }
func lineMutationKey(sandboxID string) string {
	return "line_mutation:" + sandboxID
}

// LineStateCommit is the single-transaction CAS write for a sandbox line
// state. A nil ActiveEgressID/PoolOrder means "do not change that part".
// ExpectedRevision >= 0 enables the optimistic counter fence; -1 disables it
// for legacy callers that have no revision token. MutationID is persisted in
// the same transaction so batch/strong-delete mutations are traceable.
type LineStateCommit struct {
	SandboxID       string
	ActiveEgressID  *string
	EgressLabel     string
	ProxyConfigJSON string
	Mode            string
	// PoolOrder, when non-nil, replaces the exact membership and position
	// ordering of the line pool in the same transaction.
	PoolOrder        []string
	ExpectedRevision int
	MutationID       string
}

// CommitLineState atomically updates active/pool/mode/revision/mutation in
// one SQLite transaction. The sandboxes UPDATE only touches the egress
// columns (never a stale full-row overwrite) and checks the id RowsAffected.
// On a lost revision race the transaction is rolled back and
// ErrLineRevisionConflict is returned. It returns the resulting monotonic
// revision counter and whether any content changed.
func (s *Store) CommitLineState(c LineStateCommit) (int, bool, error) {
	if strings.TrimSpace(c.SandboxID) == "" {
		return 0, false, ErrInvalid
	}
	// F03: update write barrier applies to the CAS commit path as well.
	if err := s.beginStateWrite(); err != nil {
		return 0, false, err
	}
	defer s.endStateWrite()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()

	var curRev int
	if err := tx.QueryRow(`SELECT CAST(value AS INTEGER) FROM settings WHERE key = ?`,
		lineRevKey(c.SandboxID)).Scan(&curRev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	if c.ExpectedRevision >= 0 && curRev != c.ExpectedRevision {
		return curRev, false, ErrLineRevisionConflict
	}
	if c.ExpectedRevision >= 0 {
		// Atomic row-level CAS fence across independent Store/sqlite
		// connections: materialize the counter row and conditionally claim
		// the exact expected revision inside this write transaction. A lost
		// race makes RowsAffected=0 (or a snapshot-busy error), both mapped
		// to ErrLineRevisionConflict so the stale writer never overwrites.
		if _, err := tx.Exec(
			`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			 ON CONFLICT(key) DO NOTHING`,
			lineRevKey(c.SandboxID), strconv.Itoa(curRev), now()); err != nil {
			if isSQLiteBusyError(err) {
				return curRev, false, ErrLineRevisionConflict
			}
			return 0, false, err
		}
		guard, err := tx.Exec(
			`UPDATE settings SET updated_at = updated_at
			 WHERE key = ? AND CAST(value AS INTEGER) = ?`,
			lineRevKey(c.SandboxID), c.ExpectedRevision)
		if err != nil {
			if isSQLiteBusyError(err) {
				return curRev, false, ErrLineRevisionConflict
			}
			return 0, false, err
		}
		if n, _ := guard.RowsAffected(); n == 0 {
			return curRev, false, ErrLineRevisionConflict
		}
	}

	var oldActive, oldModeVal string
	_ = tx.QueryRow(`SELECT custom_egress_id FROM sandboxes WHERE id = ?`, c.SandboxID).Scan(&oldActive)
	_ = tx.QueryRow(`SELECT value FROM settings WHERE key = ?`, lineModeKey(c.SandboxID)).Scan(&oldModeVal)

	activeChanged := c.ActiveEgressID != nil && oldActive != *c.ActiveEgressID
	modeChanged := false
	if c.Mode == LineModeManual || c.Mode == LineModeAuto {
		if oldModeVal != c.Mode {
			modeChanged = true
		}
		if _, err := tx.Exec(
			"INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "+
				"ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
			lineModeKey(c.SandboxID), c.Mode, now()); err != nil {
			return 0, false, err
		}
	}

	poolChanged := false
	if c.PoolOrder != nil {
		rows, qerr := tx.Query(
			`SELECT egress_id, position FROM sandbox_lines WHERE sandbox_id = ? ORDER BY position, created_at`,
			c.SandboxID)
		if qerr != nil {
			return 0, false, qerr
		}
		type member struct {
			id  string
			pos int
		}
		var current []member
		for rows.Next() {
			var m member
			if err := rows.Scan(&m.id, &m.pos); err != nil {
				rows.Close()
				return 0, false, err
			}
			current = append(current, m)
		}
		rows.Close()
		if len(current) != len(c.PoolOrder) {
			poolChanged = true
		} else {
			for i, eid := range c.PoolOrder {
				if current[i].id != eid || current[i].pos != i {
					poolChanged = true
					break
				}
			}
		}
		if poolChanged {
			if _, err := tx.Exec(`DELETE FROM sandbox_lines WHERE sandbox_id = ?`, c.SandboxID); err != nil {
				return 0, false, err
			}
			for i, eid := range c.PoolOrder {
				if strings.TrimSpace(eid) == "" {
					continue
				}
				if _, err := tx.Exec(
					`INSERT INTO sandbox_lines (sandbox_id, egress_id, position, created_at)
					 VALUES (?, ?, ?, ?) ON CONFLICT(sandbox_id, egress_id) DO NOTHING`,
					c.SandboxID, eid, i, now()); err != nil {
					return 0, false, err
				}
			}
		}
	}

	if c.ActiveEgressID != nil {
		res, err := tx.Exec(
			`UPDATE sandboxes
			 SET custom_egress_id = ?, egress_label = ?, proxy_config_json = ?, updated_at = ?
			 WHERE id = ?`,
			*c.ActiveEgressID, c.EgressLabel, c.ProxyConfigJSON, now(), c.SandboxID)
		if err != nil {
			return 0, false, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return 0, false, ErrNotFound
		}
	}

	if strings.TrimSpace(c.MutationID) != "" {
		if _, err := tx.Exec(
			"INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "+
				"ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
			lineMutationKey(c.SandboxID), c.MutationID, now()); err != nil {
			return 0, false, err
		}
	}

	changed := activeChanged || modeChanged || poolChanged
	if changed {
		if err := bumpLineRevisionTx(tx, c.SandboxID); err != nil {
			return 0, false, err
		}
	}
	var newRev int
	if err := tx.QueryRow(`SELECT CAST(value AS INTEGER) FROM settings WHERE key = ?`,
		lineRevKey(c.SandboxID)).Scan(&newRev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return newRev, changed, nil
}

// CommitLineSelection saves only the egress selection columns and the line
// mode in one transaction. It is the legacy non-CAS wrapper; callers that have
// a revision token should use CommitLineState with ExpectedRevision.
func (s *Store) CommitLineSelection(sb *Sandbox, mode, oldMode string) error {
	active := sb.CustomEgressID
	_, _, err := s.CommitLineState(LineStateCommit{
		SandboxID:        sb.ID,
		ActiveEgressID:   &active,
		EgressLabel:      sb.EgressLabel,
		ProxyConfigJSON:  sb.ProxyConfigJSON,
		Mode:             mode,
		ExpectedRevision: -1,
	})
	if err == nil {
		sb.UpdatedAt = now()
	}
	return err
}

// SetSetting writes a settings value.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(
		"INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "+
			"ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
		key, value, time.Now().UTC().Format("2006-01-02T15:04:05Z"))
	return err
}

// DeleteSetting removes one settings row.
func (s *Store) DeleteSetting(key string) error {
	_, err := s.db.Exec("DELETE FROM settings WHERE key = ?", key)
	return err
}

// DeleteSettingsWithPrefix removes every settings row whose key starts with
// prefix. It is used when a sandbox (and its per-sandbox credentials and
// caches) is permanently deleted.
func (s *Store) DeleteSettingsWithPrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	_, err := s.db.Exec("DELETE FROM settings WHERE substr(key, 1, ?) = ?", len(prefix), prefix)
	return err
}

// SetSettingsAtomic writes several settings in one SQLite transaction. It is
// used for desired/effective/last-good commit boundaries where a crash between
// independent autocommit writes would otherwise leave an ambiguous state.
func (s *Store) SetSettingsAtomic(values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(
		"INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) " +
			"ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at")
	if err != nil {
		return err
	}
	defer stmt.Close()
	updatedAt := now()
	for key, value := range values {
		if _, err := stmt.Exec(key, value, updatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// lineRevisionCounter reads the monotonic per-sandbox line revision. It is
// incremented in the same transaction as every real membership/selection/mode
// mutation, so content-identical ABA changes still get a new revision.
func (s *Store) lineRevisionCounter(sandboxID string) int {
	var n int
	if err := s.db.QueryRow(
		`SELECT CAST(value AS INTEGER) FROM settings WHERE key = ?`,
		"line_rev:"+sandboxID).Scan(&n); err != nil {
		return 0
	}
	return n
}

// bumpLineRevisionTx increments the counter inside the caller's transaction.
func bumpLineRevisionTx(tx *sql.Tx, sandboxID string) error {
	_, err := tx.Exec(
		`INSERT INTO settings (key, value, updated_at) VALUES (?, '1', ?)
		 ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT), updated_at = excluded.updated_at`,
		"line_rev:"+sandboxID, now())
	return err
}

// SetLineMode writes the line mode and advances the revision only when the
// mode actually changes.
func (s *Store) SetLineMode(sandboxID, mode string) error {
	if mode != LineModeManual && mode != LineModeAuto {
		return fmt.Errorf("invalid line mode %q", mode)
	}
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old string
	_ = tx.QueryRow(`SELECT value FROM settings WHERE key = ?`, "line_mode:"+sandboxID).Scan(&old)
	if old != mode {
		if _, err := tx.Exec(
			`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			"line_mode:"+sandboxID, mode, now()); err != nil {
			return err
		}
		if err := bumpLineRevisionTx(tx, sandboxID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ErrSubscriptionRevisionConflict is returned when a subscription snapshot
// is committed against a revision that changed concurrently.
var ErrSubscriptionRevisionConflict = errors.New("订阅版本冲突：订阅已被其他刷新或修改更新，请重试")

// subEgressWrite is one egress row plus its subscription metadata to upsert
// inside the atomic refresh transaction.
type subEgressWrite struct {
	Egress *Egress
	Meta   EgressMeta
	before *Egress
}

// CommitSubscriptionRefresh applies a fully parsed subscription reconciliation
// in a single SQLite transaction: egress create/update, metadata attach,
// old-node detach and the revisioned subscription snapshot. A failure rolls
// every write back, so a partial detach or half-imported node set cannot remain.
//
// expectedRevision is the revision the caller read (0 for a brand-new
// subscription). isNew inserts the subscription row instead of CAS-updating.
// On success sub.Revision is incremented and its JSON is persisted.
func (s *Store) CommitSubscriptionRefresh(sub *Subscription, expectedRevision int, isNew bool, writes []subEgressWrite, detachIDs []string) error {
	return s.commitSubscriptionRefresh(sub, expectedRevision, isNew, writes, detachIDs, nil)
}

func (s *Store) commitSubscriptionRefresh(sub *Subscription, expectedRevision int, isNew bool, writes []subEgressWrite, detachIDs []string, receipt *subscriptionReceipt) error {
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	cols := columns(egressFields)
	ph := placeholders(len(egressFields))
	updateCols := ""
	for i, f := range egressFields {
		if i == 0 {
			continue // id is the conflict target
		}
		updateCols += ", " + f.column + " = excluded." + f.column
	}
	egStmt := `INSERT INTO custom_egresses (` + cols + `) VALUES (` + ph + `)
		ON CONFLICT(id) DO UPDATE SET ` + strings.TrimPrefix(updateCols, ", ")

	metaStmt := `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`

	for _, w := range writes {
		if w.Egress == nil {
			continue
		}
		if old := w.before; old != nil && old.Name != w.Egress.Name {
			// Store the pre-disambiguation name, never a pool-specific suffix.
			// Multiple subscriptions may affect a pool in a different order.
			var same bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM custom_egresses WHERE
				id=? AND created_at=? AND updated_at=? AND name=? AND node_link=? AND proxy_config_json=?)`,
				old.ID, old.CreatedAt, old.UpdatedAt, old.Name, old.NodeLink, old.ProxyConfigJSON).Scan(&same); err != nil {
				return err
			}
			if !same {
				return ErrSubscriptionRevisionConflict
			}
			base := firstNonEmpty(old.selectorBase, strings.TrimSpace(old.Name), old.ID)
			if _, err := tx.Exec(metaStmt, selectorBasePrefix+old.ID, base, now()); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE sandboxes SET egress_label=?, updated_at=? WHERE custom_egress_id=?",
				w.Egress.EgressLabel, now(), old.ID); err != nil {
				return err
			}
		}
		vals := values(egressFields, w.Egress)
		if _, err := tx.Exec(egStmt, vals...); err != nil {
			return fmt.Errorf("写入出口节点 %s 失败: %w", w.Egress.ID, err)
		}
		metaJSON, err := json.Marshal(w.Meta)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(metaStmt, egressMetaKey(w.Egress.ID), string(metaJSON), now()); err != nil {
			return fmt.Errorf("写入节点元数据 %s 失败: %w", w.Egress.ID, err)
		}
	}

	// Detach removed nodes only while they still belong to this subscription.
	for _, id := range detachIDs {
		var raw string
		err := tx.QueryRow(`SELECT value FROM settings WHERE key = ?`, egressMetaKey(id)).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("读取待 detach 节点 %s 元数据失败: %w", id, err)
		}
		var m EgressMeta
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			return fmt.Errorf("解析待 detach 节点 %s 元数据失败: %w", id, err)
		}
		if m.SubscriptionID != sub.ID {
			continue
		}
		m.SubscriptionID = ""
		metaJSON, _ := json.Marshal(m)
		if _, err := tx.Exec(metaStmt, egressMetaKey(id), string(metaJSON), now()); err != nil {
			return fmt.Errorf("detach 节点 %s 失败: %w", id, err)
		}
	}

	if receipt != nil {
		// The preceding writes hold SQLite's writer lock. Recheck the source
		// and lifetime here in case they changed during the fetch or lock wait.
		var raw string
		e := tx.QueryRow("SELECT value FROM settings WHERE key = ?", subscriptionKey+sub.ID).Scan(&raw)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		var current Subscription
		if e != nil || json.Unmarshal([]byte(raw), &current) != nil || receipt.source != subscriptionSource(&current) ||
			!s.subscriptionPreviews.current(sub.ID, *receipt) {
			return ErrSubscriptionRevisionStale
		}
	}
	sub.Revision = expectedRevision + 1
	sub.UpdatedAt = now()
	rawSub, err := json.Marshal(sub)
	if err != nil {
		return err
	}
	key := subscriptionKey + sub.ID
	if isNew {
		if _, err := tx.Exec(
			`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)`,
			key, string(rawSub), now()); err != nil {
			return fmt.Errorf("写入订阅记录失败: %w", err)
		}
	} else {
		res, err := tx.Exec(
			`UPDATE settings SET value = ?, updated_at = ?
			 WHERE key = ? AND COALESCE(json_extract(value, '$.revision'), 0) = ?`,
			string(rawSub), now(), key, expectedRevision)
		if err != nil {
			return fmt.Errorf("提交订阅快照失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrSubscriptionRevisionConflict
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.subscriptionPreviews.forget(sub.ID, expectedRevision)
	return nil
}

// SetSubscriptionErrorMarker conditionally updates only last_attempt and
// last_error on a subscription whose revision still equals
// expectedRevision. A concurrent successful refresh that bumped the revision
// makes RowsAffected=0 and the caller must not overwrite the winner's
// EgressIDs/LastSuccess. It returns whether the marker was written.
func (s *Store) SetSubscriptionErrorMarker(subID string, expectedRevision int, lastAttempt, lastError string) (bool, error) {
	if err := s.beginStateWrite(); err != nil {
		return false, err
	}
	defer s.endStateWrite()
	res, err := s.db.Exec(
		`UPDATE settings
		 SET value = json_set(value, '$.last_attempt', ?, '$.last_error', ?),
		     updated_at = ?
		 WHERE key = ?
		   AND COALESCE(json_extract(value, '$.revision'), 0) = ?`,
		lastAttempt, lastError, now(), subscriptionKey+subID, expectedRevision)
	if err != nil {
		return false, fmt.Errorf("写入订阅错误标记失败: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DetachSubscription clears SubscriptionID on every egress meta owned by the
// subscription and removes the subscription record in one transaction. It
// returns the number of detached nodes. A failure rolls the whole detach back
// and is surfaced to the caller instead of leaving a partial detach.
func (s *Store) DetachSubscription(subID string) (int64, error) {
	if err := s.beginStateWrite(); err != nil {
		return 0, err
	}
	defer s.endStateWrite()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(
		`UPDATE settings SET value = json_set(value, '$.subscription_id', ''), updated_at = ?
		 WHERE key LIKE ? AND json_extract(value, '$.subscription_id') = ?`,
		now(), egressMetaPrefix+"%", subID)
	if err != nil {
		return 0, fmt.Errorf("批量 detach 订阅 %s 节点失败: %w", subID, err)
	}
	n, _ := res.RowsAffected()
	if _, err := tx.Exec(`DELETE FROM settings WHERE key = ?`, subscriptionKey+subID); err != nil {
		return 0, fmt.Errorf("删除订阅记录失败: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.subscriptionPreviews.forget(subID, -1)
	return n, nil
}

// listSettings returns values whose key starts with prefix.
func (s *Store) listSettings(prefix string) ([]string, error) {
	rows, err := s.db.Query("SELECT value FROM settings WHERE key LIKE ? ESCAPE '\\' ORDER BY key", escapeLike(prefix)+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }
