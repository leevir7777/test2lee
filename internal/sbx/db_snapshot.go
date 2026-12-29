package sbx

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ExpectedDatabaseSchemaVersion is the only schema version this build can
// recognize. The baseline 0.2.28 schema is version 1; future additive
// migrations must increment this and record themselves in schema_migrations.
const ExpectedDatabaseSchemaVersion = 1

var requiredDatabaseColumns = map[string][]string{
	"sandboxes": {
		"id", "name", "status", "created_at", "updated_at",
	},
	"custom_egresses": {
		"id", "name", "node_link", "created_at", "updated_at",
	},
	"settings": {"key", "value", "updated_at"},
	"egress_traffic_buckets": {
		"sandbox_id", "egress_id", "bucket_day", "up_bytes", "down_bytes", "updated_at",
	},
	"claude_session_groups": {
		"id", "name", "created_at", "updated_at",
	},
	"claude_session_group_links": {
		"sandbox_id", "session_id", "group_id", "updated_at",
	},
	"sandbox_lines": {
		"sandbox_id", "egress_id", "position", "created_at",
	},
}

var requiredDatabaseTables = func() []string {
	out := make([]string, 0, len(requiredDatabaseColumns))
	for table := range requiredDatabaseColumns {
		out = append(out, table)
	}
	sort.Strings(out)
	return out
}()

// DBSnapshotMetadata is the external, atomic metadata record for a
// switch-time SQLite snapshot. It intentionally lives next to the snapshot,
// not inside the application release directory.
type DBSnapshotMetadata struct {
	SchemaVersion int    `json:"schema_version"`
	OperationID   string `json:"operation_id"`
	CreatedAt     string `json:"created_at"`
	SourceDBPath  string `json:"source_db_path"`
	SnapshotPath  string `json:"snapshot_path"`
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes"`
	SchemaDigest  string `json:"schema_digest"`
	QuickCheck    string `json:"quick_check"`
	WALExisted    bool   `json:"wal_existed,omitempty"`
	SHMExisted    bool   `json:"shm_existed,omitempty"`
	Restored      bool   `json:"restored,omitempty"`
	RestorePolicy string `json:"restore_policy,omitempty"`
}

type dbMoveEntry struct {
	Name        string `json:"name"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	SHA256      string `json:"sha256,omitempty"`
	SizeBytes   int64  `json:"size_bytes"`
	CompletedAt string `json:"completed_at,omitempty"`
}

type dbMoveJournal struct {
	OperationID string        `json:"operation_id"`
	StartedAt   string        `json:"started_at"`
	UpdatedAt   string        `json:"updated_at"`
	Entries     []dbMoveEntry `json:"entries"`
}

var maintenanceState sync.Map // *Service -> *dbMaintenance

type dbMaintenance struct {
	mu        sync.Mutex
	active    bool
	closed    bool
	reason    string
	startedAt time.Time
}

func maintenanceFor(s *Service) *dbMaintenance {
	if s == nil {
		return &dbMaintenance{}
	}
	if v, ok := maintenanceState.Load(s); ok {
		return v.(*dbMaintenance)
	}
	m := &dbMaintenance{}
	actual, _ := maintenanceState.LoadOrStore(s, m)
	return actual.(*dbMaintenance)
}

// UpdateMaintenanceActive reports whether the update switch has entered the
// database maintenance window. The UI and task-entry points can use this to
// reject new update-sensitive operations.
func (s *Service) UpdateMaintenanceActive() bool {
	m := maintenanceFor(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

func (s *Service) UpdateMaintenanceReason() string {
	m := maintenanceFor(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reason
}

// EnsureDatabaseSchema creates the migration ledger and records the baseline
// schema for databases opened by older builds. It is deliberately called by
// the ready protocol before reporting migration_ok; DatabaseReady itself is
// read-only for the migration version.
func (s *Service) EnsureDatabaseSchema() error {
	if s == nil || s.Store == nil || s.Store.db == nil {
		return errors.New("database is not open")
	}
	if _, err := s.Store.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL,
		checksum TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		return fmt.Errorf("create migration ledger: %w", err)
	}

	var version int
	if err := s.Store.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version == ExpectedDatabaseSchemaVersion {
		return ensureMigrationRecord(s.Store.db, ExpectedDatabaseSchemaVersion)
	}
	if version != 0 {
		return fmt.Errorf("unsupported schema version %d, expected %d", version, ExpectedDatabaseSchemaVersion)
	}
	if err := verifySchemaObjects(s.Store.db); err != nil {
		return fmt.Errorf("baseline schema is incomplete: %w", err)
	}
	tx, err := s.Store.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT OR IGNORE INTO schema_migrations(version, applied_at, checksum) VALUES(?, ?, ?)`,
		ExpectedDatabaseSchemaVersion, time.Now().UTC().Format(time.RFC3339Nano), "baseline-0.2.28"); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, ExpectedDatabaseSchemaVersion)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func ensureMigrationRecord(db *sql.DB, version int) error {
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version=?`, version).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		_, err := db.Exec(`INSERT INTO schema_migrations(version, applied_at, checksum) VALUES(?, ?, ?)`,
			version, time.Now().UTC().Format(time.RFC3339Nano), "baseline-0.2.28")
		return err
	}
	return nil
}

func verifySchemaObjects(db *sql.DB) error {
	for _, table := range requiredDatabaseTables {
		var exists int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&exists); err != nil {
			return fmt.Errorf("check table %s: %w", table, err)
		}
		if exists == 0 {
			return fmt.Errorf("missing table %s", table)
		}
		rows, err := db.Query(`PRAGMA table_info(` + quoteIdent(table) + `)`)
		if err != nil {
			return fmt.Errorf("inspect table %s: %w", table, err)
		}
		columns := map[string]bool{}
		for rows.Next() {
			var cid int
			var name, ctype string
			var notNull, pk int
			var dflt sql.NullString
			if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
				_ = rows.Close()
				return err
			}
			columns[strings.ToLower(name)] = true
		}
		_ = rows.Close()
		for _, column := range requiredDatabaseColumns[table] {
			if !columns[strings.ToLower(column)] {
				return fmt.Errorf("table %s missing column %s", table, column)
			}
		}

		indexRows, err := db.Query(`PRAGMA index_list(` + quoteIdent(table) + `)`)
		if err != nil {
			return fmt.Errorf("inspect indexes for %s: %w", table, err)
		}
		indexCount := 0
		for indexRows.Next() {
			var seq, unique, partial int
			var name, origin string
			if err := indexRows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
				_ = indexRows.Close()
				return err
			}
			if strings.TrimSpace(name) != "" {
				indexCount++
			}
		}
		_ = indexRows.Close()
		if indexCount == 0 {
			return fmt.Errorf("table %s has no primary-key/index entry", table)
		}
	}
	return nil
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// DatabaseFingerprint returns a stable digest of schema DDL and user_version.
func (s *Service) DatabaseFingerprint() (string, error) {
	if s == nil || s.Store == nil || s.Store.db == nil {
		return "", errors.New("database is not open")
	}
	var version int
	if err := s.Store.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return "", err
	}
	rows, err := s.Store.db.Query(`SELECT type, name, sql FROM sqlite_master WHERE type IN ('table','index','trigger','view') AND sql IS NOT NULL ORDER BY type, name`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	h := sha256.New()
	fmt.Fprintf(h, "version=%d\n", version)
	for rows.Next() {
		var typ, name, sql string
		if err := rows.Scan(&typ, &name, &sql); err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s:%s:%s\n", typ, name, sql)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// EnterUpdateMaintenance rejects new writes via query_only, waits for the
// single connection's active operation to finish, checkpoints WAL, and then
// closes the database. It is called immediately before the updater script
// takes over the files; the old process is still the only writer until close.
func (s *Service) EnterUpdateMaintenance(reason string) error {
	if s == nil || s.Store == nil || s.Store.db == nil {
		return errors.New("database is not open")
	}
	m := maintenanceFor(s)
	m.mu.Lock()
	if m.active {
		m.mu.Unlock()
		return nil
	}
	m.active = true
	m.reason = reason
	m.startedAt = time.Now()
	m.mu.Unlock()

	// F03: stop all in-process state writers and persist a cross-process
	// barrier marker so CLI/worker processes opening the same DB also reject
	// writes. The barrier is held until the candidate reports ready or the
	// switch is aborted and recovery completes.
	opID := strings.TrimPrefix(reason, "update-switch:")
	marker := &MaintenanceMarker{
		OperationID:     opID,
		StartedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:       time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339Nano),
		Reason:          reason,
		CandidateBypass: false,
	}
	if s.Store != nil {
		if err := s.Store.blockWrites(marker, 30*time.Second); err != nil {
			m.mu.Lock()
			m.active = false
			m.mu.Unlock()
			return err
		}
	}

	db := s.Store.db
	if _, err := db.Exec(`PRAGMA query_only=1`); err != nil {
		return fmt.Errorf("enter query-only maintenance: %w", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		stats := db.Stats()
		if stats.InUse == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("checkpoint before switch: %w", err)
	}
	// VACUUM INTO needs write permission on the destination file; the Go
	// write barrier and cross-process marker remain active.
	if _, err := db.Exec(`PRAGMA query_only=0`); err != nil {
		return fmt.Errorf("release query-only for snapshot: %w", err)
	}
	return nil
}

// CloseDatabaseForSwitch closes and clears the SQL handle after a successful
// maintenance checkpoint. Callers must only do this when the update script is
// about to replace files and the process is exiting.
func (s *Service) CloseDatabaseForSwitch() error {
	if s == nil || s.Store == nil || s.Store.db == nil {
		return nil
	}
	m := maintenanceFor(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	err := s.Store.db.Close()
	m.closed = true
	return err
}

// CreateSwitchDBSnapshot creates the unique switch-time VACUUM INTO snapshot,
// verifies its integrity/schema and writes external metadata atomically.
// It must be called after EnterUpdateMaintenance and before file moves.
func (s *Service) updateDBSnapshotDir(operationID string) string {
	return filepath.Join(s.Paths.Roaming, "update-snapshots", operationID)
}

// PrepareUpdateExitSnapshot is the old-process hook immediately before the
// database connection is closed and the update script is allowed to move
// files. It records the unique snapshot in the durable update journal.
func (s *Service) PrepareUpdateExitSnapshot() error {
	if s == nil {
		return nil
	}
	info := s.LoadUpdateInfo()
	opID := firstNonEmpty(info.ApplyOpID, info.RollbackOpID, info.OperationID)
	if opID == "" {
		return nil
	}
	op, err := s.loadUpdateOp(opID)
	if err != nil || op == nil {
		return nil
	}
	if op.Phase != "launching" && op.Phase != "waiting_exit" && op.Phase != "swapping" {
		// The process is exiting for another reason; do not create a
		// switch snapshot unless the update is actually in flight.
		return nil
	}
	// F03: a snapshot from a different operation (e.g. a previous rollback
	// attempt) must never be reused for the current switch. Reuse only when
	// the metadata names this exact operation and the snapshot still verifies.
	if taskErr := s.requireIdleTasks(""); taskErr != nil {
		return taskErr
	}
	if op.DBBackupPath != "" && fileExists(op.DBBackupPath) {
		if meta, merr := readDBSnapshotMetadata(op.DBSnapshotMetaPath); merr == nil &&
			meta != nil && meta.OperationID == opID {
			if _, _, _, _, verr := VerifyDBSnapshot(op.DBBackupPath); verr == nil {
				return nil
			}
		}
	}
	s.advanceUpdateJobPhase(opID, jobPhaseDrainingWriters, "")
	s.recordUpdateJobStep(opID, jobPhaseDrainingWriters, "drain-writers", "", "draining")
	meta, err := s.CreateSwitchDBSnapshot(opID)
	if err != nil {
		s.ClearUpdateMaintenance()
		_ = s.setUpdateOpPhase(op, "failed", "切换前数据库快照失败: "+err.Error())
		_ = s.writeSwitchBlocked(opID, err)
		s.advanceUpdateJobPhase(opID, jobPhaseFailed, err.Error())
		return err
	}
	s.advanceUpdateJobPhase(opID, jobPhaseSnapshotVerified, "")
	s.recordUpdateJobStep(opID, jobPhaseSnapshotVerified, "vacuum-into", meta.SnapshotPath, "verified")
	op.DBBackupPath = meta.SnapshotPath
	op.DBSnapshotMetaPath = filepath.Join(filepath.Dir(meta.SnapshotPath), "metadata.json")
	op.DBRestorePolicy = firstNonEmpty(info.DBRestorePolicy, "preserve_current")
	// F03: isolated candidate DB generation. The original state.db is not
	// moved or migrated before the candidate is healthy.
	gen, gerr := s.PrepareCandidateDatabase(opID, meta)
	if gerr != nil {
		s.ClearUpdateMaintenance()
		_ = s.setUpdateOpPhase(op, "failed", "候选数据库副本失败: "+gerr.Error())
		_ = s.writeSwitchBlocked(opID, gerr)
		s.advanceUpdateJobPhase(opID, jobPhaseFailed, gerr.Error())
		return gerr
	}
	op.CandidateDBPath = gen.CandidateDBPath
	op.DBGenerationID = gen.GenerationID
	if err := s.saveUpdateOp(op); err != nil {
		return err
	}
	info.DBBackupPath = meta.SnapshotPath
	info.DBSnapshotMetaPath = op.DBSnapshotMetaPath
	info.DBRestorePolicy = op.DBRestorePolicy
	info.CandidateDBPath = op.CandidateDBPath
	info.DBGenerationID = op.DBGenerationID
	s.saveUpdateInfo(info)
	return nil
}

// readDBSnapshotMetadata loads snapshot metadata if present.
func readDBSnapshotMetadata(path string) (*DBSnapshotMetadata, error) {
	if path == "" {
		return nil, errors.New("empty metadata path")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m DBSnapshotMetadata
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Service) switchBlockedPath(operationID string) string {
	return strings.TrimSuffix(s.updateOpPath(operationID), ".json") + ".switch-blocked.json"
}

func (s *Service) writeSwitchBlocked(operationID string, cause error) error {
	if operationID == "" || cause == nil {
		return nil
	}
	payload := map[string]any{
		"operation_id": operationID,
		"error":        cause.Error(),
		"created_at":   time.Now().UTC().Format(time.RFC3339Nano),
	}
	return writeJSONAtomic(s.switchBlockedPath(operationID), payload)
}

func (s *Service) CreateSwitchDBSnapshot(operationID string) (*DBSnapshotMetadata, error) {
	if s == nil || s.Store == nil || s.Store.db == nil {
		return nil, errors.New("database is not open")
	}
	opID := strings.TrimSpace(operationID)
	if opID == "" {
		return nil, errors.New("operation ID is required for DB snapshot")
	}
	if err := s.EnterUpdateMaintenance("update-switch:" + opID); err != nil {
		return nil, err
	}
	source := s.Paths.StateDB()
	dir := filepath.Join(s.Paths.Roaming, "update-snapshots", opID, time.Now().Format("20060102-150405.000"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	snapshotPath := filepath.Join(dir, "state.db")
	if err := os.Remove(snapshotPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if _, err := s.Store.db.Exec(`VACUUM INTO ?`, snapshotPath); err != nil {
		return nil, fmt.Errorf("VACUUM INTO snapshot: %w", err)
	}

	hash, size, err := hashFile(snapshotPath)
	if err != nil {
		return nil, err
	}
	verified, schemaVersion, digest, quick, err := VerifyDBSnapshot(snapshotPath)
	if err != nil {
		return nil, err
	}
	if !verified {
		return nil, errors.New("snapshot verification failed")
	}
	wal := source + "-wal"
	shm := source + "-shm"
	meta := &DBSnapshotMetadata{
		SchemaVersion: schemaVersion,
		OperationID:   opID,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		SourceDBPath:  source,
		SnapshotPath:  snapshotPath,
		SHA256:        hash,
		SizeBytes:     size,
		SchemaDigest:  digest,
		QuickCheck:    quick,
		WALExisted:    dbFileExists(wal),
		SHMExisted:    dbFileExists(shm),
	}
	metaPath := filepath.Join(dir, "metadata.json")
	if err := writeJSONAtomic(metaPath, meta); err != nil {
		return nil, err
	}
	return meta, nil
}

// VerifyDBSnapshot opens a snapshot read-only and validates quick_check,
// expected schema version, migration ledger and object shape.
func VerifyDBSnapshot(path string) (bool, int, string, string, error) {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return false, 0, "", "", err
	}
	defer db.Close()
	var quick string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&quick); err != nil {
		return false, 0, "", "", err
	}
	if !strings.EqualFold(strings.TrimSpace(quick), "ok") {
		return false, 0, "", quick, fmt.Errorf("quick_check=%s", quick)
	}
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return false, 0, "", quick, err
	}
	if version != ExpectedDatabaseSchemaVersion {
		return false, version, "", quick, fmt.Errorf("snapshot schema %d != %d", version, ExpectedDatabaseSchemaVersion)
	}
	if err := verifySchemaObjects(db); err != nil {
		return false, version, "", quick, err
	}
	var migrations int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version=?`, ExpectedDatabaseSchemaVersion).Scan(&migrations); err != nil {
		return false, version, "", quick, err
	}
	if migrations == 0 {
		return false, version, "", quick, errors.New("snapshot missing migration record")
	}
	h := sha256.New()
	rows, err := db.Query(`SELECT type,name,sql FROM sqlite_master WHERE type IN ('table','index','trigger','view') AND sql IS NOT NULL ORDER BY type,name`)
	if err != nil {
		return false, version, "", quick, err
	}
	defer rows.Close()
	fmt.Fprintf(h, "version=%d\n", version)
	for rows.Next() {
		var typ, name, sqlText string
		if err := rows.Scan(&typ, &name, &sqlText); err != nil {
			return false, version, "", quick, err
		}
		fmt.Fprintf(h, "%s:%s:%s\n", typ, name, sqlText)
	}
	return true, version, hex.EncodeToString(h.Sum(nil)), quick, nil
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func dbFileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// MoveStateDBFilesWithJournal moves state.db and optional WAL/SHM files into
// a switch staging directory, recording each completed move. A failure
// reverses already completed moves in reverse order. The journal is written
// atomically after every entry.
func MoveStateDBFilesWithJournal(dbPath, stagingDir, operationID string) (*dbMoveJournal, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("db path is empty")
	}
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, err
	}
	journalPath := filepath.Join(stagingDir, "db-move-journal.json")
	j := &dbMoveJournal{OperationID: operationID, StartedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if err := writeJSONAtomic(journalPath, j); err != nil {
		return nil, err
	}
	names := []string{"state.db", "state.db-wal", "state.db-shm"}
	for _, name := range names {
		source := filepath.Join(filepath.Dir(dbPath), name)
		if !fileExists(source) {
			continue
		}
		dest := filepath.Join(stagingDir, name)
		hash, size, err := hashFile(source)
		if err != nil {
			_ = reverseDBMoves(j, journalPath)
			return j, err
		}
		if err := os.Rename(source, dest); err != nil {
			_ = reverseDBMoves(j, journalPath)
			return j, err
		}
		j.Entries = append(j.Entries, dbMoveEntry{
			Name: name, Source: source, Destination: dest, SHA256: hash, SizeBytes: size,
			CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
		j.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		if err := writeJSONAtomic(journalPath, j); err != nil {
			_ = reverseDBMoves(j, journalPath)
			return j, err
		}
	}
	return j, nil
}

func reverseDBMoves(j *dbMoveJournal, journalPath string) error {
	for i := len(j.Entries) - 1; i >= 0; i-- {
		e := j.Entries[i]
		if err := os.Rename(e.Destination, e.Source); err != nil {
			return fmt.Errorf("reverse move %s: %w", e.Name, err)
		}
		j.Entries = j.Entries[:i]
		_ = writeJSONAtomic(journalPath, j)
	}
	return nil
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp-" + randomHex(6)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := publishJSONFile(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

const activeGenerationSetting = "update.active_generation_id"

// After normal business writes the live file cannot have its snapshot hash.
// Explicit offline repair must validate both this generation and the backup,
// without opening a new writable Store or accepting a schema match alone.
func (s *Service) verifiedRecoverySnapshot(gen *DeploymentGeneration, sum string, size int64) bool {
	if s.Store != nil || gen == nil || gen.Phase != "committed" || gen.SchemaDigest == "" || dbEnvOverride() != "" {
		return false
	}
	rec := s.StateDBRecoveryInfo()
	if rec == nil || rec.BackupDir == "" || !safeSessionID(gen.GenerationID) || !strings.HasPrefix(gen.GenerationID, "gen-") {
		return false
	}
	rel := filepath.Join(dbGenerationsDir, gen.GenerationID, candidateDBSubdir, "state.db")
	if !sameFilePath(gen.CandidateDBPath, filepath.Join(s.Paths.Roaming, rel)) {
		return false
	}
	for _, file := range []string{filepath.Join(rec.BackupDir, rel), gen.CandidateDBPath} {
		actual, n, e := hashFile(file)
		if e != nil || n != size || actual != sum {
			return false
		}
		ok, ver, digest, _, e := VerifyDBSnapshot(file)
		if e != nil || !ok || ver != gen.SchemaVersion || !strings.EqualFold(digest, gen.SchemaDigest) {
			return false
		}
		db, e := sql.Open("sqlite", "file:"+filepath.ToSlash(file)+"?mode=ro")
		if e != nil {
			return false
		}
		var id string
		e = db.QueryRow("SELECT value FROM settings WHERE key=?", activeGenerationSetting).Scan(&id)
		_ = db.Close()
		if e != nil || id != gen.GenerationID {
			return false
		}
	}
	return true
}
