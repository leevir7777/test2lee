package sbx

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

// F02: durable update transaction control plane.
//
// The control database lives next to state.db but is independent of it:
// business DB rollback, migration failure or state.db replacement must never
// erase release discovery, job history, steps/events or the accepted release
// sequence. All job state transitions use a SQLite transaction with
// revision + owner + lease_epoch predicates; RowsAffected==0 is a CAS conflict.
//
// The OS named mutex (update_os_mutex_*.go) is the cross-process install
// serialization primitive; the file lock and process identity remain for the
// legacy PowerShell handoff. Neither PID nor an in-process mutex is sufficient.

const (
	updateControlDBName = "update-control.db"

	jobPhaseQueued           = "queued"
	jobPhaseDownloading      = "downloading"
	jobPhaseVerified         = "verified"
	jobPhasePrepared         = "prepared"
	jobPhaseDrainingWriters  = "draining_writers"
	jobPhaseSnapshotVerified = "snapshot_verified"
	jobPhaseCandidateReady   = "candidate_ready"
	jobPhaseCommitting       = "committing"
	jobPhaseCommitted        = "committed"
	jobPhaseRecovering       = "recovering"
	jobPhaseRecovered        = "recovered"
	jobPhaseDegraded         = "degraded"
	jobPhaseFailed           = "failed"
)

// ErrUpdateCASConflict means a job transition lost the revision/owner/epoch
// compare-and-swap. The caller must reload and stop mutating external state.
var ErrUpdateCASConflict = errors.New("更新作业 CAS 冲突：revision/owner/lease_epoch 不匹配")

// ErrUpdateJobNotFound is returned when a job id does not exist.
var ErrUpdateJobNotFound = errors.New("更新作业不存在")

// UpdateJobRecord is one immutable release-locked update/rollback transaction.
type UpdateJobRecord struct {
	ID              string `json:"job_id"`
	IdempotencyKey  string `json:"idempotency_key,omitempty"`
	Kind            string `json:"kind"` // download | apply | rollback
	SourceVersion   string `json:"source_version,omitempty"`
	SourceCommit    string `json:"source_commit,omitempty"`
	TargetVersion   string `json:"target_version,omitempty"`
	TargetCommit    string `json:"target_commit,omitempty"`
	ReleaseID       string `json:"release_id,omitempty"`
	KeyID           string `json:"key_id,omitempty"`
	ReleaseSeq      int64  `json:"release_seq,omitempty"`
	ZIPURL          string `json:"zip_url,omitempty"`
	ZIPSHA256       string `json:"zip_sha256,omitempty"`
	ZIPSize         int64  `json:"zip_size,omitempty"`
	ManifestSHA256  string `json:"manifest_sha256,omitempty"`
	CandidatePath   string `json:"candidate_path,omitempty"`
	ScriptPath      string `json:"script_path,omitempty"`
	BackupPath      string `json:"backup_path,omitempty"`
	DBSnapshotPath  string `json:"db_snapshot_path,omitempty"`
	DBSnapshotMeta  string `json:"db_snapshot_meta,omitempty"`
	SourceAppID     string `json:"source_app_id,omitempty"`
	SourceDBID      string `json:"source_db_id,omitempty"`
	CandidateAppID  string `json:"candidate_app_id,omitempty"`
	CandidateDBID   string `json:"candidate_db_id,omitempty"`
	CandidateDBPath string `json:"candidate_db_path,omitempty"`
	DBGenerationID  string `json:"db_generation_id,omitempty"`
	OwnerIdentity   string `json:"owner_identity,omitempty"`
	OwnerPID        int    `json:"owner_pid,omitempty"`
	OwnerCreatedAt  int64  `json:"owner_created_at,omitempty"`
	LeaseEpoch      int64  `json:"lease_epoch,omitempty"`
	LeaseUntil      string `json:"lease_until,omitempty"`
	Phase           string `json:"phase"`
	Revision        int64  `json:"revision"`
	Error           string `json:"error,omitempty"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

// UpdateJobStep is a durable intent/receipt pair. Intent is persisted before
// an external side effect; result is persisted after the real effect is
// observed.
type UpdateJobStep struct {
	ID        int64  `json:"id"`
	JobID     string `json:"job_id"`
	Seq       int    `json:"seq"`
	Phase     string `json:"phase"`
	Intent    string `json:"intent_json,omitempty"`
	Result    string `json:"result_json,omitempty"`
	State     string `json:"state"` // intent | done | failed
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// UpdateJobEvent is an append-only operational event.
type UpdateJobEvent struct {
	ID        int64  `json:"id"`
	JobID     string `json:"job_id"`
	Seq       int    `json:"seq"`
	Level     string `json:"level"`
	Message   string `json:"message"`
	CreatedAt string `json:"created_at"`
}

// ReleaseCacheRecord is discovery-only state. It never owns an active job's
// downloaded candidate, hash, script path or phase.
type ReleaseCacheRecord struct {
	Channel        string `json:"channel"`
	ReleaseID      string `json:"release_id"`
	Version        string `json:"version"`
	GitCommit      string `json:"git_commit,omitempty"`
	ZIPURL         string `json:"zip_url,omitempty"`
	ZIPSHA256      string `json:"zip_sha256,omitempty"`
	ZIPSize        int64  `json:"zip_size,omitempty"`
	ManifestSHA256 string `json:"manifest_sha256,omitempty"`
	KeyID          string `json:"key_id,omitempty"`
	ReleaseSeq     int64  `json:"release_seq,omitempty"`
	EnvelopeJSON   string `json:"envelope_json,omitempty"`
	SignatureHex   string `json:"signature_hex,omitempty"`
	LegacyFeed     bool   `json:"legacy_feed,omitempty"`
	CheckedAt      string `json:"checked_at"`
}

// UpdateControlDB is the SQLite handle for update transactions.
type UpdateControlDB struct {
	db   *sql.DB
	path string
}

var updateCtlCache sync.Map // *Service -> *UpdateControlDB

// UpdateControl opens (or returns the cached) independent update control DB.
func (s *Service) UpdateControl() (*UpdateControlDB, error) {
	if s == nil {
		return nil, errors.New("service is nil")
	}
	if v, ok := updateCtlCache.Load(s); ok {
		return v.(*UpdateControlDB), nil
	}
	path := s.Paths.UpdateControlDB()
	c, err := OpenUpdateControlDB(path)
	if err != nil {
		return nil, err
	}
	actual, loaded := updateCtlCache.LoadOrStore(s, c)
	if loaded {
		_ = c.Close()
		return actual.(*UpdateControlDB), nil
	}
	return c, nil
}

// OpenUpdateControlDB creates the schema and opens the control database.
func OpenUpdateControlDB(path string) (*UpdateControlDB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	c := &UpdateControlDB{db: db, path: path}
	if err := c.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return c, nil
}

// Close releases the control DB.
func (c *UpdateControlDB) Close() error {
	if c == nil || c.db == nil {
		return nil
	}
	return c.db.Close()
}

func (c *UpdateControlDB) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS update_meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS release_cache (
			channel TEXT NOT NULL,
			release_id TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			git_commit TEXT NOT NULL DEFAULT '',
			zip_url TEXT NOT NULL DEFAULT '',
			zip_sha256 TEXT NOT NULL DEFAULT '',
			zip_size INTEGER NOT NULL DEFAULT 0,
			manifest_sha256 TEXT NOT NULL DEFAULT '',
			key_id TEXT NOT NULL DEFAULT '',
			release_seq INTEGER NOT NULL DEFAULT 0,
			envelope_json TEXT NOT NULL DEFAULT '',
			signature_hex TEXT NOT NULL DEFAULT '',
			legacy_feed INTEGER NOT NULL DEFAULT 0,
			checked_at TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (channel, release_id)
		)`,
		`CREATE TABLE IF NOT EXISTS app_update_jobs (
			job_id TEXT PRIMARY KEY,
			idempotency_key TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'apply',
			source_version TEXT NOT NULL DEFAULT '',
			source_commit TEXT NOT NULL DEFAULT '',
			target_version TEXT NOT NULL DEFAULT '',
			target_commit TEXT NOT NULL DEFAULT '',
			release_id TEXT NOT NULL DEFAULT '',
			key_id TEXT NOT NULL DEFAULT '',
			release_seq INTEGER NOT NULL DEFAULT 0,
			zip_url TEXT NOT NULL DEFAULT '',
			zip_sha256 TEXT NOT NULL DEFAULT '',
			zip_size INTEGER NOT NULL DEFAULT 0,
			manifest_sha256 TEXT NOT NULL DEFAULT '',
			candidate_path TEXT NOT NULL DEFAULT '',
			script_path TEXT NOT NULL DEFAULT '',
			backup_path TEXT NOT NULL DEFAULT '',
			db_snapshot_path TEXT NOT NULL DEFAULT '',
			db_snapshot_meta TEXT NOT NULL DEFAULT '',
			source_app_id TEXT NOT NULL DEFAULT '',
			source_db_id TEXT NOT NULL DEFAULT '',
			candidate_app_id TEXT NOT NULL DEFAULT '',
			candidate_db_id TEXT NOT NULL DEFAULT '',
			candidate_db_path TEXT NOT NULL DEFAULT '',
			db_generation_id TEXT NOT NULL DEFAULT '',
			owner_identity TEXT NOT NULL DEFAULT '',
			owner_pid INTEGER NOT NULL DEFAULT 0,
			owner_created_at INTEGER NOT NULL DEFAULT 0,
			lease_epoch INTEGER NOT NULL DEFAULT 0,
			lease_until TEXT NOT NULL DEFAULT '',
			phase TEXT NOT NULL DEFAULT 'queued',
			revision INTEGER NOT NULL DEFAULT 0,
			error TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_update_jobs_idem ON app_update_jobs(idempotency_key) WHERE idempotency_key <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_update_jobs_phase ON app_update_jobs(phase)`,
		`CREATE TABLE IF NOT EXISTS app_update_steps (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			job_id TEXT NOT NULL,
			seq INTEGER NOT NULL,
			phase TEXT NOT NULL DEFAULT '',
			intent_json TEXT NOT NULL DEFAULT '',
			result_json TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'intent',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(job_id, seq)
		)`,
		`CREATE TABLE IF NOT EXISTS app_update_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			job_id TEXT NOT NULL,
			seq INTEGER NOT NULL,
			level TEXT NOT NULL DEFAULT 'info',
			message TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_update_events_job ON app_update_events(job_id, id)`,
		// F03: logical app/db generations and the single active deployment
		// pointer. The pair (app_id, db_id, revision) is the commit target.
		`CREATE TABLE IF NOT EXISTS deployment_generations (
			generation_id TEXT PRIMARY KEY,
			job_id TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			db_id TEXT NOT NULL DEFAULT '',
			app_path TEXT NOT NULL DEFAULT '',
			db_path TEXT NOT NULL DEFAULT '',
			snapshot_path TEXT NOT NULL DEFAULT '',
			candidate_db_path TEXT NOT NULL DEFAULT '',
			schema_version INTEGER NOT NULL DEFAULT 0,
			db_sha256 TEXT NOT NULL DEFAULT '',
			db_size INTEGER NOT NULL DEFAULT 0,
			schema_digest TEXT NOT NULL DEFAULT '',
			quick_check TEXT NOT NULL DEFAULT '',
			phase TEXT NOT NULL DEFAULT 'prepared',
			created_at TEXT NOT NULL,
			committed_at TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_deploy_gen_job ON deployment_generations(job_id)`,
		`CREATE TABLE IF NOT EXISTS active_deployment (
			id INTEGER PRIMARY KEY CHECK(id=1),
			app_id TEXT NOT NULL DEFAULT '',
			db_id TEXT NOT NULL DEFAULT '',
			generation_id TEXT NOT NULL DEFAULT '',
			revision INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		)`,
	}
	for _, stmt := range stmts {
		if _, err := c.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate update control db: %w", err)
		}
	}
	// Idempotent column additions for databases created by an earlier v0.2.30
	// development build. Duplicate-column errors are ignored.
	for _, alter := range []string{
		`ALTER TABLE app_update_jobs ADD COLUMN candidate_db_path TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE app_update_jobs ADD COLUMN db_generation_id TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := c.db.Exec(alter); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("migrate update control db column: %w", err)
		}
	}
	if err := ensureGenerationSchema(c.db); err != nil {
		return fmt.Errorf("migrate deployment generations: %w", err)
	}
	// A01: durable authenticated commit decisions (single source of truth).
	if err := ensureCommitDecisionSchema(c.db); err != nil {
		return fmt.Errorf("migrate commit decisions: %w", err)
	}
	// A03: per-job immutable release identity binding.
	if err := ensureJobIdentitySchema(c.db); err != nil {
		return fmt.Errorf("migrate job release identities: %w", err)
	}
	return nil
}

// GetMeta reads a string meta value. Empty string means absent.
func (c *UpdateControlDB) GetMeta(key string) (string, error) {
	var v string
	err := c.db.QueryRow(`SELECT value FROM update_meta WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetMeta upserts a meta value.
func (c *UpdateControlDB) SetMeta(key, value string) error {
	_, err := c.db.Exec(`INSERT INTO update_meta(key,value,updated_at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, now())
	return err
}

// AcceptedReleaseSeq returns the highest persisted sequence for a channel.
func (c *UpdateControlDB) AcceptedReleaseSeq(channel string) (int64, error) {
	v, err := c.GetMeta("accepted_release_seq:" + channel)
	if err != nil {
		return 0, err
	}
	var n int64
	if v != "" {
		_, err = fmt.Sscanf(v, "%d", &n)
		if err != nil {
			return 0, err
		}
	}
	return n, nil
}

// SetAcceptedReleaseSeq persists the accepted sequence (monotonic).
func (c *UpdateControlDB) SetAcceptedReleaseSeq(channel string, seq int64) error {
	return c.SetMeta("accepted_release_seq:"+channel, fmt.Sprintf("%d", seq))
}

// UpsertReleaseCache stores discovery metadata. It never touches app_update_jobs.
func (c *UpdateControlDB) UpsertReleaseCache(r *ReleaseCacheRecord) error {
	if r == nil || r.Channel == "" || r.ReleaseID == "" {
		return errors.New("release cache record requires channel and release_id")
	}
	if r.CheckedAt == "" {
		r.CheckedAt = now()
	}
	_, err := c.db.Exec(`INSERT INTO release_cache(channel,release_id,version,git_commit,zip_url,zip_sha256,zip_size,
		manifest_sha256,key_id,release_seq,envelope_json,signature_hex,legacy_feed,checked_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(channel,release_id) DO UPDATE SET
		version=excluded.version, git_commit=excluded.git_commit, zip_url=excluded.zip_url,
		zip_sha256=excluded.zip_sha256, zip_size=excluded.zip_size,
		manifest_sha256=excluded.manifest_sha256, key_id=excluded.key_id, release_seq=excluded.release_seq,
		envelope_json=excluded.envelope_json, signature_hex=excluded.signature_hex,
		legacy_feed=excluded.legacy_feed, checked_at=excluded.checked_at`,
		r.Channel, r.ReleaseID, r.Version, r.GitCommit, r.ZIPURL, r.ZIPSHA256, r.ZIPSize,
		r.ManifestSHA256, r.KeyID, r.ReleaseSeq, r.EnvelopeJSON, r.SignatureHex, boolToInt(r.LegacyFeed), r.CheckedAt)
	return err
}

// LatestReleaseCache returns the newest discovered release for a channel.
func (c *UpdateControlDB) LatestReleaseCache(channel string) (*ReleaseCacheRecord, error) {
	var r ReleaseCacheRecord
	err := c.db.QueryRow(`SELECT channel,release_id,version,git_commit,zip_url,zip_sha256,zip_size,
		manifest_sha256,key_id,release_seq,envelope_json,signature_hex,legacy_feed,checked_at
		FROM release_cache WHERE channel=? ORDER BY release_seq DESC, checked_at DESC LIMIT 1`, channel).
		Scan(&r.Channel, &r.ReleaseID, &r.Version, &r.GitCommit, &r.ZIPURL, &r.ZIPSHA256, &r.ZIPSize,
			&r.ManifestSHA256, &r.KeyID, &r.ReleaseSeq, &r.EnvelopeJSON, &r.SignatureHex, &r.LegacyFeed, &r.CheckedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// CreateOrGetJob inserts a job if the idempotency key is new, otherwise returns
// the existing record without mutating immutable release fields. A stable
// job ID is generated when empty and returned.
func (c *UpdateControlDB) CreateOrGetJob(j *UpdateJobRecord) (*UpdateJobRecord, bool, error) {
	if j == nil {
		return nil, false, errors.New("job record is required")
	}
	if j.ID == "" {
		j.ID = nowCompact() + "-" + randomHex(6)
	}
	if j.Phase == "" {
		j.Phase = jobPhaseQueued
	}
	ts := now()
	j.CreatedAt, j.UpdatedAt = ts, ts
	if j.OwnerIdentity == "" {
		j.OwnerIdentity = currentOwnerIdentity()
	}
	if j.OwnerPID == 0 {
		j.OwnerPID = os.Getpid()
	}
	if j.OwnerCreatedAt == 0 {
		j.OwnerCreatedAt = processCreationUnix(j.OwnerPID)
	}
	if j.LeaseEpoch == 0 {
		j.LeaseEpoch = 1
	}
	_, err := c.db.Exec(`INSERT INTO app_update_jobs(
		job_id,idempotency_key,kind,source_version,source_commit,target_version,target_commit,
		release_id,key_id,release_seq,zip_url,zip_sha256,zip_size,manifest_sha256,
		candidate_path,script_path,backup_path,db_snapshot_path,db_snapshot_meta,
		source_app_id,source_db_id,candidate_app_id,candidate_db_id,candidate_db_path,db_generation_id,
		owner_identity,owner_pid,owner_created_at,lease_epoch,lease_until,phase,revision,error,created_at,updated_at)
		VALUES(`+strings.TrimSuffix(strings.Repeat("?,", 35), ",")+`)`,
		j.ID, j.IdempotencyKey, j.Kind, j.SourceVersion, j.SourceCommit, j.TargetVersion, j.TargetCommit,
		j.ReleaseID, j.KeyID, j.ReleaseSeq, j.ZIPURL, j.ZIPSHA256, j.ZIPSize, j.ManifestSHA256,
		j.CandidatePath, j.ScriptPath, j.BackupPath, j.DBSnapshotPath, j.DBSnapshotMeta,
		j.SourceAppID, j.SourceDBID, j.CandidateAppID, j.CandidateDBID, j.CandidateDBPath, j.DBGenerationID,
		j.OwnerIdentity, j.OwnerPID, j.OwnerCreatedAt, j.LeaseEpoch, j.LeaseUntil,
		j.Phase, j.Revision, j.Error, j.CreatedAt, j.UpdatedAt)
	if err == nil {
		return j, true, nil
	}
	// Unique idempotency conflict: return the existing job, never a second
	// script/state machine for the same logical request.
	if j.IdempotencyKey != "" && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		existing, getErr := c.GetJobByIdempotency(j.IdempotencyKey)
		if getErr != nil {
			return nil, false, getErr
		}
		if existing != nil {
			return existing, false, nil
		}
	}
	return nil, false, err
}

// GetJob loads a job by id.
func (c *UpdateControlDB) GetJob(jobID string) (*UpdateJobRecord, error) {
	return scanJob(c.db.QueryRow(`SELECT job_id,idempotency_key,kind,source_version,source_commit,target_version,target_commit,
		release_id,key_id,release_seq,zip_url,zip_sha256,zip_size,manifest_sha256,
		candidate_path,script_path,backup_path,db_snapshot_path,db_snapshot_meta,
		source_app_id,source_db_id,candidate_app_id,candidate_db_id,candidate_db_path,db_generation_id,
		owner_identity,owner_pid,owner_created_at,lease_epoch,lease_until,phase,revision,error,created_at,updated_at
		FROM app_update_jobs WHERE job_id=?`, jobID))
}

// GetJobByIdempotency loads a job by idempotency key.
func (c *UpdateControlDB) GetJobByIdempotency(key string) (*UpdateJobRecord, error) {
	if key == "" {
		return nil, nil
	}
	return scanJob(c.db.QueryRow(`SELECT job_id,idempotency_key,kind,source_version,source_commit,target_version,target_commit,
		release_id,key_id,release_seq,zip_url,zip_sha256,zip_size,manifest_sha256,
		candidate_path,script_path,backup_path,db_snapshot_path,db_snapshot_meta,
		source_app_id,source_db_id,candidate_app_id,candidate_db_id,candidate_db_path,db_generation_id,
		owner_identity,owner_pid,owner_created_at,lease_epoch,lease_until,phase,revision,error,created_at,updated_at
		FROM app_update_jobs WHERE idempotency_key=?`, key))
}

func scanJob(row *sql.Row) (*UpdateJobRecord, error) {
	var j UpdateJobRecord
	err := row.Scan(&j.ID, &j.IdempotencyKey, &j.Kind, &j.SourceVersion, &j.SourceCommit, &j.TargetVersion, &j.TargetCommit,
		&j.ReleaseID, &j.KeyID, &j.ReleaseSeq, &j.ZIPURL, &j.ZIPSHA256, &j.ZIPSize, &j.ManifestSHA256,
		&j.CandidatePath, &j.ScriptPath, &j.BackupPath, &j.DBSnapshotPath, &j.DBSnapshotMeta,
		&j.SourceAppID, &j.SourceDBID, &j.CandidateAppID, &j.CandidateDBID, &j.CandidateDBPath, &j.DBGenerationID,
		&j.OwnerIdentity, &j.OwnerPID, &j.OwnerCreatedAt, &j.LeaseEpoch, &j.LeaseUntil,
		&j.Phase, &j.Revision, &j.Error, &j.CreatedAt, &j.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUpdateJobNotFound
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// activePhases are the phases in which an install owns the switch and a
// second request must not start another script.
var activeJobPhases = map[string]bool{
	jobPhaseDownloading: true, jobPhaseVerified: true, jobPhasePrepared: true,
	jobPhaseDrainingWriters: true, jobPhaseSnapshotVerified: true,
	jobPhaseCandidateReady: true, jobPhaseCommitting: true,
	"launching": true, "waiting_exit": true, "swapping": true, "ready_check": true,
}

// IsActive reports whether the job is in a non-terminal switch phase.
func (j *UpdateJobRecord) IsActive() bool {
	return j != nil && activeJobPhases[j.Phase] && !terminalUpdateJob(j)
}

// CanTransition validates the explicit phase state machine. Terminal states
// cannot move; recovery phases are allowed from failure.
func CanTransition(from, to string) bool {
	if from == to {
		return true
	}
	allowed := map[string]map[string]bool{
		jobPhaseQueued:           {jobPhaseDownloading: true, jobPhaseFailed: true},
		jobPhaseDownloading:      {jobPhaseVerified: true, jobPhaseFailed: true},
		jobPhaseVerified:         {jobPhasePrepared: true, jobPhaseFailed: true},
		jobPhasePrepared:         {jobPhaseDrainingWriters: true, jobPhaseFailed: true},
		jobPhaseDrainingWriters:  {jobPhaseSnapshotVerified: true, jobPhaseFailed: true, jobPhaseRecovering: true},
		jobPhaseSnapshotVerified: {jobPhaseCandidateReady: true, jobPhaseFailed: true},
		jobPhaseCandidateReady:   {jobPhaseCommitting: true, jobPhaseFailed: true, jobPhaseRecovering: true},
		jobPhaseCommitting:       {jobPhaseCommitted: true, jobPhaseRecovering: true, jobPhaseFailed: true},
		jobPhaseFailed:           {jobPhaseRecovering: true},
		jobPhaseRecovering:       {jobPhaseRecovered: true, jobPhaseDegraded: true, jobPhaseFailed: true},
	}
	return allowed[from][to]
}

// CASPhase atomically advances a job phase only when revision, owner identity
// and lease epoch all match. The revision is incremented exactly once and the
// RowsAffected count is checked inside the transaction.
func (c *UpdateControlDB) CASPhase(jobID string, expectedRevision int64, owner string, epoch int64, phase, errText string) (*UpdateJobRecord, error) {
	tx, err := c.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var currentPhase string
	var currentRev int64
	var currentOwner string
	var currentEpoch int64
	err = tx.QueryRow(`SELECT phase,revision,owner_identity,lease_epoch FROM app_update_jobs WHERE job_id=?`, jobID).
		Scan(&currentPhase, &currentRev, &currentOwner, &currentEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUpdateJobNotFound
	}
	if err != nil {
		return nil, err
	}
	if currentRev != expectedRevision || currentOwner != owner || currentEpoch != epoch {
		return nil, fmt.Errorf("%w: job=%s rev=%d/%d owner=%s epoch=%d/%d",
			ErrUpdateCASConflict, jobID, currentRev, expectedRevision, currentOwner, epoch, currentEpoch)
	}
	if !CanTransition(currentPhase, phase) {
		return nil, fmt.Errorf("%w: 非法阶段转换 %s -> %s", ErrUpdateCASConflict, currentPhase, phase)
	}
	res, err := tx.Exec(`UPDATE app_update_jobs SET phase=?, error=?, revision=revision+1, updated_at=?,
        kind=CASE WHEN kind='download' AND phase='verified' AND ?='prepared' THEN 'apply' ELSE kind END
		WHERE job_id=? AND revision=? AND owner_identity=? AND lease_epoch=?`,
		phase, errText, now(), phase, jobID, expectedRevision, owner, epoch)
	if err != nil {
		return nil, err
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if aff != 1 {
		return nil, fmt.Errorf("%w: RowsAffected=%d job=%s", ErrUpdateCASConflict, aff, jobID)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return c.GetJob(jobID)
}

// CASUpdateFields applies a partial immutable-safe update under the same
// revision/owner/epoch predicate. Only mutable runtime fields are allowed.
func (c *UpdateControlDB) CASUpdateFields(jobID string, expectedRevision int64, owner string, epoch int64, fields map[string]any) (*UpdateJobRecord, error) {
	if len(fields) == 0 {
		return c.GetJob(jobID)
	}
	allowed := map[string]bool{
		"candidate_path": true, "script_path": true, "backup_path": true,
		"db_snapshot_path": true, "db_snapshot_meta": true,
		"source_app_id": true, "source_db_id": true,
		"candidate_app_id": true, "candidate_db_id": true,
		"lease_until": true, "error": true,
	}
	for k := range fields {
		if !allowed[k] {
			return nil, fmt.Errorf("CAS 不允许修改不可变字段 %q", k)
		}
	}
	tx, err := c.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	args := []any{}
	set := "updated_at=?"
	args = append(args, now())
	for k, v := range fields {
		set += ", " + k + "=?"
		args = append(args, v)
	}
	args = append(args, jobID, expectedRevision, owner, epoch)
	res, err := tx.Exec(`UPDATE app_update_jobs SET `+set+`
		WHERE job_id=? AND revision=? AND owner_identity=? AND lease_epoch=?`, args...)
	if err != nil {
		return nil, err
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if aff != 1 {
		return nil, ErrUpdateCASConflict
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return c.GetJob(jobID)
}

// ClaimLease bumps the lease epoch for an owner that still holds the OS mutex
// and process identity. It is the cross-process fencing token: a stale owner
// with an old epoch cannot commit.
func (c *UpdateControlDB) ClaimLease(jobID, owner string, epoch int64, leaseUntil string) (*UpdateJobRecord, error) {
	res, err := c.db.Exec(`UPDATE app_update_jobs SET lease_epoch=lease_epoch+1, lease_until=?, updated_at=?
		WHERE job_id=? AND owner_identity=? AND lease_epoch=?`,
		leaseUntil, now(), jobID, owner, epoch)
	if err != nil {
		return nil, err
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if aff != 1 {
		return nil, ErrUpdateCASConflict
	}
	return c.GetJob(jobID)
}

// BindJobPaths fills the immutable script/candidate paths exactly once. It
// never overwrites an existing non-empty value (CAS on empty).
func (c *UpdateControlDB) BindJobPaths(jobID, scriptPath, candidatePath, dbSnapshotPath, candidateDBPath, generationID string) error {
	res, err := c.db.Exec(`UPDATE app_update_jobs SET
		script_path=CASE WHEN script_path='' THEN ? ELSE script_path END,
		candidate_path=CASE WHEN candidate_path='' THEN ? ELSE candidate_path END,
		db_snapshot_path=CASE WHEN db_snapshot_path='' THEN ? ELSE db_snapshot_path END,
		candidate_db_path=CASE WHEN candidate_db_path='' THEN ? ELSE candidate_db_path END,
		db_generation_id=CASE WHEN db_generation_id='' THEN ? ELSE db_generation_id END,
		updated_at=? WHERE job_id=?`,
		scriptPath, candidatePath, dbSnapshotPath, candidateDBPath, generationID, now(), jobID)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff != 1 {
		return ErrUpdateJobNotFound
	}
	return nil
}

// RecordStep persists an intent (before external side effect) and optionally
// its receipt. Steps are append-only and sequence-assigned.
func (c *UpdateControlDB) RecordStep(jobID, phase, intentJSON, resultJSON, state string) (*UpdateJobStep, error) {
	var seq int
	if err := c.db.QueryRow(`SELECT COALESCE(MAX(seq),0)+1 FROM app_update_steps WHERE job_id=?`, jobID).Scan(&seq); err != nil {
		return nil, err
	}
	ts := now()
	res, err := c.db.Exec(`INSERT INTO app_update_steps(job_id,seq,phase,intent_json,result_json,state,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`, jobID, seq, phase, intentJSON, resultJSON, state, ts, ts)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &UpdateJobStep{ID: id, JobID: jobID, Seq: seq, Phase: phase, Intent: intentJSON, Result: resultJSON, State: state, CreatedAt: ts, UpdatedAt: ts}, nil
}

// AppendEvent appends a structured event to the job timeline.
func (c *UpdateControlDB) AppendEvent(jobID, level, message string) error {
	var seq int
	if err := c.db.QueryRow(`SELECT COALESCE(MAX(seq),0)+1 FROM app_update_events WHERE job_id=?`, jobID).Scan(&seq); err != nil {
		return err
	}
	_, err := c.db.Exec(`INSERT INTO app_update_events(job_id,seq,level,message,created_at) VALUES(?,?,?,?,?)`,
		jobID, seq, level, message, now())
	return err
}

// ListJobs returns jobs matching the optional phase filter (empty = all),
// newest first.
func (c *UpdateControlDB) ListJobs(phase string, limit int) ([]*UpdateJobRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT job_id,idempotency_key,kind,source_version,source_commit,target_version,target_commit,
		release_id,key_id,release_seq,zip_url,zip_sha256,zip_size,manifest_sha256,
		candidate_path,script_path,backup_path,db_snapshot_path,db_snapshot_meta,
		source_app_id,source_db_id,candidate_app_id,candidate_db_id,candidate_db_path,db_generation_id,
		owner_identity,owner_pid,owner_created_at,lease_epoch,lease_until,phase,revision,error,created_at,updated_at
		FROM app_update_jobs`
	args := []any{}
	if phase != "" {
		query += " WHERE phase=?"
		args = append(args, phase)
	}
	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := c.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UpdateJobRecord
	for rows.Next() {
		j := &UpdateJobRecord{}
		if err := rows.Scan(&j.ID, &j.IdempotencyKey, &j.Kind, &j.SourceVersion, &j.SourceCommit, &j.TargetVersion, &j.TargetCommit,
			&j.ReleaseID, &j.KeyID, &j.ReleaseSeq, &j.ZIPURL, &j.ZIPSHA256, &j.ZIPSize, &j.ManifestSHA256,
			&j.CandidatePath, &j.ScriptPath, &j.BackupPath, &j.DBSnapshotPath, &j.DBSnapshotMeta,
			&j.SourceAppID, &j.SourceDBID, &j.CandidateAppID, &j.CandidateDBID, &j.CandidateDBPath, &j.DBGenerationID,
			&j.OwnerIdentity, &j.OwnerPID, &j.OwnerCreatedAt, &j.LeaseEpoch, &j.LeaseUntil,
			&j.Phase, &j.Revision, &j.Error, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ListSteps returns the durable phase checkpoints for one job in seq order.
func (c *UpdateControlDB) ListSteps(jobID string) ([]*UpdateJobStep, error) {
	rows, err := c.db.Query(`SELECT id,job_id,seq,phase,intent_json,result_json,state,created_at,updated_at
		FROM app_update_steps WHERE job_id=? ORDER BY seq ASC`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UpdateJobStep
	for rows.Next() {
		st := &UpdateJobStep{}
		if err := rows.Scan(&st.ID, &st.JobID, &st.Seq, &st.Phase, &st.Intent, &st.Result, &st.State, &st.CreatedAt, &st.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// ListEvents returns the append-only event timeline for one job.
func (c *UpdateControlDB) ListEvents(jobID string) ([]*UpdateJobEvent, error) {
	rows, err := c.db.Query(`SELECT id,job_id,seq,level,message,created_at
		FROM app_update_events WHERE job_id=? ORDER BY seq ASC`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UpdateJobEvent
	for rows.Next() {
		ev := &UpdateJobEvent{}
		if err := rows.Scan(&ev.ID, &ev.JobID, &ev.Seq, &ev.Level, &ev.Message, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// currentOwnerIdentity is a stable per-process fencing identity combining
// PID, process creation time and a random instance suffix.
func currentOwnerIdentity() string {
	return fmt.Sprintf("pid-%d-created-%d-%s", os.Getpid(), processCreationUnix(os.Getpid()), randomHex(6))
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// updateOSMutexName derives a stable per-install named mutex from the Roaming
// root so concurrent GUI/CLI/worker processes serialize the same install.
func updateOSMutexName(roaming string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(roaming)))
	// Local\ is per logon session and is shared across integrity levels of
	// the same user, while avoiding the SeCreateGlobalPrivilege requirement
	// of Global\ for a non-elevated updater.
	return `Local\LeeSandbox-Update-` + hex.EncodeToString(sum[:])[:16]
}

// acquireUpdateOSMutex is implemented per platform: Windows uses a dedicated
// LockOSThread manager so ReleaseMutex runs on the owning thread and returns
// its error (A04); non-Windows uses an flock fallback. See
// update_os_mutex_windows.go / update_os_mutex_other.go.
