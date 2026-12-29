package sbx

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// F03: app + DB joint generations and switch failure recovery.
//
// Semantics:
//   - preserve_current controls the *successful* update/rollback data policy
//     (keep migrated data vs restore the pre-switch snapshot). It must never
//     disable failure recovery: when the candidate fails, the switch-time
//     current system (original app + original DB pointer) is restored.
//   - The candidate runs against an isolated copy of the DB. The original
//     state.db is not moved or migrated before the candidate is healthy.
//   - The durable active-db pointer is committed only after the candidate
//     reports ready and its DB migration is verified.
//   - A writer barrier (in-process RWMutex/WaitGroup plus a cross-process
//     marker file) stops GUI/CLI/worker state writes during the drain.

const (
	maintenanceMarkerFile = "update-maintenance.json"
	activeDBPointerFile   = "active-db-pointer.json"
	dbGenerationsDir      = "db-generations"
	candidateDBSubdir     = "candidate-db"
)

// MaintenanceMarker is the cross-process writer barrier. A separate CLI or
// worker process opening the same Roaming directory sees it and rejects
// state writes until it expires or is removed.
type MaintenanceMarker struct {
	OperationID     string `json:"operation_id"`
	OwnerIdentity   string `json:"owner_identity,omitempty"`
	LeaseEpoch      int64  `json:"lease_epoch,omitempty"`
	StartedAt       string `json:"started_at"`
	ExpiresAt       string `json:"expires_at"`
	Reason          string `json:"reason,omitempty"`
	CandidateBypass bool   `json:"candidate_bypass,omitempty"`
}

var maintenanceRoot atomic.Value // string: Roaming dir of the active marker

func setMaintenanceRoot(roaming string) {
	if strings.TrimSpace(roaming) != "" {
		maintenanceRoot.Store(filepath.Clean(roaming))
	}
}

func maintenanceMarkerPath() string {
	v := maintenanceRoot.Load()
	if v == nil {
		return ""
	}
	return filepath.Join(v.(string), maintenanceMarkerFile)
}

// updateMaintenanceMarkerActive reports whether a non-expired barrier
// marker exists. It is fail-open for unreadable/expired files: an expired
// marker must not permanently block writes.
func updateMaintenanceMarkerActive() bool {
	path := maintenanceMarkerPath()
	if path == "" {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var m MaintenanceMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		// Corrupt marker: do not block forever; the update journal is the
		// authoritative recovery record.
		return false
	}
	if m.ExpiresAt == "" {
		return true
	}
	exp, err := time.Parse(time.RFC3339Nano, m.ExpiresAt)
	if err != nil {
		return true
	}
	return time.Now().Before(exp)
}

func writeMaintenanceMarker(m *MaintenanceMarker) error {
	if m == nil {
		return nil
	}
	if m.StartedAt == "" {
		m.StartedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if m.ExpiresAt == "" {
		m.ExpiresAt = time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339Nano)
	}
	root := maintenanceRoot.Load()
	if root == nil {
		return errors.New("maintenance root not initialized")
	}
	return writeJSONAtomic(filepath.Join(root.(string), maintenanceMarkerFile), m)
}

func clearMaintenanceMarker() {
	path := maintenanceMarkerPath()
	if path != "" {
		_ = os.Remove(path)
	}
}

// ClearUpdateMaintenance removes the cross-process barrier and unblocks the
// in-process Store. Called when the candidate reports ready (commit) or when
// recovery has completed.
func (s *Service) ClearUpdateMaintenance() {
	if s == nil || s.Store == nil {
		clearMaintenanceMarker()
		return
	}
	s.Store.unblockWrites()
}

// ActiveDBPointer is the committed DB generation pointer.
type ActiveDBPointer struct {
	Version       int    `json:"version"`
	OperationID   string `json:"operation_id,omitempty"`
	GenerationID  string `json:"generation_id"`
	DBPath        string `json:"db_path"`
	DBSHA256      string `json:"db_sha256,omitempty"`
	DBSize        int64  `json:"db_size,omitempty"`
	SchemaVersion int    `json:"schema_version,omitempty"`
	CommittedAt   string `json:"committed_at"`
}

var pointerCache sync.Map // roaming -> *cachedPointer

type cachedPointer struct {
	modTime time.Time
	p       *ActiveDBPointer
}

// loadActiveDBPointer reads the durable pointer with mtime caching. A missing
// pointer returns (nil, nil); permission/IO and corruption are returned as
// errors (A02) instead of being silently treated as "no pointer".
func loadActiveDBPointer(roaming string) (*ActiveDBPointer, error) {
	if roaming == "" {
		return nil, nil
	}
	path := filepath.Join(roaming, activeDBPointerFile)
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if v, ok := pointerCache.Load(roaming); ok {
		cp := v.(*cachedPointer)
		if cp.modTime.Equal(st.ModTime()) {
			return cp.p, nil
		}
	}
	p, exists, err := resolvePointerStrict(roaming)
	if err != nil {
		return nil, err
	}
	if !exists || p == nil || p.DBPath == "" {
		return nil, nil
	}
	pointerCache.Store(roaming, &cachedPointer{modTime: st.ModTime(), p: p})
	return p, nil
}

// writeActiveDBPointer atomically commits the pointer after a successful
// candidate ready + migration.
func (s *Service) writeActiveDBPointer(p *ActiveDBPointer) error {
	if p == nil || p.DBPath == "" {
		return errors.New("active DB pointer requires db_path")
	}
	if p.CommittedAt == "" {
		p.CommittedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	p.Version = 1
	path := s.Paths.ActiveDBPointer()
	if err := writeJSONAtomic(path, p); err != nil {
		return err
	}
	pointerCache.Delete(s.Paths.Roaming)
	return nil
}

// DeploymentGeneration is one app/db generation pair.
type DeploymentGeneration struct {
	GenerationID    string `json:"generation_id"`
	JobID           string `json:"job_id"`
	AppID           string `json:"app_id"`
	DBID            string `json:"db_id"`
	AppPath         string `json:"app_path"`
	DBPath          string `json:"db_path"`
	SnapshotPath    string `json:"snapshot_path"`
	CandidateDBPath string `json:"candidate_db_path"`
	SchemaVersion   int    `json:"schema_version"`
	DBSHA256        string `json:"db_sha256"`
	DBSize          int64  `json:"db_size"`
	SchemaDigest    string `json:"schema_digest"`
	QuickCheck      string `json:"quick_check"`
	Phase           string `json:"phase"`
	CreatedAt       string `json:"created_at"`
	CommittedAt     string `json:"committed_at,omitempty"`
}

// EnsureGenerationSchema is idempotent (called by OpenUpdateControlDB).
func ensureGenerationSchema(db *sql.DB) error {
	stmts := []string{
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
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// CreateDeploymentGeneration records a new app/db generation before switch.
func (c *UpdateControlDB) CreateDeploymentGeneration(g *DeploymentGeneration) error {
	if g == nil || g.GenerationID == "" {
		return errors.New("generation id required")
	}
	if g.CreatedAt == "" {
		g.CreatedAt = now()
	}
	if g.Phase == "" {
		g.Phase = "prepared"
	}
	_, err := c.db.Exec(`INSERT INTO deployment_generations(
		generation_id,job_id,app_id,db_id,app_path,db_path,snapshot_path,candidate_db_path,
		schema_version,db_sha256,db_size,schema_digest,quick_check,phase,created_at,committed_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		g.GenerationID, g.JobID, g.AppID, g.DBID, g.AppPath, g.DBPath, g.SnapshotPath, g.CandidateDBPath,
		g.SchemaVersion, g.DBSHA256, g.DBSize, g.SchemaDigest, g.QuickCheck, g.Phase, g.CreatedAt, g.CommittedAt)
	return err
}

// MarkGenerationPhase updates a generation phase.
func (c *UpdateControlDB) MarkGenerationPhase(generationID, phase string) error {
	_, err := c.db.Exec(`UPDATE deployment_generations SET phase=? WHERE generation_id=?`, phase, generationID)
	return err
}

// GetGeneration loads a generation by id.
func (c *UpdateControlDB) GetGeneration(id string) (*DeploymentGeneration, error) {
	var g DeploymentGeneration
	err := c.db.QueryRow(`SELECT generation_id,job_id,app_id,db_id,app_path,db_path,snapshot_path,candidate_db_path,
		schema_version,db_sha256,db_size,schema_digest,quick_check,phase,created_at,committed_at
		FROM deployment_generations WHERE generation_id=?`, id).Scan(
		&g.GenerationID, &g.JobID, &g.AppID, &g.DBID, &g.AppPath, &g.DBPath, &g.SnapshotPath, &g.CandidateDBPath,
		&g.SchemaVersion, &g.DBSHA256, &g.DBSize, &g.SchemaDigest, &g.QuickCheck, &g.Phase, &g.CreatedAt, &g.CommittedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUpdateJobNotFound
	}
	return &g, err
}

// CommitActiveDeployment atomically points the active deployment at a
// generation and increments revision only when the expected revision matches.
func (c *UpdateControlDB) CommitActiveDeployment(appID, dbID, generationID string, expectedRevision int64) (int64, error) {
	tx, err := c.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var rev int64
	err = tx.QueryRow(`SELECT revision FROM active_deployment WHERE id=1`).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		if expectedRevision != 0 {
			return 0, ErrUpdateCASConflict
		}
		if _, err := tx.Exec(`INSERT INTO active_deployment(id,app_id,db_id,generation_id,revision,updated_at)
			VALUES(1,?,?,?,1,?)`, appID, dbID, generationID, now()); err != nil {
			return 0, err
		}
		rev = 1
	} else if err != nil {
		return 0, err
	} else if rev != expectedRevision {
		return 0, fmt.Errorf("%w: active deployment revision %d != %d", ErrUpdateCASConflict, rev, expectedRevision)
	} else {
		res, err := tx.Exec(`UPDATE active_deployment SET app_id=?,db_id=?,generation_id=?,revision=revision+1,updated_at=? WHERE id=1 AND revision=?`,
			appID, dbID, generationID, now(), expectedRevision)
		if err != nil {
			return 0, err
		}
		if aff, _ := res.RowsAffected(); aff != 1 {
			return 0, ErrUpdateCASConflict
		}
		rev++
	}
	if _, err := tx.Exec(`UPDATE deployment_generations SET phase='committed', committed_at=? WHERE generation_id=?`, now(), generationID); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

// PrepareCandidateDatabase creates the isolated candidate DB copy from the
// verified switch snapshot and records its generation. The original state.db
// is not modified.
func (s *Service) PrepareCandidateDatabase(opID string, meta *DBSnapshotMetadata) (*DeploymentGeneration, error) {
	if s == nil || meta == nil {
		return nil, errors.New("snapshot metadata required")
	}
	if strings.TrimSpace(opID) == "" {
		return nil, errors.New("operation id required")
	}
	genID := "gen-" + opID
	genDir := filepath.Join(s.Paths.Roaming, dbGenerationsDir, genID)
	candidateDir := filepath.Join(genDir, candidateDBSubdir)
	if err := os.MkdirAll(candidateDir, 0o700); err != nil {
		return nil, err
	}
	candidatePath := filepath.Join(candidateDir, "state.db")
	if err := os.Remove(candidatePath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	// The snapshot is already a consistent VACUUM INTO file; copying it gives
	// the candidate an isolated DB while leaving the original untouched.
	if err := copyFileBytes(meta.SnapshotPath, candidatePath); err != nil {
		return nil, fmt.Errorf("复制候选数据库失败: %w", err)
	}
	hash, size, err := hashFile(candidatePath)
	if err != nil {
		return nil, err
	}
	appPath := ""
	if exe, exeErr := currentExecutablePath(); exeErr == nil {
		appPath = filepath.Dir(exe)
	}
	gen := &DeploymentGeneration{
		GenerationID:    genID,
		JobID:           opID,
		AppID:           "app-" + opID,
		DBID:            "db-" + opID,
		AppPath:         appPath,
		DBPath:          candidatePath,
		SnapshotPath:    meta.SnapshotPath,
		CandidateDBPath: candidatePath,
		SchemaVersion:   meta.SchemaVersion,
		DBSHA256:        hash,
		DBSize:          size,
		SchemaDigest:    meta.SchemaDigest,
		QuickCheck:      meta.QuickCheck,
		Phase:           "candidate_ready",
		CreatedAt:       time.Now().UTC().Format(time.RFC3339Nano),
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return nil, err
	}
	if err := ctl.CreateDeploymentGeneration(gen); err != nil {
		// Re-creation after a retry is idempotent for the same generation.
		if existing, gerr := ctl.GetGeneration(genID); gerr == nil && existing != nil {
			return existing, nil
		}
		return nil, err
	}
	return gen, nil
}

var candidateCommitOnce sync.Map // opID -> struct{}

// candidateCommitTerminalPhases are the durable job phases from which a ready
// hook must never commit the DB generation. The gate is a fail-closed
// blocklist: any active pre-commit phase (queued/downloading/verified/prepared/
// draining_writers/snapshot_verified/candidate_ready/committing) and the
// idempotent committed repair path are allowed, while failed/recovering/
// recovered/degraded/rolled_back are hard rejected. The active-phase CAS
// transition is best-effort because the PowerShell snapshot path can advance
// the state out of band; the identity/env/DB checks below remain mandatory.
var candidateCommitTerminalPhases = map[string]bool{
	jobPhaseFailed:     true,
	jobPhaseRecovering: true,
	jobPhaseRecovered:  true,
	jobPhaseDegraded:   true,
	"rolled_back":      true,
	"rollback_failed":  true,
}

// isInjectedBuildCommit reports whether a build commit is a real injected
// VCS revision. The default "unknown" (and empty) mean the binary was not
// built with -ldflags and cannot be compared; release builds always inject it.
func isInjectedBuildCommit(c string) bool {
	c = strings.TrimSpace(c)
	return c != "" && !strings.EqualFold(c, "unknown")
}

// authorizeCandidateCommit is the defense-in-depth gate for the ready hook and
// the exported commit entry point. The process must be the isolated candidate
// (LEE_SANDBOX_CANDIDATE=1) whose open state DB is exactly the generation's
// candidate file, and its binary identity must match the authoritative target
// release (control job when present, otherwise the durable update operation).
// A recovery process that inherited the candidate environment is rejected here
// even if the PowerShell cleanup were missed.
func authorizeCandidateCommit(s *Service, opID string, gen *DeploymentGeneration) error {
	if s == nil || strings.TrimSpace(opID) == "" {
		return errors.New("candidate commit requires service and operation")
	}
	if os.Getenv("LEE_SANDBOX_CANDIDATE") != "1" {
		return errors.New("refusing generation commit outside an isolated candidate process")
	}
	stateDB := strings.TrimSpace(os.Getenv("LEE_SANDBOX_STATE_DB"))
	if stateDB == "" {
		return errors.New("refusing generation commit without LEE_SANDBOX_STATE_DB")
	}
	if gen == nil || strings.TrimSpace(gen.CandidateDBPath) == "" {
		return errors.New("generation candidate DB path missing")
	}
	if !sameFilePath(stateDB, gen.CandidateDBPath) {
		return fmt.Errorf("candidate DB path mismatch: process=%s generation=%s", stateDB, gen.CandidateDBPath)
	}

	targetVersion := ""
	targetCommit := ""
	authority := ""
	if ctl, err := s.UpdateControl(); err == nil && ctl != nil {
		if job, jerr := ctl.GetJob(opID); jerr == nil && job != nil {
			authority = "job"
			targetVersion = job.TargetVersion
			targetCommit = job.TargetCommit
			if candidateCommitTerminalPhases[strings.ToLower(strings.TrimSpace(job.Phase))] {
				return fmt.Errorf("refusing generation commit: job is in terminal failure phase %q", job.Phase)
			}
			if strings.TrimSpace(job.CandidateDBPath) != "" &&
				!sameFilePath(job.CandidateDBPath, gen.CandidateDBPath) {
				return fmt.Errorf("job candidate DB mismatch: job=%s generation=%s", job.CandidateDBPath, gen.CandidateDBPath)
			}
		}
	}
	if authority == "" {
		// Legacy/JSON-op authority (also used until the durable job is wired
		// into every apply path).
		if op, err := s.loadUpdateOp(opID); err == nil && op != nil {
			authority = "operation"
			targetVersion = op.TargetVersion
			targetCommit = op.GitCommit
			switch strings.ToLower(strings.TrimSpace(op.Phase)) {
			case "failed", "recovering", "recovered", "degraded", "rolled_back", "rollback_failed":
				return fmt.Errorf("refusing generation commit: operation phase %q is terminal/failure", op.Phase)
			}
			if strings.TrimSpace(op.CandidateDBPath) != "" &&
				!sameFilePath(op.CandidateDBPath, gen.CandidateDBPath) {
				return fmt.Errorf("operation candidate DB mismatch: op=%s generation=%s", op.CandidateDBPath, gen.CandidateDBPath)
			}
		}
	}

	// Binary self-identity must equal the release this process was built to be.
	// An empty expected commit (older legacy metadata) only skips the commit
	// equality; a mismatched non-empty version/commit always rejects.
	if strings.TrimSpace(targetVersion) != "" &&
		!sameVersionNormalized(BuildVersion, targetVersion) {
		return fmt.Errorf("candidate version %q does not match target %q", BuildVersion, targetVersion)
	}
	if strings.TrimSpace(targetCommit) != "" && isInjectedBuildCommit(BuildCommit) &&
		!strings.EqualFold(strings.TrimSpace(BuildCommit), strings.TrimSpace(targetCommit)) {
		return fmt.Errorf("candidate commit %q does not match target %q", BuildCommit, targetCommit)
	}
	return nil
}

// sameVersionNormalized compares two semantic versions after the same
// normalization used by the ready protocol.
func sameVersionNormalized(a, b string) bool {
	if x, xe := ParseStrictSemVer(a); xe == nil {
		if y, ye := ParseStrictSemVer(b); ye == nil {
			return x.Compare(y) == 0
		}
	}
	return normalizeVersion(a) == normalizeVersion(b)
}

// CommitCandidateGeneration is the compatibility entry point for callers that
// already hold a verified generation. It builds the controlled request from
// the durable job/active deployment and routes through the single
// authenticated decision transaction (A01). New code should call
// CommitCandidateControlled with explicit owner/epoch/revision/identity.
func (s *Service) CommitCandidateGeneration(opID string, gen *DeploymentGeneration) error {
	if gen == nil {
		return errors.New("generation required")
	}
	// Durable commit is only allowed for a genuine isolated candidate whose
	// binary matches the target release and whose job/op is not in failure
	// recovery.
	if err := authorizeCandidateCommit(s, opID, gen); err != nil {
		return err
	}
	req := CommitRequest{
		OperationID:        opID,
		TargetGenerationID: gen.GenerationID,
		ExpectedAppID:      gen.AppID,
		ExpectedDBID:       gen.DBID,
	}
	if ctl, err := s.UpdateControl(); err == nil && ctl != nil {
		if job, jerr := ctl.GetJob(opID); jerr == nil && job != nil {
			req.OwnerIdentity = job.OwnerIdentity
			req.LeaseEpoch = job.LeaseEpoch
			req.JobRevision = job.Revision
			req.ExpectedReleaseSeq = job.ReleaseSeq
			if id, _, ierr := ctl.JobBoundReleaseIdentity(opID); ierr == nil && id != nil {
				req.ReleaseIdentityHash = CanonicalReleaseIdentityHash(id)
			}
		}
		if active, aerr := ctl.GetActiveDeployment(); aerr == nil && active != nil {
			req.ExpectedActiveRev = active.Revision
		}
	}
	_, err := s.CommitCandidateControlled(req)
	return err
}

// ActiveDeploymentRow is the singleton active deployment.
type ActiveDeploymentRow struct {
	AppID        string
	DBID         string
	GenerationID string
	Revision     int64
	UpdatedAt    string
}

// GetActiveDeployment returns the active deployment or nil when none.
func (c *UpdateControlDB) GetActiveDeployment() (*ActiveDeploymentRow, error) {
	var a ActiveDeploymentRow
	err := c.db.QueryRow(`SELECT app_id,db_id,generation_id,revision,updated_at FROM active_deployment WHERE id=1`).
		Scan(&a.AppID, &a.DBID, &a.GenerationID, &a.Revision, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// failureDBRestoreEnabled decouples failure recovery from the successful-data
// preservation choice. preserve_current only affects the post-success data
// policy; when a verified switch snapshot exists and the release uses the
// transactional update path, candidate failure must restore the pre-switch
// current DB (or, with isolated candidate DB, the original was never moved
// and integrity is re-verified).
func failureDBRestoreEnabled(strictTrusted bool, snapshotExists bool) bool {
	if !snapshotExists {
		return false
	}
	// Legacy 0.2.28/0.2.29 update scripts keep their explicit policy-driven
	// behavior. New trusted releases always get failure recovery.
	return strictTrusted
}

// copyFileBytes copies a file without changing permissions beyond 0600.
func copyFileBytes(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
