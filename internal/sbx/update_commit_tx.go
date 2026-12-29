package sbx

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A01: ready/read-only self-check is separated from the authenticated,
// retryable candidate commit.
//
// The durable commit decision is the single source of truth. In one SQLite
// transaction we record the authenticated decision, advance the update job,
// flip the active deployment generation and accept the release sequence.
// The JSON active-db-pointer is only a recoverable materialized copy: after
// the transaction commits it is atomically written and read back (path +
// hash/size). A pointer write/readback failure leaves the decision durable
// and returns a typed pointer-phase error; it must never cause the old app to
// be cleaned. Startup reconciliation rewrites a missing/stale pointer from
// the committed generation and never guesses a default database.

const (
	commitDecisionStatusAuthenticated  = "authenticated"
	commitDecisionStatusCommitted      = "committed"
	commitDecisionStatusPointerPending = "pointer_pending"
	commitDecisionStatusFailed         = "failed"

	commitPhaseValidation    = "validation"
	commitPhaseIdentity      = "release_identity"
	commitPhaseOwnership     = "ownership"
	commitPhaseJobCAS        = "job_cas"
	commitPhaseDeploymentCAS = "deployment_cas"
	commitPhaseSeqCAS        = "accepted_seq_cas"
	commitPhaseDecisionTx    = "decision_transaction"
	commitPhasePointerWrite  = "pointer_materialize"
	commitPhasePointerRead   = "pointer_readback"
	commitPhaseRecovery      = "startup_recovery"
)

// ErrCommitRejected is the base sentinel for a controlled commit that was
// refused before any durable state changed.
var ErrCommitRejected = errors.New("受控提交被拒绝")

// ErrCommitPointerPending means the control transaction committed but the
// recoverable pointer copy could not be materialized/read back. The decision
// is durable and startup reconciliation will retry; the old app must not be
// removed.
var ErrCommitPointerPending = errors.New("提交决策已持久化，但 active pointer 物化/回读失败")

// CommitPhaseError carries the machine-readable phase and operation so the
// updater script and governance API can distinguish validation/identity/CAS
// failures from pointer recovery failures.
type CommitPhaseError struct {
	Code         string
	Phase        string
	OpID         string
	GenerationID string
	Detail       string
	Err          error
}

func (e *CommitPhaseError) Error() string {
	if e == nil {
		return "commit failed"
	}
	msg := fmt.Sprintf("commit %s failed at %s", e.Code, e.Phase)
	if e.OpID != "" {
		msg += " op=" + e.OpID
	}
	if e.GenerationID != "" {
		msg += " gen=" + e.GenerationID
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if e.Err != nil {
		msg += " (" + e.Err.Error() + ")"
	}
	return msg
}

func (e *CommitPhaseError) Unwrap() error { return e.Err }

func commitErr(code, phase, opID, genID, detail string, err error) *CommitPhaseError {
	return &CommitPhaseError{Code: code, Phase: phase, OpID: opID, GenerationID: genID, Detail: detail, Err: err}
}

// CommitRequest is the authenticated controlled commit request. Every
// fencing field is checked against the durable job/control row.
type CommitRequest struct {
	OperationID         string
	TargetGenerationID  string
	ReleaseIdentityHash string
	ExpectedReleaseSeq  int64
	OwnerIdentity       string
	LeaseEpoch          int64
	JobRevision         int64
	ExpectedActiveRev   int64
	ExpectedAppID       string
	ExpectedDBID        string
	ExpectedVersion     string
	ExpectedCommit      string
	// IdempotentRetry is set when the caller knows a decision already exists.
	IdempotentRetry bool
}

// CommitReceipt is the durable commit outcome. It is the only thing the
// updater script may use to decide whether cleaning the old app is safe.
type CommitReceipt struct {
	DecisionID          string `json:"decision_id"`
	OperationID         string `json:"operation_id"`
	GenerationID        string `json:"generation_id"`
	Status              string `json:"status"`
	JobRevision         int64  `json:"job_revision"`
	ActiveRevision      int64  `json:"active_revision"`
	AcceptedSeq         int64  `json:"accepted_seq"`
	PointerPath         string `json:"pointer_path,omitempty"`
	PointerSHA256       string `json:"pointer_sha256,omitempty"`
	PointerMaterialized bool   `json:"pointer_materialized"`
	IdempotentReplay    bool   `json:"idempotent_replay,omitempty"`
	CommittedAt         string `json:"committed_at,omitempty"`
}

// commitFaultInjector forces specific failure points in tests. Nil in
// production.
type commitFaultInjector struct {
	decisionInsert  error
	jobCAS          error
	activeCAS       error
	seqCAS          error
	pointerWrite    error
	pointerReadback error
	// pointerAfterWrite, when set, runs after each successful active-pointer
	// atomic write. Tests use it to corrupt or rewrite the pointer file before
	// the readback verification. Production never sets it.
	pointerAfterWrite func(pointerPath string) error
}

// CommitDecisionRow is one durable authenticated commit decision.
type CommitDecisionRow struct {
	DecisionID          string
	OpID                string
	GenerationID        string
	ReleaseIdentityHash string
	ReleaseSeq          int64
	OwnerIdentity       string
	LeaseEpoch          int64
	JobRevision         int64
	ActiveRevision      int64
	AcceptedSeq         int64
	Status              string
	PointerPath         string
	PointerSHA256       string
	Error               string
	CreatedAt           string
	UpdatedAt           string
	CommittedAt         string
}

// ensureCommitDecisionSchema creates the decision table. Called from migrate.
func ensureCommitDecisionSchema(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS update_commit_decisions (
		decision_id TEXT PRIMARY KEY,
		op_id TEXT NOT NULL UNIQUE,
		generation_id TEXT NOT NULL DEFAULT '',
		release_identity_hash TEXT NOT NULL DEFAULT '',
		release_seq INTEGER NOT NULL DEFAULT 0,
		owner_identity TEXT NOT NULL DEFAULT '',
		lease_epoch INTEGER NOT NULL DEFAULT 0,
		job_revision INTEGER NOT NULL DEFAULT 0,
		active_revision INTEGER NOT NULL DEFAULT 0,
		accepted_seq INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL DEFAULT 'authenticated',
		pointer_path TEXT NOT NULL DEFAULT '',
		pointer_sha256 TEXT NOT NULL DEFAULT '',
		error TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		committed_at TEXT NOT NULL DEFAULT ''
	)`)
	if err != nil {
		return err
	}
	_, err = db.Exec(`CREATE INDEX IF NOT EXISTS idx_commit_decisions_status ON update_commit_decisions(status)`)
	return err
}

// GetCommitDecision loads a decision by operation id.
func (c *UpdateControlDB) GetCommitDecision(opID string) (*CommitDecisionRow, error) {
	var d CommitDecisionRow
	err := c.db.QueryRow(`SELECT decision_id,op_id,generation_id,release_identity_hash,release_seq,
		owner_identity,lease_epoch,job_revision,active_revision,accepted_seq,status,
		pointer_path,pointer_sha256,error,created_at,updated_at,committed_at
		FROM update_commit_decisions WHERE op_id=?`, opID).Scan(
		&d.DecisionID, &d.OpID, &d.GenerationID, &d.ReleaseIdentityHash, &d.ReleaseSeq,
		&d.OwnerIdentity, &d.LeaseEpoch, &d.JobRevision, &d.ActiveRevision, &d.AcceptedSeq, &d.Status,
		&d.PointerPath, &d.PointerSHA256, &d.Error, &d.CreatedAt, &d.UpdatedAt, &d.CommittedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// ListPendingCommitDecisions returns decisions that still need pointer
// materialization or explicit recovery.
func (c *UpdateControlDB) ListPendingCommitDecisions() ([]*CommitDecisionRow, error) {
	rows, err := c.db.Query(`SELECT decision_id,op_id,generation_id,release_identity_hash,release_seq,
		owner_identity,lease_epoch,job_revision,active_revision,accepted_seq,status,
		pointer_path,pointer_sha256,error,created_at,updated_at,committed_at
		FROM update_commit_decisions WHERE status IN (?,?) ORDER BY created_at ASC`,
		commitDecisionStatusAuthenticated, commitDecisionStatusPointerPending)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*CommitDecisionRow
	for rows.Next() {
		var d CommitDecisionRow
		if err := rows.Scan(&d.DecisionID, &d.OpID, &d.GenerationID, &d.ReleaseIdentityHash, &d.ReleaseSeq,
			&d.OwnerIdentity, &d.LeaseEpoch, &d.JobRevision, &d.ActiveRevision, &d.AcceptedSeq, &d.Status,
			&d.PointerPath, &d.PointerSHA256, &d.Error, &d.CreatedAt, &d.UpdatedAt, &d.CommittedAt); err != nil {
			return nil, err
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

// CanonicalReleaseIdentityHash returns a stable hash over the immutable
// identity fields including signed envelope and signature bytes.
func CanonicalReleaseIdentityHash(id *ReleaseIdentity) string {
	if id == nil {
		return ""
	}
	h := sha256.New()
	fmt.Fprintf(h, "key=%s|ver=%s|commit=%s|seq=%d|zip=%s|manifest=%s|size=%d|minup=%s|env=",
		id.KeyID, id.Version, id.GitCommit, id.ReleaseSeq, id.ZIPSHA256, id.ManifestSHA256, id.ZIPSize,
		minUpdaterFromIdentity(id))
	h.Write(id.EnvelopeBytes)
	h.Write([]byte("|sig="))
	h.Write(id.Signature)
	return hex.EncodeToString(h.Sum(nil))
}

func minUpdaterFromIdentity(id *ReleaseIdentity) string {
	if id == nil || id.Envelope == nil {
		return ""
	}
	return id.Envelope.MinUpdater
}

// fillCommitFencesFromDurableState populates fence fields the authenticated
// candidate process cannot safely fabricate (owner/epoch/revision/seq/identity
// hash/version/commit/active revision) from the durable job, immutable release
// identity and active deployment. Explicit non-zero request values are never
// overwritten, so callers that supply their own fences still get strict
// mismatch validation.
func (s *Service) fillCommitFencesFromDurableState(req *CommitRequest) error {
	if req == nil {
		return errors.New("commit request is nil")
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return commitErr("control_db", commitPhaseDecisionTx, req.OperationID, req.TargetGenerationID, "update control unavailable", err)
	}
	if job, jerr := ctl.GetJob(req.OperationID); jerr == nil && job != nil {
		if req.OwnerIdentity == "" {
			req.OwnerIdentity = job.OwnerIdentity
		}
		if req.LeaseEpoch == 0 {
			req.LeaseEpoch = job.LeaseEpoch
		}
		if req.JobRevision == 0 {
			req.JobRevision = job.Revision
		}
		if req.ExpectedReleaseSeq == 0 && job.ReleaseSeq > 0 {
			req.ExpectedReleaseSeq = job.ReleaseSeq
		}
		if req.ExpectedVersion == "" {
			req.ExpectedVersion = job.TargetVersion
		}
		if req.ExpectedCommit == "" {
			req.ExpectedCommit = job.TargetCommit
		}
		if req.ReleaseIdentityHash == "" {
			if bound, ierr := ctl.GetJobReleaseIdentity(req.OperationID); ierr == nil && bound != nil {
				req.ReleaseIdentityHash = bound.IdentityHash
				if req.ExpectedReleaseSeq == 0 {
					req.ExpectedReleaseSeq = bound.ReleaseSeq
				}
			}
		}
	}
	if req.ExpectedActiveRev == 0 {
		if active, aerr := ctl.GetActiveDeployment(); aerr == nil && active != nil {
			req.ExpectedActiveRev = active.Revision
		}
	}
	return nil
}

// CommitCandidateFromReady is the ready-token authenticated entry point used
// by the updater script. The candidate only supplies its operation id; the
// target generation is the deterministic gen-<opID> and every fencing value is
// loaded from durable state, then validated by the single controlled
// transaction. It remains idempotent and never deletes the old application.
func (s *Service) CommitCandidateFromReady(req CommitRequest) (*CommitReceipt, error) {
	req.OperationID = strings.TrimSpace(req.OperationID)
	if req.OperationID == "" {
		return nil, commitErr("invalid_request", commitPhaseValidation, "", req.TargetGenerationID, "operation_id required", nil)
	}
	if strings.TrimSpace(req.TargetGenerationID) == "" {
		req.TargetGenerationID = "gen-" + req.OperationID
	}
	if err := s.fillCommitFencesFromDurableState(&req); err != nil {
		return nil, err
	}
	return s.CommitCandidateControlled(req)
}

// CommitCandidateControlled is the only authorized way to flip the active
// generation after a candidate self-check. It is idempotent for an already
// committed decision and never cleans the old application directory.
func (s *Service) CommitCandidateControlled(req CommitRequest) (*CommitReceipt, error) {
	if s == nil {
		return nil, commitErr("service", commitPhaseValidation, req.OperationID, req.TargetGenerationID, "service is nil", nil)
	}
	req.OperationID = strings.TrimSpace(req.OperationID)
	req.TargetGenerationID = strings.TrimSpace(req.TargetGenerationID)
	if req.OperationID == "" {
		return nil, commitErr("invalid_request", commitPhaseValidation, "", req.TargetGenerationID, "operation_id required", nil)
	}
	if req.TargetGenerationID == "" {
		return nil, commitErr("invalid_request", commitPhaseValidation, req.OperationID, "", "target_generation_id required", nil)
	}

	ctl, err := s.UpdateControl()
	if err != nil {
		return nil, commitErr("control_db", commitPhaseDecisionTx, req.OperationID, req.TargetGenerationID, "update control unavailable", err)
	}

	// Idempotent replay: a committed decision (or one whose durable tx
	// committed but whose pointer materialization failed) with the same target
	// generation/identity only repairs the materialized pointer and returns
	// the receipt. It must not re-run job/active/seq CAS.
	if existing, derr := ctl.GetCommitDecision(req.OperationID); derr == nil && existing != nil &&
		(existing.Status == commitDecisionStatusCommitted ||
			existing.Status == commitDecisionStatusPointerPending) &&
		existing.GenerationID == req.TargetGenerationID {
		if req.ReleaseIdentityHash != "" && existing.ReleaseIdentityHash != "" &&
			!strings.EqualFold(existing.ReleaseIdentityHash, req.ReleaseIdentityHash) {
			return nil, commitErr("identity_mismatch", commitPhaseIdentity, req.OperationID, req.TargetGenerationID,
				"committed decision identity differs from replay request", ErrReleaseUntrusted)
		}
		gen, gerr := ctl.GetGeneration(req.TargetGenerationID)
		if gerr != nil {
			return nil, commitErr("generation", commitPhaseValidation, req.OperationID, req.TargetGenerationID, "load generation", gerr)
		}
		receipt, perr := s.materializeCommitPointer(req, gen, existing)
		if perr != nil {
			return nil, perr
		}
		receipt.IdempotentReplay = true
		receipt.JobRevision = existing.JobRevision
		receipt.ActiveRevision = existing.ActiveRevision
		receipt.AcceptedSeq = existing.AcceptedSeq
		return receipt, nil
	}

	gen, err := ctl.GetGeneration(req.TargetGenerationID)
	if err != nil || gen == nil {
		return nil, commitErr("generation_not_found", commitPhaseValidation, req.OperationID, req.TargetGenerationID,
			"target generation does not exist", err)
	}
	if gen.JobID != "" && gen.JobID != req.OperationID {
		return nil, commitErr("generation_binding", commitPhaseValidation, req.OperationID, req.TargetGenerationID,
			"generation is bound to a different operation", nil)
	}

	// Binary/process/DB-path/phase authorization. This is the same
	// defense-in-depth gate used by the candidate ready path, but the ready
	// computation no longer invokes it.
	if authErr := authorizeCandidateCommit(s, req.OperationID, gen); authErr != nil {
		return nil, commitErr("unauthorized_candidate", commitPhaseValidation, req.OperationID, req.TargetGenerationID,
			authErr.Error(), authErr)
	}

	// Job ownership/epoch/revision + immutable release identity binding.
	var job *UpdateJobRecord
	if j, jerr := ctl.GetJob(req.OperationID); jerr == nil && j != nil {
		job = j
		if job.Phase == jobPhaseFailed || job.Phase == jobPhaseRecovering ||
			job.Phase == jobPhaseRecovered || job.Phase == jobPhaseDegraded ||
			job.Phase == "rolled_back" || job.Phase == "rollback_failed" {
			return nil, commitErr("terminal_job_phase", commitPhaseOwnership, req.OperationID, req.TargetGenerationID,
				"job is in terminal failure phase "+job.Phase, ErrUpdateCASConflict)
		}
		if req.OwnerIdentity != "" && job.OwnerIdentity != "" && req.OwnerIdentity != job.OwnerIdentity {
			return nil, commitErr("owner_mismatch", commitPhaseOwnership, req.OperationID, req.TargetGenerationID,
				fmt.Sprintf("request owner %q != job owner %q", req.OwnerIdentity, job.OwnerIdentity), ErrUpdateCASConflict)
		}
		if req.LeaseEpoch > 0 && job.LeaseEpoch != req.LeaseEpoch {
			return nil, commitErr("epoch_mismatch", commitPhaseOwnership, req.OperationID, req.TargetGenerationID,
				fmt.Sprintf("request epoch %d != job epoch %d", req.LeaseEpoch, job.LeaseEpoch), ErrUpdateCASConflict)
		}
		if req.JobRevision > 0 && job.Revision != req.JobRevision {
			return nil, commitErr("revision_mismatch", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID,
				fmt.Sprintf("request revision %d != job revision %d", req.JobRevision, job.Revision), ErrUpdateCASConflict)
		}
		// A3: the job's immutable release identity must match the commit
		// request. A newer Check must never rewrite this job's trust fields.
		if bound, berr := ctl.GetJobReleaseIdentity(req.OperationID); berr == nil && bound != nil {
			if req.ReleaseIdentityHash != "" &&
				!strings.EqualFold(bound.IdentityHash, req.ReleaseIdentityHash) {
				return nil, commitErr("release_identity_mismatch", commitPhaseIdentity, req.OperationID, req.TargetGenerationID,
					"commit identity does not match the immutable job identity", ErrReleaseUntrusted)
			}
			if req.ExpectedReleaseSeq > 0 && bound.ReleaseSeq != req.ExpectedReleaseSeq {
				return nil, commitErr("release_seq_mismatch", commitPhaseIdentity, req.OperationID, req.TargetGenerationID,
					fmt.Sprintf("commit seq %d != bound job seq %d", req.ExpectedReleaseSeq, bound.ReleaseSeq), ErrReleaseUntrusted)
			}
		}
		if req.ExpectedVersion != "" && job.TargetVersion != "" &&
			!sameVersionNormalized(req.ExpectedVersion, job.TargetVersion) {
			return nil, commitErr("version_mismatch", commitPhaseIdentity, req.OperationID, req.TargetGenerationID,
				"request version differs from job target", ErrReleaseUntrusted)
		}
		if req.ExpectedCommit != "" && job.TargetCommit != "" && isInjectedBuildCommit(req.ExpectedCommit) &&
			!strings.EqualFold(req.ExpectedCommit, job.TargetCommit) {
			return nil, commitErr("commit_mismatch", commitPhaseIdentity, req.OperationID, req.TargetGenerationID,
				"request commit differs from job target", ErrReleaseUntrusted)
		}
	}

	faults := s.commitFaults
	decisionID := "dec-" + req.OperationID

	tx, err := ctl.db.Begin()
	if err != nil {
		return nil, commitErr("tx_begin", commitPhaseDecisionTx, req.OperationID, req.TargetGenerationID, "begin transaction", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	// 1) Authenticated commit decision (idempotent insert).
	if faults != nil && faults.decisionInsert != nil {
		return nil, commitErr("decision_insert", commitPhaseDecisionTx, req.OperationID, req.TargetGenerationID,
			"injected decision insert failure", faults.decisionInsert)
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO update_commit_decisions
		(decision_id,op_id,generation_id,release_identity_hash,release_seq,owner_identity,lease_epoch,
		job_revision,active_revision,accepted_seq,status,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		decisionID, req.OperationID, req.TargetGenerationID, req.ReleaseIdentityHash, req.ExpectedReleaseSeq,
		req.OwnerIdentity, req.LeaseEpoch, req.JobRevision, req.ExpectedActiveRev, 0,
		commitDecisionStatusAuthenticated, now(), now()); err != nil {
		return nil, commitErr("decision_insert", commitPhaseDecisionTx, req.OperationID, req.TargetGenerationID, "insert decision", err)
	}

	// 2) Job phase CAS: snapshot_verified/candidate_ready/committing ->
	// committing -> committed, preserving revision/owner/epoch predicates.
	var finalJobRev int64
	if job != nil {
		owner := job.OwnerIdentity
		epoch := job.LeaseEpoch
		if req.OwnerIdentity != "" {
			owner = req.OwnerIdentity
		}
		if req.LeaseEpoch > 0 {
			epoch = req.LeaseEpoch
		}
		// Re-read inside the tx for a stable predicate.
		var dbPhase string
		var dbRev int64
		var dbOwner string
		var dbEpoch int64
		if qerr := tx.QueryRow(`SELECT phase,revision,owner_identity,lease_epoch FROM app_update_jobs WHERE job_id=?`, req.OperationID).
			Scan(&dbPhase, &dbRev, &dbOwner, &dbEpoch); qerr != nil {
			return nil, commitErr("job_load", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID, "reload job in tx", qerr)
		}
		if dbOwner != owner || dbEpoch != epoch {
			return nil, commitErr("ownership_changed", commitPhaseOwnership, req.OperationID, req.TargetGenerationID,
				"owner/epoch changed during commit", ErrUpdateCASConflict)
		}
		if req.JobRevision > 0 && dbRev != req.JobRevision {
			return nil, commitErr("revision_changed", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID,
				"revision changed during commit", ErrUpdateCASConflict)
		}
		if dbPhase != jobPhaseCommitted {
			if !legalCommitSourcePhase(dbPhase) {
				return nil, commitErr("illegal_phase", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID,
					"job phase "+dbPhase+" cannot commit", ErrUpdateCASConflict)
			}
			if faults != nil && faults.jobCAS != nil {
				return nil, commitErr("job_cas", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID,
					"injected job CAS failure", faults.jobCAS)
			}
			// candidate_ready -> committing
			res, err := tx.Exec(`UPDATE app_update_jobs SET phase=?, revision=revision+1, updated_at=?
				WHERE job_id=? AND revision=? AND owner_identity=? AND lease_epoch=? AND phase IN (?,?)`,
				jobPhaseCommitting, now(), req.OperationID, dbRev, owner, epoch,
				jobPhaseCandidateReady, jobPhaseSnapshotVerified)
			if err != nil {
				return nil, commitErr("job_cas", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID, "advance to committing", err)
			}
			if aff, _ := res.RowsAffected(); aff != 1 {
				return nil, commitErr("job_cas", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID, "committing CAS affected 0 rows", ErrUpdateCASConflict)
			}
			dbRev++
			// committing -> committed
			res, err = tx.Exec(`UPDATE app_update_jobs SET phase=?, error='', revision=revision+1, updated_at=?
				WHERE job_id=? AND revision=? AND owner_identity=? AND lease_epoch=? AND phase=?`,
				jobPhaseCommitted, now(), req.OperationID, dbRev, owner, epoch, jobPhaseCommitting)
			if err != nil {
				return nil, commitErr("job_cas", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID, "advance to committed", err)
			}
			if aff, _ := res.RowsAffected(); aff != 1 {
				return nil, commitErr("job_cas", commitPhaseJobCAS, req.OperationID, req.TargetGenerationID, "committed CAS affected 0 rows", ErrUpdateCASConflict)
			}
			dbRev++
		}
		finalJobRev = dbRev
	}

	// 3) Active deployment + generation committed in the same tx.
	var activeRev int64
	if faults != nil && faults.activeCAS != nil {
		return nil, commitErr("active_cas", commitPhaseDeploymentCAS, req.OperationID, req.TargetGenerationID,
			"injected active CAS failure", faults.activeCAS)
	}
	expectedActive := req.ExpectedActiveRev
	var curActive int64
	var activeExists bool
	err = tx.QueryRow(`SELECT revision FROM active_deployment WHERE id=1`).Scan(&curActive)
	if errors.Is(err, sql.ErrNoRows) {
		activeExists = false
	} else if err != nil {
		return nil, commitErr("active_load", commitPhaseDeploymentCAS, req.OperationID, req.TargetGenerationID, "read active deployment", err)
	} else {
		activeExists = true
	}
	if activeExists {
		if expectedActive == 0 && s.candidateBinding == nil {
			expectedActive = curActive
		}
		if curActive != expectedActive {
			return nil, commitErr("active_revision_conflict", commitPhaseDeploymentCAS, req.OperationID, req.TargetGenerationID,
				fmt.Sprintf("active revision %d != expected %d", curActive, expectedActive), ErrUpdateCASConflict)
		}
		res, err := tx.Exec(`UPDATE active_deployment SET app_id=?,db_id=?,generation_id=?,revision=revision+1,updated_at=?
			WHERE id=1 AND revision=?`,
			gen.AppID, gen.DBID, gen.GenerationID, now(), expectedActive)
		if err != nil {
			return nil, commitErr("active_cas", commitPhaseDeploymentCAS, req.OperationID, req.TargetGenerationID, "update active deployment", err)
		}
		if aff, _ := res.RowsAffected(); aff != 1 {
			return nil, commitErr("active_cas", commitPhaseDeploymentCAS, req.OperationID, req.TargetGenerationID, "active CAS affected 0", ErrUpdateCASConflict)
		}
		activeRev = expectedActive + 1
	} else {
		if expectedActive != 0 {
			return nil, commitErr("active_revision_conflict", commitPhaseDeploymentCAS, req.OperationID, req.TargetGenerationID,
				"expected existing active revision but none present", ErrUpdateCASConflict)
		}
		if _, err := tx.Exec(`INSERT INTO active_deployment(id,app_id,db_id,generation_id,revision,updated_at)
			VALUES(1,?,?,?,1,?)`, gen.AppID, gen.DBID, gen.GenerationID, now()); err != nil {
			return nil, commitErr("active_insert", commitPhaseDeploymentCAS, req.OperationID, req.TargetGenerationID, "insert active deployment", err)
		}
		activeRev = 1
	}
	if _, err := tx.Exec(`UPDATE deployment_generations SET phase='committed', committed_at=? WHERE generation_id=?`,
		now(), gen.GenerationID); err != nil {
		return nil, commitErr("generation_phase", commitPhaseDeploymentCAS, req.OperationID, req.TargetGenerationID, "mark generation committed", err)
	}

	// 4) Accepted release sequence CAS in the same transaction. Read/write
	// errors fail closed and roll back the whole decision.
	var acceptedSeq int64
	if req.ExpectedReleaseSeq > 0 {
		if faults != nil && faults.seqCAS != nil {
			return nil, commitErr("seq_cas", commitPhaseSeqCAS, req.OperationID, req.TargetGenerationID,
				"injected seq CAS failure", faults.seqCAS)
		}
		seq, seqErr := acceptReleaseSeqInTx(tx, BuildChannel, req.ExpectedReleaseSeq, req.ReleaseIdentityHash)
		if seqErr != nil {
			return nil, commitErr("seq_cas", commitPhaseSeqCAS, req.OperationID, req.TargetGenerationID, seqErr.Error(), seqErr)
		}
		acceptedSeq = seq
	}

	// 5) Persist the authenticated decision as committed.
	if _, err := tx.Exec(`UPDATE update_commit_decisions
		SET status=?, job_revision=?, active_revision=?, accepted_seq=?, updated_at=?, committed_at=?
		WHERE op_id=?`,
		commitDecisionStatusPointerPending, finalJobRev, activeRev, acceptedSeq, now(), now(), req.OperationID); err != nil {
		return nil, commitErr("decision_update", commitPhaseDecisionTx, req.OperationID, req.TargetGenerationID, "update decision", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, commitErr("tx_commit", commitPhaseDecisionTx, req.OperationID, req.TargetGenerationID, "commit decision transaction", err)
	}
	committed = true

	// 6) Pointer is a recoverable materialized copy after the durable commit.
	existing := &CommitDecisionRow{
		DecisionID: decisionID, OpID: req.OperationID, GenerationID: gen.GenerationID,
		ReleaseIdentityHash: req.ReleaseIdentityHash, ReleaseSeq: req.ExpectedReleaseSeq,
		OwnerIdentity: req.OwnerIdentity, LeaseEpoch: req.LeaseEpoch,
		JobRevision: finalJobRev, ActiveRevision: activeRev, AcceptedSeq: acceptedSeq,
		Status: commitDecisionStatusPointerPending,
	}
	receipt, perr := s.materializeCommitPointer(req, gen, existing)
	if perr != nil {
		// Decision stays durable and pointer_pending; do NOT clear barrier or
		// allow old-app cleanup. Startup reconciliation retries materialization.
		_, _ = ctl.db.Exec(`UPDATE update_commit_decisions SET error=?, updated_at=? WHERE op_id=? AND status=?`,
			perr.Error(), now(), req.OperationID, commitDecisionStatusPointerPending)
		return nil, perr
	}
	s.ClearUpdateMaintenance()
	return receipt, nil
}

func legalCommitSourcePhase(phase string) bool {
	switch phase {
	case jobPhaseSnapshotVerified, jobPhaseCandidateReady, jobPhaseCommitting, jobPhaseCommitted:
		return true
	}
	return false
}

// hashCandidateDBStable samples the live candidate DB hash/size with a short
// retry until two consecutive samples agree. A SQLite WAL checkpoint or
// concurrent business write can change the main file bytes shortly after the
// generation hash was recorded; one transient sample must not be mistaken for
// a foreign/tampered DB. Stability is only a sampling aid: the schema
// fingerprint and candidate-path identity remain the authoritative
// fail-closed gates, and a file that keeps changing until the budget is
// exhausted is still rebindable only when those identity checks pass.
func hashCandidateDBStable(path string) (string, int64, error) {
	const samples = 4
	const settleGap = 20 * time.Millisecond
	var prevHash string
	var prevSize int64
	for i := 0; i < samples; i++ {
		h, sz, err := hashFile(path)
		if err != nil {
			return "", 0, err
		}
		if i > 0 && h == prevHash && sz == prevSize {
			return h, sz, nil
		}
		prevHash, prevSize = h, sz
		if i < samples-1 {
			time.Sleep(settleGap)
		}
	}
	return prevHash, prevSize, nil
}

// materializeCommitPointer writes the active pointer and reads it back,
// verifying the DB file hash/size. It returns a typed pointer error on any
// failure. The control decision has already committed.
func (s *Service) materializeCommitPointer(req CommitRequest, gen *DeploymentGeneration, decision *CommitDecisionRow) (*CommitReceipt, error) {
	if gen == nil || strings.TrimSpace(gen.CandidateDBPath) == "" {
		return nil, commitErr("pointer_missing_db", commitPhasePointerWrite, req.OperationID, req.TargetGenerationID,
			"generation candidate DB path is empty", nil)
	}
	// Serialize against every deployment CAS across processes. Never let an old
	// receipt (or an interrupted repair) move the pointer back a generation.
	if decision == nil || decision.OpID != req.OperationID || decision.GenerationID != gen.GenerationID {
		return nil, commitErr("generation_binding", commitPhasePointerWrite, req.OperationID, req.TargetGenerationID, "missing decision binding", ErrUpdateCASConflict)
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return nil, err
	}
	tx, err := ctl.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	guard, err := tx.Exec(`UPDATE active_deployment SET revision=revision
        WHERE id=1 AND generation_id=? AND revision=? AND app_id=? AND db_id=?
        AND EXISTS (SELECT 1 FROM update_commit_decisions
        WHERE op_id=? AND decision_id=? AND generation_id=? AND active_revision=? AND status IN (?,?))`,
		gen.GenerationID, decision.ActiveRevision, gen.AppID, gen.DBID, decision.OpID, decision.DecisionID, gen.GenerationID,
		decision.ActiveRevision, commitDecisionStatusCommitted, commitDecisionStatusPointerPending)
	if err != nil {
		return nil, err
	}
	if n, e := guard.RowsAffected(); e != nil || n != 1 {
		return nil, commitErr("active_revision_conflict", commitPhasePointerWrite, req.OperationID, gen.GenerationID, "deployment superseded", ErrUpdateCASConflict)
	}
	if err := verifyDBFileIdentity(gen.CandidateDBPath); err != nil {
		return nil, commitErr("pointer_missing_db", commitPhasePointerWrite, req.OperationID, gen.GenerationID, "candidate database unavailable", err)
	}
	if decision.Status == commitDecisionStatusCommitted && s.activePointerMatchesGeneration(gen) {
		return &CommitReceipt{DecisionID: decision.DecisionID, OperationID: decision.OpID, GenerationID: gen.GenerationID, Status: decision.Status, JobRevision: decision.JobRevision, ActiveRevision: decision.ActiveRevision, AcceptedSeq: decision.AcceptedSeq, PointerMaterialized: true, PointerPath: s.Paths.ActiveDBPointer(), PointerSHA256: decision.PointerSHA256, CommittedAt: decision.CommittedAt, IdempotentReplay: true}, nil
	}
	// Check the database before publishing its pointer.
	if gen.DBSHA256 != "" {
		actualHash, actualSize, herr := hashCandidateDBStable(gen.CandidateDBPath)
		if herr != nil {
			return nil, commitErr("pointer_db_hash", commitPhasePointerRead, req.OperationID, req.TargetGenerationID, herr.Error(), herr)
		}
		if !strings.EqualFold(actualHash, gen.DBSHA256) || actualSize != gen.DBSize {
			// The candidate process legitimately opens the copied DB after the
			// generation hash was recorded (SQLite switches the header/WAL mode
			// and may run schema setup on first open). Verify the live schema
			// fingerprint still matches the recorded generation digest before
			// rebinding the pointer to the post-open file bytes. A foreign or
			// tampered DB fails the fingerprint check and stays fail-closed.
			reconciled := false
			if gen.SchemaDigest != "" && sameFilePath(s.Paths.StateDB(), gen.CandidateDBPath) {
				if fingerprint, ferr := s.DatabaseFingerprint(); ferr == nil && strings.EqualFold(fingerprint, gen.SchemaDigest) {
					gen.DBSHA256, gen.DBSize = actualHash, actualSize
					if _, e := tx.Exec(`UPDATE deployment_generations SET db_sha256=?, db_size=? WHERE generation_id=?`, actualHash, actualSize, gen.GenerationID); e != nil {
						return nil, e
					}
					reconciled = true
				}
			}
			if !reconciled && decision.Status == commitDecisionStatusCommitted && s.verifiedRecoverySnapshot(gen, actualHash, actualSize) {
				gen.DBSHA256, gen.DBSize = actualHash, actualSize
				if _, e := tx.Exec(`UPDATE deployment_generations SET db_sha256=?,db_size=? WHERE generation_id=?`, actualHash, actualSize, gen.GenerationID); e != nil {
					return nil, e
				}
				reconciled = true
			}
			if !reconciled {
				return nil, commitErr("pointer_db_hash_mismatch", commitPhasePointerRead, req.OperationID, req.TargetGenerationID,
					fmt.Sprintf("actual=%s/%d expected=%s/%d", actualHash, actualSize, gen.DBSHA256, gen.DBSize), ErrCommitPointerPending)
			}
			// The pointer was written before the post-open hash rebind. Rewrite
			// it with the reconciled hash/size and re-read it so the durable
			// pointer file never keeps a stale pre-open hash.
		}
	}
	pointer := &ActiveDBPointer{
		OperationID:   req.OperationID,
		GenerationID:  gen.GenerationID,
		DBPath:        gen.CandidateDBPath,
		DBSHA256:      gen.DBSHA256,
		DBSize:        gen.DBSize,
		SchemaVersion: gen.SchemaVersion,
	}
	if s.commitFaults != nil && s.commitFaults.pointerWrite != nil {
		return nil, commitErr("pointer_write_failed", commitPhasePointerWrite, req.OperationID, req.TargetGenerationID,
			"injected pointer write failure",
			fmt.Errorf("%w: %v", ErrCommitPointerPending, s.commitFaults.pointerWrite))
	}
	if err := s.writeActiveDBPointer(pointer); err != nil {
		return nil, commitErr("pointer_write_failed", commitPhasePointerWrite, req.OperationID, req.TargetGenerationID,
			err.Error(), fmt.Errorf("%w: %v", ErrCommitPointerPending, err))
	}
	if s.commitFaults != nil && s.commitFaults.pointerAfterWrite != nil {
		if hookErr := s.commitFaults.pointerAfterWrite(s.Paths.ActiveDBPointer()); hookErr != nil {
			return nil, commitErr("pointer_write_failed", commitPhasePointerWrite, req.OperationID, req.TargetGenerationID,
				"post-write pointer fault hook: "+hookErr.Error(),
				fmt.Errorf("%w: %v", ErrCommitPointerPending, hookErr))
		}
	}

	// Readback: the file must parse, point at the same generation/path and
	// the on-disk DB bytes must match the recorded hash.
	if s.commitFaults != nil && s.commitFaults.pointerReadback != nil {
		return nil, commitErr("pointer_readback_failed", commitPhasePointerRead, req.OperationID, req.TargetGenerationID,
			"injected pointer readback failure",
			fmt.Errorf("%w: %v", ErrCommitPointerPending, s.commitFaults.pointerReadback))
	}
	raw, err := readActivePointerFile(s.Paths.ActiveDBPointer())
	if err != nil {
		return nil, commitErr("pointer_readback_failed", commitPhasePointerRead, req.OperationID, req.TargetGenerationID,
			"read pointer after write: "+err.Error(),
			fmt.Errorf("%w: %v", ErrCommitPointerPending, err))
	}
	var readback ActiveDBPointer
	if err := json.Unmarshal(raw, &readback); err != nil {
		return nil, commitErr("pointer_readback_corrupt", commitPhasePointerRead, req.OperationID, req.TargetGenerationID,
			err.Error(), fmt.Errorf("%w: %v", ErrCommitPointerPending, err))
	}
	if readback.OperationID != req.OperationID || readback.GenerationID != gen.GenerationID || !sameFilePath(readback.DBPath, gen.CandidateDBPath) || !strings.EqualFold(readback.DBSHA256, gen.DBSHA256) || readback.DBSize != gen.DBSize || readback.SchemaVersion != gen.SchemaVersion {
		return nil, commitErr("pointer_readback_mismatch", commitPhasePointerRead, req.OperationID, req.TargetGenerationID,
			fmt.Sprintf("readback gen=%s path=%s", readback.GenerationID, readback.DBPath), ErrCommitPointerPending)
	}
	if _, err := tx.Exec(`UPDATE update_commit_decisions SET pointer_path=?, pointer_sha256=?, status=?, error='', updated_at=? WHERE op_id=?`,
		s.Paths.ActiveDBPointer(), gen.DBSHA256, commitDecisionStatusCommitted, now(), req.OperationID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &CommitReceipt{
		DecisionID:          decision.DecisionID,
		OperationID:         req.OperationID,
		GenerationID:        gen.GenerationID,
		Status:              commitDecisionStatusCommitted,
		JobRevision:         decision.JobRevision,
		ActiveRevision:      decision.ActiveRevision,
		AcceptedSeq:         decision.AcceptedSeq,
		PointerPath:         s.Paths.ActiveDBPointer(),
		PointerSHA256:       gen.DBSHA256,
		PointerMaterialized: true,
		CommittedAt:         now(),
	}, nil
}

// FinalizeLegacyUpdateCandidate closes the only compatibility gap left by
// update scripts generated before 0.2.31: those scripts never call
// /api/update/commit because the endpoint did not exist yet. When the new
// candidate was launched by such an old script (source_version < 0.2.31), a
// healthy candidate self-finalizes the durable commit transaction at startup,
// before it publishes the ready file. Updates from 0.2.31+ return false here
// and continue to require the script's explicit authenticated commit call.
func (s *Service) FinalizeLegacyUpdateCandidate(operationID string) (bool, error) {
	opID := strings.TrimSpace(operationID)
	if s == nil || opID == "" {
		return false, nil
	}
	ctl, err := s.UpdateControl()
	if err != nil || ctl == nil {
		return false, nil
	}
	job, err := ctl.GetJob(opID)
	if err != nil || job == nil {
		return false, nil
	}
	source := normalizeVersion(job.SourceVersion)
	if source == "" || !versionNewer("0.2.31", source) {
		return false, nil
	}
	if restored, rerr := s.restoreLegacyNSISInstallerAssets(job); rerr != nil {
		_ = ctl.AppendEvent(opID, "error", "restore legacy NSIS installer assets failed: "+rerr.Error())
		return false, rerr
	} else if restored {
		_ = ctl.AppendEvent(opID, "info", "restored NSIS installer-owned root artifacts from the job-bound 0.2.30 update backup")
	}
	if existing, derr := ctl.GetCommitDecision(opID); derr == nil && existing != nil {
		if existing.Status == commitDecisionStatusCommitted {
			// R34-02: a durable committed decision is not sufficient by itself.
			// The recoverable active pointer must exist, parse and bind the
			// same generation and candidate DB path. If it is missing, corrupt
			// or bound elsewhere, idempotently re-materialize through the
			// committed-decision replay path (which never re-runs job/active/seq
			// CAS). A repair error propagates so ready fails closed and the
			// legacy 0.2.30 script cannot treat the update as a clean success.
			if rerr := s.ensureCommittedDecisionPointer(opID, existing); rerr != nil {
				return false, rerr
			}
			return true, nil
		}
		// pointer_pending / authenticated decisions fall through to the
		// idempotent commit replay below.
	}
	var cerr error
	if s.candidateBinding != nil && s.candidateBinding.OperationID == opID {
		_, cerr = s.CommitCandidateControlled(*s.candidateBinding)
	} else {
		_, cerr = s.CommitCandidateFromReady(CommitRequest{OperationID: opID})
	}
	if cerr != nil {
		return false, cerr
	}
	if ctl != nil {
		_ = ctl.AppendEvent(opID, "info", "legacy update script (source "+job.SourceVersion+") detected; candidate self-committed before ready")
	}
	return true, nil
}

// activePointerMatchesGeneration verifies the materialized active pointer
// exists, parses and binds the committed generation and its candidate DB path.
// It deliberately does not require an exact DB hash: SQLite WAL checkpoints
// and concurrent writes can change file bytes after the generation hash was
// recorded, and schema fingerprint/path identity is the live safety gate.
func (s *Service) activePointerMatchesGeneration(gen *DeploymentGeneration) bool {
	if s == nil || gen == nil || strings.TrimSpace(gen.CandidateDBPath) == "" {
		return false
	}
	ptr, _, err := resolvePointerStrict(s.Paths.Roaming)
	if err != nil || ptr == nil {
		return false
	}
	if strings.TrimSpace(ptr.GenerationID) == "" || ptr.GenerationID != gen.GenerationID {
		return false
	}
	if !sameFilePath(ptr.DBPath, gen.CandidateDBPath) {
		return false
	}
	return true
}

// ensureCommittedDecisionPointer repairs the recoverable active pointer for a
// decision that is already durable-committed. It returns nil when the pointer
// is valid, or after a successful idempotent replay materialization; any
// materialization/readback failure is returned and must fail the legacy
// finalize. The replay entry point never re-runs the job/active/seq CAS and does
// not rewrite the durable decision semantics.
func (s *Service) ensureCommittedDecisionPointer(opID string, decision *CommitDecisionRow) error {
	if decision == nil {
		return commitErr("pointer_generation_missing", commitPhasePointerRead, opID, "",
			"committed decision row is missing", nil)
	}
	ctl, err := s.UpdateControl()
	if err != nil || ctl == nil {
		return commitErr("control_db", commitPhasePointerRead, opID, decision.GenerationID,
			"update control unavailable while verifying pointer", err)
	}
	gen, gerr := ctl.GetGeneration(decision.GenerationID)
	if gerr != nil || gen == nil {
		return commitErr("pointer_generation_missing", commitPhasePointerRead, opID, decision.GenerationID,
			"load committed generation for pointer verification", gerr)
	}
	if s.activePointerMatchesGeneration(gen) {
		return nil
	}

	if _, merr := s.CommitCandidateFromReady(CommitRequest{OperationID: opID}); merr != nil {
		return merr
	}
	if !s.activePointerMatchesGeneration(gen) {
		return commitErr("pointer_readback_mismatch", commitPhasePointerRead, opID, gen.GenerationID,
			"active pointer still missing, corrupt or bound to a different generation after idempotent repair",
			ErrCommitPointerPending)
	}
	return nil
}

// reconcileCommitDecisions is the startup repair loop. For every durable
// decision whose pointer was not materialized (or whose pointer is stale),
// it rewrites the recoverable pointer from the committed generation and
// verifies it. It never deletes the old application and never silently
// falls back to the default database.
func (s *Service) reconcileCommitDecisions() {
	if s == nil {
		return
	}
	ctl, err := s.UpdateControl()
	if err != nil || ctl == nil {
		return
	}
	pending, err := ctl.ListPendingCommitDecisions()
	if err != nil || len(pending) == 0 {
		return
	}
	for _, d := range pending {
		if d.Status == commitDecisionStatusAuthenticated {
			// A transaction that committed the decision row cannot leave it
			// authenticated unless the process died between the final UPDATE
			// and commit (impossible) or the row was inserted outside a tx.
			// Conservative: leave it for explicit retry rather than guessing.
			_ = ctl.AppendEvent(d.OpID, "warn", "commit decision in authenticated state requires explicit retry")
			continue
		}
		active, aerr := ctl.GetActiveDeployment()
		if aerr != nil || active == nil {
			continue
		}
		if active.Revision != d.ActiveRevision || active.GenerationID != d.GenerationID {
			if active.Revision > d.ActiveRevision {
				_, _ = ctl.db.Exec(`UPDATE update_commit_decisions SET status='superseded',updated_at=? WHERE op_id=? AND status=? AND active_revision<?`, now(), d.OpID, commitDecisionStatusPointerPending, active.Revision)
			}
			continue
		}
		gen, gerr := ctl.GetGeneration(d.GenerationID)
		if gerr != nil || gen == nil {
			_ = ctl.AppendEvent(d.OpID, "error", "startup pointer repair: generation missing")
			continue
		}
		req := CommitRequest{
			OperationID:         d.OpID,
			TargetGenerationID:  d.GenerationID,
			ReleaseIdentityHash: d.ReleaseIdentityHash,
			ExpectedReleaseSeq:  d.ReleaseSeq,
			OwnerIdentity:       d.OwnerIdentity,
			LeaseEpoch:          d.LeaseEpoch,
			JobRevision:         d.JobRevision,
			ExpectedActiveRev:   d.ActiveRevision,
		}
		if _, merr := s.materializeCommitPointer(req, gen, d); merr != nil {
			_ = ctl.AppendEvent(d.OpID, "error", "startup pointer repair failed: "+merr.Error())
		}
	}
}

// SetCommitFaults installs (or clears with nil) fault injection. Test-only
// seam; production never sets it.
func (s *Service) SetCommitFaults(f *commitFaultInjector) {
	if s == nil {
		return
	}
	s.commitFaults = f
}
