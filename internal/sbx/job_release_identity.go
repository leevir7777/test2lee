package sbx

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// A03: per-job immutable release identity and strongly monotonic accepted
// sequence.
//
// The mutable release cache / discovery feed must never be the authorization
// source for an in-flight job. Once an update job is bound to a verified
// ReleaseIdentity, every Download/Stage/Apply/Commit reads that row. A later
// Check (download A, then discover B) can only create a NEW job; it cannot
// rewrite the old job's version, commit, seq, key, envelope or hashes.

// ErrJobIdentityMismatch means a bound job's immutable identity differs from
// the identity a caller tried to apply/commit.
var ErrJobIdentityMismatch = errors.New("更新作业绑定的 release identity 与请求不一致")

// ErrSeqReplay means the accepted sequence would move backwards or a same
// sequence carries a different release digest.
var ErrSeqReplay = errors.New("accepted release sequence 回退或同 seq 不同 digest")

// JobReleaseIdentityRow is the durable immutable identity bound to one job.
type JobReleaseIdentityRow struct {
	JobID          string
	IdentityHash   string
	Version        string
	GitCommit      string
	KeyID          string
	ReleaseSeq     int64
	ZIPURL         string
	ZIPSHA256      string
	ZIPSize        int64
	ManifestSHA256 string
	EnvelopeSHA256 string
	MinUpdater     string
	EnvelopeJSON   string
	SignatureHex   string
	IdentityJSON   string
	BoundAt        string
}

func ensureJobIdentitySchema(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS job_release_identities (
		job_id TEXT PRIMARY KEY,
		identity_hash TEXT NOT NULL DEFAULT '',
		version TEXT NOT NULL DEFAULT '',
		git_commit TEXT NOT NULL DEFAULT '',
		key_id TEXT NOT NULL DEFAULT '',
		release_seq INTEGER NOT NULL DEFAULT 0,
		zip_url TEXT NOT NULL DEFAULT '',
		zip_sha256 TEXT NOT NULL DEFAULT '',
		zip_size INTEGER NOT NULL DEFAULT 0,
		manifest_sha256 TEXT NOT NULL DEFAULT '',
		envelope_sha256 TEXT NOT NULL DEFAULT '',
		min_updater TEXT NOT NULL DEFAULT '',
		envelope_json TEXT NOT NULL DEFAULT '',
		signature_hex TEXT NOT NULL DEFAULT '',
		identity_json TEXT NOT NULL DEFAULT '',
		bound_at TEXT NOT NULL DEFAULT ''
	)`)
	return err
}

// BindJobReleaseIdentity binds the verified identity to a job exactly once.
// A repeated bind with the same canonical hash is idempotent; a different
// hash is a hard mismatch and never overwrites the immutable row.
func (c *UpdateControlDB) BindJobReleaseIdentity(jobID string, id *ReleaseIdentity) (*JobReleaseIdentityRow, error) {
	if c == nil || jobID == "" || id == nil {
		return nil, errors.New("job id and release identity are required")
	}
	hash := CanonicalReleaseIdentityHash(id)
	if hash == "" {
		return nil, errors.New("release identity hash is empty")
	}
	identityJSON, err := json.Marshal(id)
	if err != nil {
		return nil, fmt.Errorf("marshal job identity: %w", err)
	}
	envelopeHash := sha256Hex(id.EnvelopeBytes)
	sigHex := hex.EncodeToString(id.Signature)
	now := now()

	existing, _ := c.GetJobReleaseIdentity(jobID)
	if existing != nil {
		if strings.EqualFold(existing.IdentityHash, hash) {
			return existing, nil
		}
		return nil, fmt.Errorf("%w: job=%s existing=%s new=%s", ErrJobIdentityMismatch, jobID, existing.IdentityHash, hash)
	}

	_, err = c.db.Exec(`INSERT INTO job_release_identities
		(job_id,identity_hash,version,git_commit,key_id,release_seq,zip_url,zip_sha256,zip_size,
		manifest_sha256,envelope_sha256,min_updater,envelope_json,signature_hex,identity_json,bound_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		jobID, hash, id.Version, id.GitCommit, id.KeyID, id.ReleaseSeq, id.ZIPURL, id.ZIPSHA256, id.ZIPSize,
		id.ManifestSHA256, envelopeHash, minUpdaterFromIdentity(id), string(id.EnvelopeBytes), sigHex,
		string(identityJSON), now)
	if err != nil {
		return nil, err
	}
	return c.GetJobReleaseIdentity(jobID)
}

// GetJobReleaseIdentity loads the immutable bound identity row.
func (c *UpdateControlDB) GetJobReleaseIdentity(jobID string) (*JobReleaseIdentityRow, error) {
	var r JobReleaseIdentityRow
	err := c.db.QueryRow(`SELECT job_id,identity_hash,version,git_commit,key_id,release_seq,zip_url,zip_sha256,zip_size,
		manifest_sha256,envelope_sha256,min_updater,envelope_json,signature_hex,identity_json,bound_at
		FROM job_release_identities WHERE job_id=?`, jobID).Scan(
		&r.JobID, &r.IdentityHash, &r.Version, &r.GitCommit, &r.KeyID, &r.ReleaseSeq, &r.ZIPURL, &r.ZIPSHA256,
		&r.ZIPSize, &r.ManifestSHA256, &r.EnvelopeSHA256, &r.MinUpdater, &r.EnvelopeJSON, &r.SignatureHex,
		&r.IdentityJSON, &r.BoundAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// JobBoundReleaseIdentity reconstructs the ReleaseIdentity from the durable
// job binding. It returns nil when the job has no immutable identity (legacy
// pre-A03 job). The caller must still verify signatures at apply/commit.
func (c *UpdateControlDB) JobBoundReleaseIdentity(jobID string) (*ReleaseIdentity, *JobReleaseIdentityRow, error) {
	row, err := c.GetJobReleaseIdentity(jobID)
	if err != nil {
		return nil, nil, err
	}
	if row == nil {
		return nil, nil, nil
	}
	var id ReleaseIdentity
	if err := json.Unmarshal([]byte(row.IdentityJSON), &id); err != nil {
		return nil, row, fmt.Errorf("unmarshal bound job identity: %w", err)
	}
	if !strings.EqualFold(CanonicalReleaseIdentityHash(&id), row.IdentityHash) {
		return nil, row, fmt.Errorf("%w: stored identity hash does not match reconstructed bytes", ErrJobIdentityMismatch)
	}
	return &id, row, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// acceptReleaseSeqInTx performs the monotonic accepted-sequence CAS inside
// an already-open transaction. It fails closed on any read/write error.
//
// Semantics:
//   - newSeq < current: ErrSeqReplay;
//   - newSeq == current: idempotent only when the digest matches (or no
//     digest was recorded for a legacy seq); a different digest is rejected;
//   - newSeq > current: update seq + digest in one write.
//
// It returns the resulting accepted sequence and whether the row changed.
func acceptReleaseSeqInTx(tx *sql.Tx, channel string, newSeq int64, digest string) (int64, error) {
	if tx == nil {
		return 0, errors.New("nil transaction")
	}
	if strings.TrimSpace(channel) == "" {
		return 0, errors.New("channel required")
	}
	seqKey := "accepted_release_seq:" + channel
	digestKey := "accepted_release_digest:" + channel

	var current int64
	var currentDigest string
	row := tx.QueryRow(`SELECT value FROM update_meta WHERE key=?`, seqKey)
	if err := row.Scan(&current); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("read accepted seq: %w", err)
		}
		current = 0
	}
	drow := tx.QueryRow(`SELECT value FROM update_meta WHERE key=?`, digestKey)
	if err := drow.Scan(&currentDigest); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("read accepted digest: %w", err)
		}
		currentDigest = ""
	}

	if newSeq < current {
		return current, fmt.Errorf("%w: new=%d current=%d", ErrSeqReplay, newSeq, current)
	}
	if newSeq == current {
		if digest != "" && currentDigest != "" && !strings.EqualFold(digest, currentDigest) {
			return current, fmt.Errorf("%w: same seq %d with different digest", ErrSeqReplay, newSeq)
		}
		return current, nil
	}

	// newSeq > current: conditional UPDATE/INSERT so a concurrent writer
	// cannot move the sequence backwards or overwrite a newer value.
	res, err := tx.Exec(`INSERT INTO update_meta(key,value,updated_at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
		WHERE CAST(update_meta.value AS INTEGER) < ?`,
		seqKey, fmt.Sprintf("%d", newSeq), now(), newSeq)
	if err != nil {
		return 0, fmt.Errorf("write accepted seq: %w", err)
	}
	if aff, _ := res.RowsAffected(); aff != 1 {
		// The WHERE predicate rejected a concurrent higher value.
		var race int64
		_ = tx.QueryRow(`SELECT value FROM update_meta WHERE key=?`, seqKey).Scan(&race)
		return race, fmt.Errorf("%w: seq CAS lost race, current=%d", ErrSeqReplay, race)
	}
	if digest != "" {
		if _, err := tx.Exec(`INSERT INTO update_meta(key,value,updated_at) VALUES(?,?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
			digestKey, digest, now()); err != nil {
			return 0, fmt.Errorf("write accepted digest: %w", err)
		}
	}
	return newSeq, nil
}

// AcceptReleaseSeqCAS is the standalone (non-commit-tx) form used by paths
// that only record acceptance. It opens its own transaction and fails closed.
func (c *UpdateControlDB) AcceptReleaseSeqCAS(channel string, newSeq int64, digest string) (int64, bool, error) {
	// Read the previous value BEFORE opening the transaction. The control
	// DB is configured with a single connection; querying through c.db
	// after Begin would block waiting for the connection held by tx.
	before, _ := c.AcceptedReleaseSeq(channel)
	tx, err := c.db.Begin()
	if err != nil {
		return before, false, err
	}
	defer func() { _ = tx.Rollback() }()
	got, err := acceptReleaseSeqInTx(tx, channel, newSeq, digest)
	if err != nil {
		return before, false, err
	}
	changed := got != before
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return got, changed, nil
}

// markReleaseAcceptedFromIdentity records acceptance only through the
// monotonic CAS. It returns the resulting sequence and any error; callers
// must not treat a read/write failure as success.
func (s *Service) markReleaseAcceptedFromIdentity(id *ReleaseIdentity) (int64, error) {
	if s == nil || id == nil || id.ReleaseSeq <= 0 {
		return 0, nil
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return 0, err
	}
	digest := CanonicalReleaseIdentityHash(id)
	seq, _, err := ctl.AcceptReleaseSeqCAS(BuildChannel, id.ReleaseSeq, digest)
	return seq, err
}
