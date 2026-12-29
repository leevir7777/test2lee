package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrUpdateLockCorrupt means an existing lock cannot be parsed or its owner
// identity cannot be trusted. It must never be silently deleted and treated
// as free.
var ErrUpdateLockCorrupt = errors.New("更新锁元数据损坏，拒绝自动抢占；请人工确认后处理")

const (
	updateReleaseCacheKey = "app_release_cache"
	updateJobsKey         = "app_update_jobs"
	updateLeaseDuration   = 24 * time.Hour
)

func lockOwnerAlive(meta updateLockRecord) bool {
	if meta.PID <= 0 || !processAlive(meta.PID) {
		return false
	}
	if meta.ProcessCreatedAt > 0 {
		return processCreationUnix(meta.PID) == meta.ProcessCreatedAt
	}
	return true
}

// lockOwnerFenceMatches confirms a re-entering operation is the same physical
// owner: same PID and, when the lock carries a start-time fence, the same
// process creation time. Legacy locks without a timestamp fall back to PID
// identity only.
func lockOwnerFenceMatches(existing updateLockRecord, op *UpdateOperation) bool {
	if op == nil || existing.PID != op.PID {
		return false
	}
	if existing.ProcessCreatedAt == 0 || op.ProcessCreatedAt == 0 {
		return true
	}
	return existing.ProcessCreatedAt == op.ProcessCreatedAt
}

func publishUpdateLock(path string, meta updateLockRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if meta.CreatedAt == "" {
		meta.CreatedAt = now()
	}
	if meta.ExpiresAt == "" {
		meta.ExpiresAt = time.Now().Add(updateLeaseDuration).UTC().Format(time.RFC3339)
	}
	b, err := jsonMarshalLock(meta)
	if err != nil {
		return err
	}
	tmp := path + ".tmp-" + randomHex(8)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	// Hard-link publish is atomic and fails if the lock already exists. The
	// temporary file is fully written before the link is visible, so readers
	// never observe an empty/O_EXCL creation window.
	if err := os.Link(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(tmp)
	return nil
}

// replaceUpdateLock atomically replaces an existing owner-valid lock. It is
// used by lease renewal; hard-link creation must not be reused for an
// already-existing path because os.Link fails with EEXIST.
func replaceUpdateLock(path string, meta updateLockRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if meta.CreatedAt == "" {
		meta.CreatedAt = now()
	}
	if meta.ExpiresAt == "" {
		meta.ExpiresAt = time.Now().Add(updateLeaseDuration).UTC().Format(time.RFC3339)
	}
	b, err := jsonMarshalLock(meta)
	if err != nil {
		return err
	}
	tmp := path + ".tmp-" + randomHex(8)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func jsonMarshalLock(meta updateLockRecord) ([]byte, error) {
	return json.Marshal(struct {
		PID              int    `json:"pid"`
		ProcessCreatedAt int64  `json:"process_created_at,omitempty"`
		CreatedAt        string `json:"created_at"`
		LeaseID          string `json:"lease_id,omitempty"`
		OperationID      string `json:"operation_id"`
		Phase            string `json:"phase"`
		WaitPID          int    `json:"wait_pid,omitempty"`
		ExpiresAt        string `json:"expires_at,omitempty"`
		OwnerIdentity    string `json:"owner_identity,omitempty"`
		Epoch            int64  `json:"epoch,omitempty"`
	}{
		PID: meta.PID, ProcessCreatedAt: meta.ProcessCreatedAt, CreatedAt: meta.CreatedAt,
		LeaseID: meta.LeaseID, OperationID: meta.OperationID, Phase: meta.Phase,
		WaitPID: meta.WaitPID, ExpiresAt: meta.ExpiresAt,
		OwnerIdentity: meta.OwnerIdentity, Epoch: meta.Epoch,
	})
}

func parseUpdateLockFile(raw []byte) (updateLockRecord, error) {
	var meta updateLockRecord
	if err := json.Unmarshal(raw, &meta); err != nil {
		// Versions before the operation/lease metadata wrote a bare PID.
		// That legacy format is recognizable; arbitrary malformed bytes are
		// still treated as corrupt and are never silently removed.
		if pid, pidErr := strconv.Atoi(strings.TrimSpace(string(raw))); pidErr == nil && pid > 0 {
			return updateLockRecord{PID: pid, OperationID: "legacy-pid"}, nil
		}
		return meta, fmt.Errorf("%w: %v", ErrUpdateLockCorrupt, err)
	}
	if meta.PID <= 0 {
		return meta, fmt.Errorf("%w: pid missing", ErrUpdateLockCorrupt)
	}
	if meta.OperationID == "" {
		return meta, fmt.Errorf("%w: operation_id missing", ErrUpdateLockCorrupt)
	}
	return meta, nil
}

// syncUpdateLockFence atomically writes the post-claim owner identity and
// lease epoch into the existing lock record. The lock is first acquired with
// the operation's initial epoch; claiming the durable job lease increments the
// epoch, and the updater handoff script compares the lock epoch with the
// expected (claimed) epoch before touching any files.
func (s *Service) syncUpdateLockFence(opID, leaseID, owner string, epoch int64) error {
	if opID == "" || epoch <= 0 {
		return errors.New("invalid update lock fence")
	}
	path := s.updateLockPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	meta, err := parseUpdateLockFile(raw)
	if err != nil {
		return err
	}
	if meta.OperationID != opID || (leaseID != "" && meta.LeaseID != leaseID) {
		return errors.New("更新锁不属于当前操作，拒绝同步围栏")
	}
	if !lockOwnerAlive(meta) {
		return errors.New("更新锁所有者进程已退出，拒绝同步围栏")
	}
	meta.OwnerIdentity = owner
	meta.Epoch = epoch
	meta.ExpiresAt = time.Now().Add(updateLeaseDuration).UTC().Format(time.RFC3339)
	return replaceUpdateLock(path, meta)
}

// RenewUpdateLock extends the lease only for the same operation/lease owner.
func (s *Service) RenewUpdateLock(opID, leaseID string) error {
	path := s.updateLockPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	meta, err := parseUpdateLockFile(raw)
	if err != nil {
		return err
	}
	if meta.OperationID != opID || (leaseID != "" && meta.LeaseID != leaseID) {
		return errors.New("更新锁租约不属于当前操作")
	}
	if !lockOwnerAlive(meta) {
		return errors.New("更新锁所有者进程已退出，拒绝续期；应由接管流程重新获取")
	}
	meta.ExpiresAt = time.Now().Add(updateLeaseDuration).UTC().Format(time.RFC3339)
	return replaceUpdateLock(path, meta)
}

func (s *Service) releaseUpdateLockLease(opID, leaseID string) {
	path := s.updateLockPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	meta, err := parseUpdateLockFile(raw)
	if err != nil {
		// Corrupt lock is deliberately retained for manual inspection.
		return
	}
	if meta.OperationID != opID {
		return
	}
	if leaseID != "" && meta.LeaseID != "" && meta.LeaseID != leaseID {
		return
	}
	_ = os.Remove(path)
}

// CompareAndSetUpdateOpPhase updates the journal only when the caller's
// expected revision is current. It returns the updated operation or an
// ErrInvalid conflict.
func (s *Service) CompareAndSetUpdateOpPhase(op *UpdateOperation, expectedRevision int64, phase, errText string) error {
	if op == nil || op.ID == "" {
		return errors.New("update operation is required")
	}
	casLock := updateOpCASLock(op.ID)
	casLock.Lock()
	defer casLock.Unlock()
	current, err := s.loadUpdateOp(op.ID)
	if err != nil {
		return err
	}
	if current.Revision != expectedRevision {
		return fmt.Errorf("%w: journal revision conflict: expected %d, actual %d", ErrInvalid, expectedRevision, current.Revision)
	}
	current.Phase = phase
	if errText != "" {
		current.Error = errText
	}
	if phase == "committed" {
		current.Committed = true
	}
	current.Revision++
	if err := s.saveUpdateOp(current); err != nil {
		return err
	}
	*op = *current
	return nil
}

// LoadReleaseCache reads only the checked-release fields. It never contains
// active download/apply/rollback job state.
func (s *Service) LoadReleaseCache() UpdateInfo {
	var info UpdateInfo
	if raw, err := s.Store.Setting(updateReleaseCacheKey); err == nil && raw != "" {
		_ = jsonUnmarshalStrict([]byte(raw), &info)
	}
	return info
}

func (s *Service) saveReleaseCache(info UpdateInfo) error {
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(updateReleaseCacheKey, string(b))
}

// mergeReleaseCache preserves active update-job fields while refreshing the
// release metadata returned by CheckUpdate.
func mergeReleaseCache(job, release UpdateInfo) UpdateInfo {
	out := release
	active := job.State == "downloading" || job.State == "downloaded" || job.State == "staged" ||
		job.State == "applying" || job.State == "rollback_ready" || job.State == "rolling_back" ||
		job.OperationID != "" || job.ApplyOpID != "" || job.RollbackOpID != ""
	if active {
		out.State = job.State
		out.Error = job.Error
		out.StagedPath = job.StagedPath
		out.SHA256 = job.SHA256
		out.DownloadURL = job.DownloadURL
		out.Size = job.Size
		out.AssetName = job.AssetName
		out.BackupPath = job.BackupPath
		out.OperationID = job.OperationID
		out.ApplyOpID = job.ApplyOpID
		out.RollbackOpID = job.RollbackOpID
		out.CandidateDir = job.CandidateDir
		out.DBBackupPath = job.DBBackupPath
		out.DBSnapshotMetaPath = job.DBSnapshotMetaPath
		out.DBGenerationID = job.DBGenerationID
		out.DBRestorePolicy = job.DBRestorePolicy
		out.DBRestoreConfirmed = job.DBRestoreConfirmed
		out.DBConfirmToken = job.DBConfirmToken
		out.DBMigrationVersion = job.DBMigrationVersion
		out.DBSnapshotCreatedAt = job.DBSnapshotCreatedAt
		out.DBDataScope = job.DBDataScope
		out.DBCurrentDataBackupDir = job.DBCurrentDataBackupDir
		out.DBRestoreStatus = job.DBRestoreStatus
		out.DBRestoreWarning = job.DBRestoreWarning
		out.MainSHA256 = job.MainSHA256
		out.GitCommit = firstNonEmpty(job.GitCommit, release.GitCommit)
		out.RollbackTargetVersion = job.RollbackTargetVersion
		out.RollbackStartedAt = job.RollbackStartedAt
		// A03: an in-flight job owns its immutable trust identity. A newer
		// discovery/Check response must not overwrite the key id, accepted
		// sequence, manifest hash or envelope path of the artifact the job
		// already downloaded and is applying. Non-trust display metadata
		// (LatestVersion/notes) may still refresh below; these trust fields
		// are never taken from the fresh release.
		out.Trusted = job.Trusted
		if job.TrustStatus != "" {
			out.TrustStatus = job.TrustStatus
		}
		if job.TrustReason != "" {
			out.TrustReason = job.TrustReason
		}
		if job.ReleaseKeyID != "" {
			out.ReleaseKeyID = job.ReleaseKeyID
		}
		if job.ReleaseSeq != 0 {
			out.ReleaseSeq = job.ReleaseSeq
		}
		if job.ManifestSHA256 != "" {
			out.ManifestSHA256 = job.ManifestSHA256
		}
		if job.EnvelopePath != "" {
			out.EnvelopePath = job.EnvelopePath
		}
		if job.EnvelopeSigPath != "" {
			out.EnvelopeSigPath = job.EnvelopeSigPath
		}
	}
	// DB rollback audit fields are job-owned and must survive release-cache
	// merging even when the operation has not yet been marked active.
	out.DBBackupPath = firstNonEmpty(out.DBBackupPath, job.DBBackupPath)
	out.DBSnapshotMetaPath = firstNonEmpty(out.DBSnapshotMetaPath, job.DBSnapshotMetaPath)
	out.DBRestorePolicy = firstNonEmpty(out.DBRestorePolicy, job.DBRestorePolicy)
	out.DBConfirmToken = firstNonEmpty(out.DBConfirmToken, job.DBConfirmToken)
	out.DBMigrationVersion = firstNonEmpty(out.DBMigrationVersion, job.DBMigrationVersion)
	out.DBSnapshotCreatedAt = firstNonEmpty(out.DBSnapshotCreatedAt, job.DBSnapshotCreatedAt)
	out.DBDataScope = firstNonEmpty(out.DBDataScope, job.DBDataScope)
	out.DBCurrentDataBackupDir = firstNonEmpty(out.DBCurrentDataBackupDir, job.DBCurrentDataBackupDir)
	out.DBRestoreStatus = firstNonEmpty(out.DBRestoreStatus, job.DBRestoreStatus)
	out.DBRestoreWarning = firstNonEmpty(out.DBRestoreWarning, job.DBRestoreWarning)
	out.DBGenerationID = firstNonEmpty(out.DBGenerationID, job.DBGenerationID)
	if job.DBRestoreConfirmed {
		out.DBRestoreConfirmed = true
	}
	// Legacy/directly-persisted job records may contain release discovery
	// fields before the cache split. The release cache remains authoritative
	// when it has a value; the job copy only fills absent fields.
	if !out.Available {
		out.Available = job.Available
	}
	if out.LatestVersion == "" {
		out.LatestVersion = job.LatestVersion
	}
	if out.DownloadURL == "" {
		out.DownloadURL = job.DownloadURL
	}
	if out.SHA256 == "" {
		out.SHA256 = job.SHA256
	}
	if out.AssetName == "" {
		out.AssetName = job.AssetName
	}
	if out.Size == 0 {
		out.Size = job.Size
	}
	if out.ReleaseURL == "" {
		out.ReleaseURL = job.ReleaseURL
	}
	if out.PublishedAt == "" {
		out.PublishedAt = job.PublishedAt
	}
	if out.CheckedAt == "" {
		out.CheckedAt = job.CheckedAt
	}
	if out.Source == "" {
		out.Source = job.Source
	}
	if out.Notes == "" {
		out.Notes = job.Notes
	}
	if out.CurrentVersion == "" {
		out.CurrentVersion = BuildVersion
	}
	return out
}

func jsonUnmarshalStrict(b []byte, v any) error {
	return json.Unmarshal(b, v)
}
