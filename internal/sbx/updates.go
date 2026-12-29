package sbx

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UpdateInfo is the result of checking the configured release channel.
type UpdateInfo struct {
	DownloadedBytes int64  `json:"downloaded_bytes,omitempty"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	Available       bool   `json:"available"`
	Notes           string `json:"notes,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Size            int64  `json:"size,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	CheckedAt       string `json:"checked_at,omitempty"`
	Source          string `json:"source,omitempty"`
	State           string `json:"state"` // idle | available | downloaded | staged | error
	StagedPath      string `json:"staged_path,omitempty"`
	BackupPath      string `json:"backup_path,omitempty"`
	Error           string `json:"error,omitempty"`
	// Rollback bookkeeping: the version we were rolling back to and when the
	// rollback started, so an interrupted rollback can be reconciled against
	// the version actually running and the rollback log.
	RollbackTargetVersion string `json:"rollback_target_version,omitempty"`
	RollbackStartedAt     string `json:"rollback_started_at,omitempty"`
	RollbackOpID          string `json:"rollback_op_id,omitempty"`
	ApplyOpID             string `json:"apply_op_id,omitempty"`
	// P0-05 transaction fields.
	OperationID            string `json:"operation_id,omitempty"`
	GitCommit              string `json:"git_commit,omitempty"`
	CandidateDir           string `json:"candidate_dir,omitempty"`
	DBBackupPath           string `json:"db_backup_path,omitempty"`
	DBSnapshotMetaPath     string `json:"db_snapshot_meta_path,omitempty"`
	DBRestorePolicy        string `json:"db_restore_policy,omitempty"`
	DBRestoreConfirmed     bool   `json:"db_restore_confirmed,omitempty"`
	DBConfirmToken         string `json:"db_confirm_token,omitempty"`
	DBMigrationVersion     string `json:"db_migration_version,omitempty"`
	DBSnapshotCreatedAt    string `json:"db_snapshot_created_at,omitempty"`
	DBDataScope            string `json:"db_data_scope,omitempty"`
	DBCurrentDataBackupDir string `json:"db_current_data_backup_dir,omitempty"`
	DBRestoreStatus        string `json:"db_restore_status,omitempty"`
	DBRestoreWarning       string `json:"db_restore_warning,omitempty"`
	MainSHA256             string `json:"main_sha256,omitempty"`
	// F01/F02/F03 immutable trusted identity and transaction fields.
	Trusted             bool   `json:"trusted,omitempty"`
	LegacyMigration     bool   `json:"legacy_migration,omitempty"`
	ReleaseKeyID        string `json:"release_key_id,omitempty"`
	ReleaseSeq          int64  `json:"release_seq,omitempty"`
	ManifestSHA256      string `json:"manifest_sha256,omitempty"`
	EnvelopePath        string `json:"envelope_path,omitempty"`
	EnvelopeSigPath     string `json:"envelope_sig_path,omitempty"`
	LeaseEpoch          int64  `json:"lease_epoch,omitempty"`
	OwnerIdentity       string `json:"owner_identity,omitempty"`
	FailureRestoreDB    bool   `json:"failure_restore_db,omitempty"`
	CandidateDBPath     string `json:"candidate_db_path,omitempty"`
	DBGenerationID      string `json:"db_generation_id,omitempty"`
	DBActivePointerPath string `json:"db_active_pointer_path,omitempty"`
	// A09: honest production trust readiness. BLOCKED means the production
	// build lacks embedded keys or a configured signed feed; the check must
	// not be reported as a trusted PASS.
	TrustStatus  string `json:"trust_status,omitempty"`
	TrustBlocked bool   `json:"trust_blocked,omitempty"`
	TrustReason  string `json:"trust_reason,omitempty"`
}

const updateInfoKey = "app_update"

// Test seams for the generated PowerShell update scripts. Production values
// are the real executable path, current process ID and a six-second health
// check. Tests replace them with a dead PID and a short wait so scripts can
// run entirely inside a temp directory without waiting for the test binary.
var (
	currentExecutablePath     = os.Executable
	updateWaitPID             = os.Getpid
	updateCandidateHealthWait = 6 * time.Second
	updateReadyTimeout        = 20 * time.Second
	startUpdateScriptProcess  = startUpdateScriptProcessDefault
	updateOpCASLocks          sync.Map
)

func updateOpCASLock(opID string) *sync.Mutex {
	v, _ := updateOpCASLocks.LoadOrStore(opID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func updateScriptCommand(scriptPath string) (*exec.Cmd, error) {
	if !filepath.IsAbs(scriptPath) || (filepath.Base(scriptPath) != "apply-update.ps1" && filepath.Base(scriptPath) != "rollback.ps1") {
		return nil, errors.New("更新脚本路径无效")
	}
	exe, err := systemWindowsPowerShell()
	if err != nil {
		return nil, err
	}
	// A user requested this operation. Keep the installer visible, use
	// the system shell, and respect the configured script execution policy.
	cmd := exec.Command(exe, "-NoProfile", "-File", scriptPath)
	// A launched updater must never hold the install directory as its cwd.
	cmd.Dir = filepath.Dir(scriptPath)
	// A previous candidate is now a normal application. Never pass its
	// one-use commit credentials or database override into the next swap.
	cmd.Env = append(os.Environ(), "LEE_SANDBOX_CANDIDATE=", "LEE_SANDBOX_COMMIT_TOKEN=", "LEE_SANDBOX_STATE_DB=", "LEE_SANDBOX_DB_PATH=", "LEE_SANDBOX_ACTIVE_POINTER=")
	return cmd, nil
}

func startUpdateScriptProcessDefault(scriptPath string) (*exec.Cmd, error) {
	cmd, err := updateScriptCommand(scriptPath)
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return cmd, err
	}
	return cmd, nil
}

func updateLaunchActive(phase string) bool {
	switch phase {
	case "launching", "waiting_exit", "swapping", "ready_check":
		return true
	default:
		return false
	}
}

func (s *Service) claimUpdateLaunch(op *UpdateOperation) (*UpdateOperation, error) {
	if op == nil || op.ID == "" {
		return nil, errors.New("update operation is required")
	}
	current, err := s.loadUpdateOp(op.ID)
	if err != nil {
		return nil, err
	}
	if updateLaunchActive(current.Phase) {
		return current, fmt.Errorf("%w: 更新任务已在进行，未重复启动脚本", ErrUpdateAlreadyRunning)
	}
	if !matchingUpdateLaunch(op, current) || current.Phase != "staged" {
		return nil, fmt.Errorf("%w: 更新任务未准备好或已变化，请刷新任务状态", ErrInvalid)
	}
	expectedRevision := current.Revision
	if err := s.CompareAndSetUpdateOpPhase(current, expectedRevision, "launching", ""); err != nil {
		if errors.Is(err, ErrInvalid) {
			return current, fmt.Errorf("%w: 启动状态已被并发修改: %v", ErrUpdateAlreadyRunning, err)
		}
		return nil, err
	}
	return current, nil
}

func matchingUpdateLaunch(op, current *UpdateOperation) bool {
	return op != nil && current != nil && !current.Committed && op.ID != "" &&
		current.ID == op.ID && current.Kind == op.Kind && current.TargetVersion == op.TargetVersion &&
		current.LeaseID == op.LeaseID && current.LeaseEpoch == op.LeaseEpoch && current.OwnerIdentity == op.OwnerIdentity
}

// An updater that exited before the handoff cannot swap anything. Never
// release a different lease, or overwrite a newer or unreadable journal.
func (s *Service) failUpdateLaunch(op *UpdateOperation, cause error) {
	current, err := s.loadUpdateOp(op.ID)
	if err != nil || !matchingUpdateLaunch(op, current) ||
		!(current.Phase == "launching" && current.Revision == op.Revision ||
			current.Phase == "waiting_exit" && current.Revision == op.Revision+1) {
		return
	}
	if err := s.CompareAndSetUpdateOpPhase(current, current.Revision, "failed", cause.Error()); err != nil {
		return
	}
	if current.LeaseEpoch > 0 {
		s.advanceUpdateJobPhase(op.ID, jobPhaseFailed, cause.Error())
		// A trusted apply holds the install mutex until the desktop exits.
		// An early failure keeps this desktop alive. Only the original
		// holder may drop that mutex, before publishing a free file lock.
		if op.Kind == "apply" && op.PID == os.Getpid() && op.LeaseID != "" {
			raw, readErr := os.ReadFile(s.updateLockPath())
			lock, parseErr := parseUpdateLockFile(raw)
			if readErr != nil || parseErr != nil || !lockOwnerFenceMatches(lock, op) ||
				lock.OperationID != op.ID || lock.LeaseID != op.LeaseID ||
				lock.OwnerIdentity != op.OwnerIdentity || lock.Epoch != op.LeaseEpoch {
				return
			}
			if rel, ok := updateOSMutexReleases.Load(s.Paths.Roaming); ok {
				if err := rel.(func() error)(); err != nil {
					s.appendUpdateJobEvent(op.ID, "error", "无法释放本次更新的安装互斥锁，请检查更新任务")
					return
				}
			}
		}
	}
	s.releaseUpdateLockLease(op.ID, op.LeaseID)
}

// Both apply and rollback must hear back from the script before telling
// the desktop that it can close. No raw command, stderr or credentials are
// exposed in the public error or the journal.
func (s *Service) launchUpdateAndConfirm(op *UpdateOperation, path string, limit time.Duration) error {
	claimed, err := s.claimUpdateLaunch(op)
	if err != nil {
		return err
	}
	cmd, err := startUpdateScriptProcess(path)
	if err != nil {
		err = errors.New("无法启动更新脚本，请保持应用打开并检查更新组件和系统提示")
		if cmd == nil || cmd.Process == nil {
			s.failUpdateLaunch(claimed, err)
		} else {
			_ = cmd.Process.Release()
		}
		return err
	}
	exited, err := s.waitUpdateHandoff(cmd, claimed, limit)
	if err != nil && exited {
		s.failUpdateLaunch(claimed, err)
	}
	return err
}

const updateHandoffTimeout = 12 * time.Second

func (s *Service) updateDir(version string) string {
	// F09: trusted versions must be safe single path components. Legacy
	// callers keep the raw value for old 0.2.28 fixtures; the strict path is
	// enforced in the trusted apply/download entry points.
	return filepath.Join(s.Paths.Roaming, "updates", version)
}

// trustedUpdateDir validates the version as a safe install component and
// returns the per-version update directory.
func (s *Service) trustedUpdateDir(version string) (string, error) {
	safe, err := safeVersionInstallDir(version)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.Paths.Roaming, "updates", safe), nil
}

const (
	updateLockName         = "update.lock"
	updateOpsDirName       = "operations"
	updateCandidateDirName = "candidate"
	updateManifestName     = "update-manifest.json"
	runtimeManifestPath    = "runtime-assets/manifest.json"
	legacyMinStrictVersion = "0.2.28"
)

// UpdateOperation is the durable transaction record for one update/rollback.
type UpdateOperation struct {
	ID                     string `json:"id"`
	Kind                   string `json:"kind"` // download | apply | rollback
	Phase                  string `json:"phase"`
	PID                    int    `json:"pid"`
	WaitPID                int    `json:"wait_pid,omitempty"`
	CreatedAt              string `json:"created_at"`
	UpdatedAt              string `json:"updated_at"`
	TargetVersion          string `json:"target_version,omitempty"`
	SourceVersion          string `json:"source_version,omitempty"`
	SourceCommit           string `json:"source_commit,omitempty"`
	GitCommit              string `json:"git_commit,omitempty"`
	CandidateDir           string `json:"candidate_dir,omitempty"`
	BackupDir              string `json:"backup_dir,omitempty"`
	BackupID               string `json:"backup_id,omitempty"`
	DBBackupPath           string `json:"db_backup_path,omitempty"`
	ScriptPath             string `json:"script_path,omitempty"`
	LogPath                string `json:"log_path,omitempty"`
	MainSHA256             string `json:"main_sha256,omitempty"`
	Committed              bool   `json:"committed"`
	Revision               int64  `json:"revision,omitempty"`
	LeaseID                string `json:"lease_id,omitempty"`
	ProcessCreatedAt       int64  `json:"process_created_at,omitempty"`
	DBSnapshotMetaPath     string `json:"db_snapshot_meta_path,omitempty"`
	DBRestorePolicy        string `json:"db_restore_policy,omitempty"`
	DBRestoreConfirmed     bool   `json:"db_restore_confirmed,omitempty"`
	DBConfirmToken         string `json:"db_confirm_token,omitempty"`
	DBMigrationVersion     string `json:"db_migration_version,omitempty"`
	DBSnapshotCreatedAt    string `json:"db_snapshot_created_at,omitempty"`
	DBDataScope            string `json:"db_data_scope,omitempty"`
	DBCurrentDataBackupDir string `json:"db_current_data_backup_dir,omitempty"`
	DBRestoreStatus        string `json:"db_restore_status,omitempty"`
	DBRestoreWarning       string `json:"db_restore_warning,omitempty"`
	DBRestoreBeforeSwitch  bool   `json:"db_restore_before_switch,omitempty"`
	// F02/F03 transaction fencing and isolated candidate DB.
	LeaseEpoch          int64  `json:"lease_epoch,omitempty"`
	OwnerIdentity       string `json:"owner_identity,omitempty"`
	FailureRestoreDB    bool   `json:"failure_restore_db,omitempty"`
	CandidateDBPath     string `json:"candidate_db_path,omitempty"`
	DBGenerationID      string `json:"db_generation_id,omitempty"`
	DBActivePointerPath string `json:"db_active_pointer_path,omitempty"`
	ReleaseKeyID        string `json:"release_key_id,omitempty"`
	ReleaseSeq          int64  `json:"release_seq,omitempty"`
	ManifestSHA256      string `json:"manifest_sha256,omitempty"`
	Error               string `json:"error,omitempty"`
}

// updateLockRecord is the second line of update.lock. The first line remains a
// bare PID for compatibility with older PowerShell scripts and diagnostics.
type updateLockRecord struct {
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
}

type updateManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type updateReleaseManifest struct {
	Schema    int                  `json:"schema"`
	Version   string               `json:"version"`
	GitCommit string               `json:"git_commit,omitempty"`
	Files     []updateManifestFile `json:"files"`
}

type runtimeAssetManifest struct {
	Schema  int                  `json:"schema"`
	Version string               `json:"version"`
	Files   []updateManifestFile `json:"files"`
}

// UpdateReadyStatus is returned by the authenticated local ready endpoint and
// written to the one-time ready file by the candidate process.
type UpdateReadyStatus struct {
	OK               bool   `json:"ok"`
	PID              int    `json:"pid"`
	Port             int    `json:"port,omitempty"`
	URL              string `json:"url,omitempty"`
	OperationID      string `json:"operation_id,omitempty"`
	Nonce            string `json:"nonce,omitempty"`
	Token            string `json:"token,omitempty"`
	Version          string `json:"version"`
	GitCommit        string `json:"git_commit,omitempty"`
	BuildInfoVersion string `json:"build_info_version,omitempty"`
	BuildInfoCommit  string `json:"build_info_commit,omitempty"`
	BuildInfoOK      bool   `json:"build_info_ok,omitempty"`
	DBReady          bool   `json:"db_ready,omitempty"`
	DBOK             bool   `json:"db_ok"`
	MigrationOK      bool   `json:"migration_ok"`
	SchemaVersion    int    `json:"schema_version"`
	DBSchemaDigest   string `json:"db_schema_digest,omitempty"`
	AssetsOK         bool   `json:"assets_ok"`
	AssetsError      string `json:"assets_error,omitempty"`
	LegacyDegraded   bool   `json:"legacy_degraded,omitempty"`
	Error            string `json:"error,omitempty"`
	// A01: ready is a read-only health self-check. It never writes the active
	// pointer or marks the job committed. CommitRequired is true when a
	// healthy candidate still needs the explicit authenticated commit call;
	// CommitCommitted/CommitDecisionID reflect the durable decision (read-only).
	CommitRequired   bool   `json:"commit_required,omitempty"`
	CommitCommitted  bool   `json:"commit_committed,omitempty"`
	CommitDecisionID string `json:"commit_decision_id,omitempty"`
	CommitPhase      string `json:"commit_phase,omitempty"`
}

func (s *Service) updateLockPath() string {
	return filepath.Join(s.Paths.Local, updateLockName)
}

func (s *Service) updateOpsDir() string {
	return filepath.Join(s.Paths.Local, "updates", updateOpsDirName)
}

func (s *Service) updateOpPath(id string) string {
	return filepath.Join(s.updateOpsDir(), id+".json")
}

func (s *Service) updateCandidateDir(opID string) string {
	return filepath.Join(s.Paths.Local, "updates", opID, updateCandidateDirName)
}

func newUpdateOperation(kind, target, source, commit string) *UpdateOperation {
	ts := now()
	return &UpdateOperation{
		ID:            nowCompact() + "-" + randomHex(6),
		Kind:          kind,
		Phase:         "created",
		PID:           os.Getpid(),
		CreatedAt:     ts,
		UpdatedAt:     ts,
		TargetVersion: target,
		SourceVersion: source,
		GitCommit:     commit,
	}
}

func (s *Service) saveUpdateOp(op *UpdateOperation) error {
	if op == nil || op.ID == "" {
		return errors.New("update operation id is required")
	}
	op.UpdatedAt = now()
	if err := os.MkdirAll(s.updateOpsDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(op, "", "  ")
	if err != nil {
		return err
	}
	path := s.updateOpPath(op.ID)
	tmp := path + ".tmp-" + randomHex(8)
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return publishJSONFile(tmp, path)
}

// Windows readers may momentarily hold a journal without FILE_SHARE_DELETE.
// Retry only the atomic replacement. Never unlink the previous document.
func publishJSONFile(tmp, path string) error {
	for attempt := 0; ; attempt++ {
		err := os.Rename(tmp, path)
		if err == nil || !os.IsPermission(err) || attempt >= 6 {
			return err
		}
		time.Sleep((5 * time.Millisecond) << attempt)
	}
}

func (s *Service) loadUpdateOp(id string) (*UpdateOperation, error) {
	if strings.TrimSpace(id) == "" {
		return nil, ErrNotFound
	}
	b, err := os.ReadFile(s.updateOpPath(id))
	if err != nil {
		return nil, err
	}
	var op UpdateOperation
	if err := json.Unmarshal(b, &op); err != nil {
		return nil, err
	}
	return &op, nil
}

func (s *Service) latestUpdateOp() *UpdateOperation {
	entries, err := os.ReadDir(s.updateOpsDir())
	if err != nil {
		return nil
	}
	var newest *UpdateOperation
	var newestTime time.Time
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		op, err := s.loadUpdateOp(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue
		}
		ts, perr := time.Parse(time.RFC3339, op.UpdatedAt)
		if perr != nil {
			if fi, infoErr := e.Info(); infoErr == nil {
				ts = fi.ModTime()
			}
		}
		if newest == nil || ts.After(newestTime) {
			newest, newestTime = op, ts
		}
	}
	return newest
}

func (s *Service) setUpdateOpPhase(op *UpdateOperation, phase, errText string) error {
	if op == nil {
		return nil
	}
	op.Phase = phase
	if errText != "" {
		op.Error = errText
	}
	if phase == "committed" {
		op.Committed = true
	}
	op.Revision++
	return s.saveUpdateOp(op)
}

func parseUpdateLock(raw []byte) (int, updateLockRecord, error) {
	lines := strings.SplitN(string(raw), "\n", 2)
	pid, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil || pid <= 0 {
		return 0, updateLockRecord{}, fmt.Errorf("更新锁 PID 无效")
	}
	var meta updateLockRecord
	if len(lines) == 2 && strings.TrimSpace(lines[1]) != "" {
		if err := json.Unmarshal([]byte(lines[1]), &meta); err != nil {
			return pid, updateLockRecord{}, err
		}
	}
	meta.PID = pid
	return pid, meta, nil
}

func writeUpdateLock(path string, meta updateLockRecord) error {
	return publishUpdateLock(path, meta)
}

// acquireUpdateLock serializes download/apply/rollback. It uses an atomic
// hard-link publish so a reader never sees an empty O_EXCL file. Corrupt
// metadata is never treated as an idle lock. A live foreign owner is a hard
// conflict; the same operation/process may re-enter and renew its lease.
func (s *Service) acquireUpdateLock(op *UpdateOperation) error {
	if op == nil {
		return errors.New("update operation is required")
	}
	path := s.updateLockPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	for attempt := 0; attempt < 20; attempt++ {
		meta := updateLockRecord{
			PID:              op.PID,
			ProcessCreatedAt: processCreationUnix(op.PID),
			LeaseID:          op.LeaseID,
			OperationID:      op.ID,
			Phase:            op.Phase,
			WaitPID:          op.WaitPID,
			OwnerIdentity:    op.OwnerIdentity,
			Epoch:            op.LeaseEpoch,
		}
		if meta.LeaseID == "" {
			meta.LeaseID = randomHex(16)
			op.LeaseID = meta.LeaseID
		}
		err := publishUpdateLock(path, meta)
		if err == nil {
			return nil
		}
		if !os.IsExist(err) {
			return err
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			if os.IsNotExist(rerr) {
				continue
			}
			return rerr
		}
		existing, perr := parseUpdateLockFile(raw)
		if perr != nil {
			// Corrupt metadata is fail-closed: never unlink a lock that may
			// belong to a live process whose older version wrote partial JSON.
			return perr
		}
		ownerAlive := lockOwnerAlive(existing)
		if ownerAlive {
			// The owner is a genuinely live process (PID plus start-time
			// fence when the lock carries it). The same operation/process may
			// re-enter and renew its lease. A different PID — even one carrying
			// the same operation id — is a concurrent owner and must never have
			// its lock deleted or stolen.
			if existing.OperationID == op.ID && existing.PID == op.PID &&
				lockOwnerFenceMatches(existing, op) {
				op.LeaseID = existing.LeaseID
				return nil
			}
			return fmt.Errorf("%w: 另一个更新/回滚操作正在进行（op=%s, pid=%d, phase=%s, lease=%s）",
				ErrUpdateAlreadyRunning, existing.OperationID, existing.PID, existing.Phase, existing.LeaseID)
		}
		// The PID is dead (or was recycled and the start-time fence mismatches).
		// Before reclaiming, require the install-wide OS mutex to be free: a
		// live updater/PS holding it means the file metadata is stale and the
		// lock must not be unlinked. The OS releases the mutex automatically
		// when its owner exits, so a truly dead owner passes this probe.
		osRelease, merr := acquireUpdateOSMutex(s.Paths.Roaming)
		if merr != nil {
			return fmt.Errorf("%w: 更新锁持有者已退出但系统互斥量仍被占用，拒绝抢占（op=%s pid=%d）: %v",
				ErrUpdateAlreadyRunning, existing.OperationID, existing.PID, merr)
		}
		// Re-read under the OS mutex to close the TOCTOU window: another
		// process may have renewed/recreated the lock while we probed.
		raw2, rerr2 := os.ReadFile(path)
		if rerr2 != nil {
			osRelease()
			if os.IsNotExist(rerr2) {
				continue
			}
			return rerr2
		}
		latest, perr2 := parseUpdateLockFile(raw2)
		if perr2 != nil {
			osRelease()
			return perr2
		}
		if lockOwnerAlive(latest) ||
			latest.OperationID != existing.OperationID || latest.PID != existing.PID ||
			latest.ProcessCreatedAt != existing.ProcessCreatedAt {
			osRelease()
			continue
		}
		// Confirmed dead and unchanged: only now is removal/reclaim allowed.
		if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
			osRelease()
			return rmErr
		}
		osRelease()
	}
	return fmt.Errorf("%w: 无法获取更新实例锁：%s", ErrInvalid, path)
}

func (s *Service) releaseUpdateLock(opID string) {
	s.releaseUpdateLockLease(opID, "")
}

func (s *Service) updateOperationForInfo(info UpdateInfo, kind, target, source, commit string) (*UpdateOperation, error) {
	if info.OperationID != "" {
		if op, err := s.loadUpdateOp(info.OperationID); err == nil && op != nil {
			if op.Kind == kind || (kind == "apply" && op.Kind == "download") {
				if target == "" || sameVersionNormalized(op.TargetVersion, target) {
					if op.SourceCommit == "" {
						op.SourceCommit = BuildCommit
					}
					return op, nil
				}
			}
		}
	}
	op := newUpdateOperation(kind, target, source, commit)
	op.SourceCommit = BuildCommit
	if err := s.saveUpdateOp(op); err != nil {
		return nil, err
	}
	return op, nil
}

func hashFileWithSize(path string) (string, int64, error) {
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
	st, err := f.Stat()
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), st.Size(), nil
}

// emptyFileSHA256 is the SHA-256 of a zero-byte file (e3b0c442...). A manifest
// may declare a zero-size file only when the digest matches this constant and
// the actual extracted file is exactly empty.
const emptyFileSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func verifyManifestFiles(dir string, files []updateManifestFile, strict bool) error {
	seen := map[string]bool{}
	for _, item := range files {
		rel, err := safeZipRelativePath(item.Path)
		if err != nil {
			return err
		}
		if rel == "" {
			continue
		}
		if strict {
			lower := strings.ToLower(rel)
			if seen[lower] {
				return fmt.Errorf("清单包含重复/大小写冲突路径：%s", item.Path)
			}
			seen[lower] = true
		}
		path := filepath.Join(dir, filepath.FromSlash(rel))
		st, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("清单文件缺失 %s：%w", item.Path, err)
		}
		if st.IsDir() {
			return fmt.Errorf("清单条目是目录：%s", item.Path)
		}
		if strict {
			// Every digest must be a well-formed SHA-256; an empty hash is not
			// a skip in strict releases.
			if !validSHA256Hex(item.SHA256) {
				return fmt.Errorf("清单条目 %s 的 SHA-256 非法或缺失", item.Path)
			}
			// Size must match for every file, including explicitly zero-byte
			// entries. A zero size is accepted only if declared and actual.
			if item.Size < 0 {
				return fmt.Errorf("清单条目 %s 大小为负", item.Path)
			}
			if st.Size() != item.Size {
				return fmt.Errorf("文件大小不匹配 %s：清单 %d，实际 %d", item.Path, item.Size, st.Size())
			}
			if item.Size == 0 && !strings.EqualFold(strings.TrimSpace(item.SHA256), emptyFileSHA256) {
				return fmt.Errorf("零大小文件 %s 的摘要不是空文件 SHA-256", item.Path)
			}
		} else if item.Size > 0 && st.Size() != item.Size {
			return fmt.Errorf("文件大小不匹配 %s：清单 %d，实际 %d", item.Path, item.Size, st.Size())
		}
		sum, _, err := hashFileWithSize(path)
		if err != nil {
			return fmt.Errorf("读取校验文件失败 %s：%w", item.Path, err)
		}
		if item.SHA256 != "" && !strings.EqualFold(sum, item.SHA256) {
			return fmt.Errorf("文件 SHA-256 不匹配 %s", item.Path)
		}
		if strict && item.Size == 0 && sum != emptyFileSHA256 {
			return fmt.Errorf("零大小清单条目 %s 实际非空", item.Path)
		}
	}
	return nil
}

// verifyManifestCoverage rejects files present in the extracted candidate but
// absent from the release manifest. The manifest itself is intentionally not
// self-listed. Directory entries are not tracked because zip directories are
// implicit.
func verifyManifestCoverage(dir string, files []updateManifestFile) error {
	listed := map[string]bool{}
	for _, item := range files {
		rel, err := safeZipRelativePath(item.Path)
		if err != nil {
			return err
		}
		if rel != "" {
			listed[rel] = true
		}
	}
	actual := map[string]bool{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if rel == updateManifestName {
			return nil
		}
		actual[rel] = true
		return nil
	})
	if err != nil {
		return err
	}
	for rel := range actual {
		if listed[rel] {
			continue
		}
		// A09: NSIS installer-owned artifacts (Uninstall.exe/.dat) are part of
		// the installed layout but are not application payload files, so they
		// are exempt from payload manifest coverage. The exemption is a fixed
		// root-level allowlist; every other unlisted file still fails closed.
		if installerOwnedAssetAllowed(rel) {
			continue
		}
		return fmt.Errorf("%w: 候选目录包含更新清单之外的文件 %s", ErrInstallerAssetRejected, rel)
	}
	return nil
}

func readBuildInfo(dir string) (map[string]any, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "build-info.json"))
	if err != nil {
		return nil, err
	}
	var bi map[string]any
	if err := json.Unmarshal(raw, &bi); err != nil {
		return nil, err
	}
	return bi, nil
}

func updateManifestRequired(version string) bool {
	return normalizeVersion(version) >= normalizeVersion(legacyMinStrictVersion)
}

// legacyReadyDegraded marks only releases known to have an authenticated
// endpoint but not the unified ready identity protocol. It is never used for
// a current strict candidate and never turns process-alive into a ready pass.
func legacyReadyDegraded(version string) bool {
	v := normalizeVersion(version)
	return v != "" && v <= normalizeVersion(legacyMinStrictVersion)
}

// validateUpdateCandidate verifies a freshly extracted, immutable candidate.
// It never copies the old application over the candidate, so a missing file
// cannot be masked by an overlay.
func validateUpdateCandidate(dir, expectedVersion, expectedCommit string, strict bool) (string, error) {
	bi, err := readBuildInfo(dir)
	if err != nil {
		return "", fmt.Errorf("%w: 缺少或无法读取 build-info.json：%v", ErrInvalid, err)
	}
	biVersion, _ := bi["version"].(string)
	biCommit, _ := bi["git_commit"].(string)
	if normalizeVersion(biVersion) == "" {
		return "", fmt.Errorf("%w: build-info.json 缺少 version", ErrInvalid)
	}
	if expectedVersion != "" && normalizeVersion(biVersion) != normalizeVersion(expectedVersion) {
		return "", fmt.Errorf("%w: 候选版本不匹配：包内 %s，目标 %s", ErrInvalid, biVersion, expectedVersion)
	}
	if strict {
		if strings.TrimSpace(expectedCommit) == "" {
			return "", fmt.Errorf("%w: 严格校验要求传入已验证的预期 commit", ErrInvalid)
		}
		if strings.TrimSpace(biCommit) == "" {
			return "", fmt.Errorf("%w: build-info.json 缺少 git_commit", ErrInvalid)
		}
		if !strings.EqualFold(strings.TrimSpace(biCommit), strings.TrimSpace(expectedCommit)) {
			return "", fmt.Errorf("%w: build-info commit 不匹配：包内 %s，预期 %s", ErrInvalid, biCommit, expectedCommit)
		}
	} else if expectedCommit != "" && biCommit != "" && !strings.EqualFold(strings.TrimSpace(biCommit), strings.TrimSpace(expectedCommit)) {
		return "", fmt.Errorf("%w: build-info commit 不匹配：包内 %s，清单 %s", ErrInvalid, biCommit, expectedCommit)
	}

	releasePath := filepath.Join(dir, updateManifestName)
	var release *updateReleaseManifest
	if raw, err := os.ReadFile(releasePath); err == nil {
		var rm updateReleaseManifest
		if err := json.Unmarshal(raw, &rm); err != nil {
			return "", fmt.Errorf("%w: update-manifest.json 无效：%v", ErrInvalid, err)
		}
		if rm.Version == "" {
			return "", fmt.Errorf("%w: update-manifest.json 缺少 version", ErrInvalid)
		}
		if expectedVersion != "" && normalizeVersion(rm.Version) != normalizeVersion(expectedVersion) {
			return "", fmt.Errorf("%w: 更新清单版本不匹配：%s != %s", ErrInvalid, rm.Version, expectedVersion)
		}
		if strict {
			if strings.TrimSpace(rm.GitCommit) == "" {
				return "", fmt.Errorf("%w: update-manifest.json 缺少 git_commit", ErrInvalid)
			}
			if !strings.EqualFold(strings.TrimSpace(rm.GitCommit), strings.TrimSpace(biCommit)) {
				return "", fmt.Errorf("%w: update-manifest 与 build-info commit 不一致", ErrInvalid)
			}
			if !strings.EqualFold(strings.TrimSpace(rm.GitCommit), strings.TrimSpace(expectedCommit)) {
				return "", fmt.Errorf("%w: 更新清单 commit 不匹配：%s != %s", ErrInvalid, rm.GitCommit, expectedCommit)
			}
		} else {
			if rm.GitCommit != "" && biCommit != "" && !strings.EqualFold(rm.GitCommit, biCommit) {
				return "", fmt.Errorf("%w: update-manifest 与 build-info commit 不一致", ErrInvalid)
			}
			if expectedCommit != "" && rm.GitCommit != "" && !strings.EqualFold(rm.GitCommit, expectedCommit) {
				return "", fmt.Errorf("%w: 更新清单 commit 不匹配：%s != %s", ErrInvalid, rm.GitCommit, expectedCommit)
			}
		}
		verifiedFiles := rm.Files
		if _, markerErr := os.Stat(filepath.Join(dir, legacyMarkerName)); os.IsNotExist(markerErr) && legacyReadyDegraded(biVersion) {
			// A legacy .lee-version marker is intentionally quarantined by
			// migrateBackupLayout. It is the only historical manifest entry
			// allowed to disappear from the copied app tree; arbitrary extra
			// files and all other hashes remain strict.
			filtered := make([]updateManifestFile, 0, len(verifiedFiles))
			for _, item := range verifiedFiles {
				if item.Path == legacyMarkerName {
					continue
				}
				filtered = append(filtered, item)
			}
			verifiedFiles = filtered
		}
		if err := verifyManifestFiles(dir, verifiedFiles, strict); err != nil {
			return "", err
		}
		if strict {
			if err := verifyManifestCoverage(dir, verifiedFiles); err != nil {
				return "", err
			}
		}
		release = &rm
	} else if strict {
		return "", fmt.Errorf("%w: 缺少 %s；v0.2.28+ 更新包必须包含完整文件清单", ErrInvalid, updateManifestName)
	}

	runtimePath := filepath.Join(dir, runtimeManifestPath)
	if raw, err := os.ReadFile(runtimePath); err == nil {
		var rm runtimeAssetManifest
		if err := json.Unmarshal(raw, &rm); err != nil {
			return "", fmt.Errorf("%w: runtime-assets/manifest.json 无效：%v", ErrInvalid, err)
		}
		if err := verifyManifestFiles(dir, rm.Files, strict); err != nil {
			return "", err
		}
		if strict {
			required := []string{"guestd-linux-amd64"}
			hasCore := false
			for _, f := range rm.Files {
				base := filepath.Base(f.Path)
				if strings.HasPrefix(base, "sing-box") || strings.HasPrefix(base, "mihomo") || strings.HasPrefix(base, "xray") {
					hasCore = true
				}
			}
			for _, name := range required {
				found := false
				for _, f := range rm.Files {
					if filepath.Base(f.Path) == name {
						found = true
						break
					}
				}
				if !found {
					return "", fmt.Errorf("%w: runtime manifest 缺少关键资产 %s", ErrInvalid, name)
				}
			}
			if !hasCore {
				return "", fmt.Errorf("%w: runtime manifest 缺少代理内核资产", ErrInvalid)
			}
		}
	} else if strict {
		return "", fmt.Errorf("%w: 缺少 runtime-assets/manifest.json", ErrInvalid)
	}

	mainName := ""
	for _, name := range []string{"LeeSandbox.exe", "sandbox.exe"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 0 {
			mainName = name
			break
		}
	}
	if mainName == "" {
		return "", fmt.Errorf("%w: 候选目录缺少主程序 LeeSandbox.exe/sandbox.exe", ErrInvalid)
	}
	if strict {
		for _, requiredExe := range []string{"LeeSandbox.exe", "sandbox.exe"} {
			st, statErr := os.Stat(filepath.Join(dir, requiredExe))
			if statErr != nil || st.IsDir() || st.Size() == 0 {
				return "", fmt.Errorf("%w: 候选目录缺少完整程序文件 %s", ErrInvalid, requiredExe)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "runtime-assets")); err != nil {
		return "", fmt.Errorf("%w: 候选目录缺少 runtime-assets", ErrInvalid)
	}
	mainSum, _, err := hashFileWithSize(filepath.Join(dir, mainName))
	if err != nil {
		return "", fmt.Errorf("计算主程序摘要失败：%w", err)
	}
	if release != nil {
		listed := false
		for _, f := range release.Files {
			if filepath.Base(f.Path) == mainName {
				listed = true
				break
			}
		}
		if !listed {
			return "", fmt.Errorf("%w: update-manifest 未列出主程序 %s", ErrInvalid, mainName)
		}
	}
	return mainSum, nil
}

func VerifyRuntimeAssets(appDir string) error {
	manifestPath := filepath.Join(appDir, runtimeManifestPath)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		// A missing manifest is not a pass for strict current-version
		// candidates. Old releases without manifests are handled explicitly
		// as LegacyDegraded by the update script, not by this verifier.
		return fmt.Errorf("runtime manifest missing: %s: %w", runtimeManifestPath, err)
	}
	var rm runtimeAssetManifest
	if err := json.Unmarshal(raw, &rm); err != nil {
		return fmt.Errorf("parse runtime manifest: %w", err)
	}
	if len(rm.Files) == 0 {
		return errors.New("runtime manifest contains no files")
	}
	return verifyManifestFiles(appDir, rm.Files, false)
}

func verifyDatabaseReady(s *Service) (bool, bool, int, error) {
	if s == nil || s.Store == nil || s.Store.db == nil {
		return false, false, 0, errors.New("数据库未打开")
	}
	if err := s.Store.db.Ping(); err != nil {
		return false, false, 0, err
	}
	var quick string
	if err := s.Store.db.QueryRow(`PRAGMA quick_check`).Scan(&quick); err != nil {
		return true, false, 0, fmt.Errorf("quick_check: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(quick), "ok") {
		return true, false, 0, fmt.Errorf("quick_check 返回异常：%s", quick)
	}
	var version int
	if err := s.Store.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return true, false, version, err
	}
	if version != ExpectedDatabaseSchemaVersion {
		return true, false, version, fmt.Errorf("schema 版本 %d 与预期 %d 不一致", version, ExpectedDatabaseSchemaVersion)
	}
	if err := verifySchemaObjects(s.Store.db); err != nil {
		return true, false, version, err
	}
	var migrations int
	if err := s.Store.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version=?`, ExpectedDatabaseSchemaVersion).Scan(&migrations); err != nil {
		return true, false, version, err
	}
	if migrations == 0 {
		return true, false, version, errors.New("缺少当前 schema 版本的迁移记录")
	}
	return true, true, version, nil
}

func (s *Service) DatabaseReady() (bool, bool, int, error) {
	return verifyDatabaseReady(s)
}

func (s *Service) UpdateReadyStatus() UpdateReadyStatus {
	return NewUpdateReadyPayload(s, 0, "", "")
}

func (s *Service) LoadUpdateInfo() UpdateInfo {
	var job UpdateInfo
	if raw, err := s.Store.Setting(updateInfoKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &job)
	}
	release := s.LoadReleaseCache()
	// The final snapshot is taken before the replacing process commits.
	// Its settings can still say "applying". Only a durable terminal
	// journal permits dropping the old artifact and one-use confirmations.
	if id := firstNonEmpty(job.OperationID, job.ApplyOpID, job.RollbackOpID); id != "" && release.LatestVersion != "" {
		if op, err := s.loadUpdateOp(id); err == nil && op != nil &&
			((op.Committed && op.Phase == "committed") || (op.Phase == "failed" && release.Available && release.LatestVersion != op.TargetVersion)) {
			job = UpdateInfo{BackupPath: job.BackupPath}
		}
	}
	info := mergeReleaseCache(job, release)
	info.DownloadedBytes = 0
	if dir, err := s.trustedUpdateDir(info.LatestVersion); err == nil && info.Available && info.Size > 0 && validSHA256Hex(info.SHA256) {
		if st, e := os.Lstat(updatePartial(dir, info.SHA256)); e == nil && st.Mode().IsRegular() && st.Size() <= info.Size {
			info.DownloadedBytes = st.Size()
		}
	}
	info.BackupPath = firstNonEmpty(info.BackupPath, job.BackupPath)
	if info.LatestVersion != "" && sameVersionNormalized(info.LatestVersion, BuildVersion) {
		info.Available = false
	}
	// CurrentVersion is always the running binary, never a stale value cached
	// by the previous version in release_cache or the job journal. Otherwise
	// after a real upgrade the update center reports the old source version as
	// current and keeps offering the already-installed release as "available".
	info.CurrentVersion = BuildVersion
	return info
}

func (s *Service) saveUpdateInfo(info UpdateInfo) error {
	// Persist mutable job state, including the verified package hash and
	// staged path. Release discovery fields are separately owned by
	// app_release_cache; LoadUpdateInfo merges them without overwriting an
	// active download/apply/rollback job.
	job := info
	job.CurrentVersion = BuildVersion
	b, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("marshal update job state: %w", err)
	}
	if err := s.Store.SetSetting(updateInfoKey, string(b)); err != nil {
		return fmt.Errorf("persist update job state: %w", err)
	}
	return nil
}

func updateFeedURL() string {
	if v := strings.TrimSpace(os.Getenv("LEE_SANDBOX_UPDATE_URL")); v != "" {
		return v
	}
	return "https://api.github.com/repos/Lee-xeo/Lee-sandbox/releases/latest"
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	return v
}

func versionNewer(latest, current string) bool {
	if l, le := ParseStrictSemVer(latest); le == nil {
		if c, ce := ParseStrictSemVer(current); ce == nil {
			return l.Compare(c) > 0
		}
	}
	l, c := normalizeVersion(latest), normalizeVersion(current)
	if l == "" || l == c {
		return false
	}
	ls, cs := strings.Split(l, "."), strings.Split(c, ".")
	max := len(ls)
	if len(cs) > max {
		max = len(cs)
	}
	for i := 0; i < max; i++ {
		var a, b int
		if i < len(ls) {
			fmt.Sscanf(ls[i], "%d", &a)
		}
		if i < len(cs) {
			fmt.Sscanf(cs[i], "%d", &b)
		}
		if a != b {
			return a > b
		}
	}
	return l > c
}

// githubReleaseAsset is one asset in a GitHub latest-release API response.
type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
}

// findGitHubEnvelopeAssets locates the signed release envelope and its
// detached signature among GitHub release assets. The fixed canonical names
// are accepted as well as a suffix match (e.g.
// LeeSandbox-0.2.30-release-envelope.json). The signature asset is matched by
// the same envelope base name with a .sig suffix. Returns empty URLs when the
// release does not publish an envelope; callers then enforce the unsigned
// hard-rejection policy for trusted clients.
func findGitHubEnvelopeAssets(assets []githubReleaseAsset) (envURL, sigURL string) {
	const (
		envExact = "release-envelope.json"
		sigExact = "release-envelope.sig"
	)
	for _, a := range assets {
		lower := strings.ToLower(strings.TrimSpace(a.Name))
		if lower == envExact || strings.HasSuffix(lower, envExact) {
			if envURL == "" && a.BrowserDownloadURL != "" {
				envURL = a.BrowserDownloadURL
			}
		}
		if lower == sigExact || strings.HasSuffix(lower, sigExact) {
			if sigURL == "" && a.BrowserDownloadURL != "" {
				sigURL = a.BrowserDownloadURL
			}
		}
	}
	// If only the envelope was found, derive the conventional sibling
	// signature URL (asset download URL + ".sig") rather than guessing a name.
	if envURL != "" && sigURL == "" {
		sigURL = strings.TrimRight(envURL, "/") + ".sig"
	}
	return envURL, sigURL
}

// CheckUpdate queries the configured update feed (a custom JSON manifest or
// the GitHub latest release API). It never downloads or installs anything.
func (s *Service) CheckUpdate(ctx context.Context) (UpdateInfo, error) {
	info := UpdateInfo{CurrentVersion: BuildVersion, CheckedAt: now(), Source: updateFeedURL(), State: "idle"}
	// A09: report honest production trust readiness. A production build that
	// lacks keys/feed is BLOCKED before any network fetch and never fakes a
	// trusted PASS.
	trust := s.ProductionTrustReadiness(info.Source)
	info.TrustStatus = trust.Status
	info.TrustBlocked = trust.Status == "BLOCKED"
	info.TrustReason = trust.Reason
	if trust.Status == "BLOCKED" {
		info.State = "error"
		info.Error = trust.Reason
		_ = s.persistReleaseCache(info)
		return info, fmt.Errorf("%w: %s", ErrProductionTrustBlocked, trust.Reason)
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, "GET", info.Source, nil)
	if err != nil {
		return info, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "LeeSandbox/"+BuildVersion)
	res, err := newStrictHTTPClient(22 * time.Second).Do(req)
	if err != nil {
		info.State, info.Error = "error", err.Error()
		if cacheErr := s.persistReleaseCache(info); cacheErr != nil {
			return info, cacheErr
		}
		return info, fmt.Errorf("检查更新失败：%w", err)
	}
	defer res.Body.Close()
	body, readErr := readAllLimitedStrict(res.Body, 2<<20)
	if readErr != nil {
		info.State, info.Error = "error", readErr.Error()
		_ = s.persistReleaseCache(info)
		return info, fmt.Errorf("读取更新 feed 失败：%w", readErr)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		info.State, info.Error = "error", fmt.Sprintf("更新服务器返回 HTTP %d", res.StatusCode)
		if cacheErr := s.persistReleaseCache(info); cacheErr != nil {
			return info, cacheErr
		}
		return info, fmt.Errorf("%s（可设置 LEE_SANDBOX_UPDATE_URL 指向自有更新清单）", info.Error)
	}
	// F01: envelope discovery URLs are populated from the custom feed.
	var envelopeURL, signatureURL string
	var customFeed bool
	// Custom manifest shape first.
	var custom struct {
		Version      string `json:"version"`
		Latest       string `json:"latest_version"`
		Notes        string `json:"notes"`
		ReleaseURL   string `json:"release_url"`
		URL          string `json:"url"`
		DownloadURL  string `json:"download_url"`
		AssetName    string `json:"asset_name"`
		SHA256       string `json:"sha256"`
		Size         int64  `json:"size"`
		PublishedAt  string `json:"published_at"`
		EnvelopeURL  string `json:"envelope_url"`
		SignatureURL string `json:"signature_url"`
		GitCommit    string `json:"git_commit"`
	}
	if json.Unmarshal(body, &custom) == nil && (custom.Version != "" || custom.Latest != "" || custom.DownloadURL != "" || custom.URL != "") {
		customFeed = true
		info.LatestVersion = firstNonEmpty(custom.Version, custom.Latest)
		info.Notes, info.ReleaseURL, info.PublishedAt = custom.Notes, custom.ReleaseURL, custom.PublishedAt
		info.DownloadURL = firstNonEmpty(custom.DownloadURL, custom.URL)
		info.AssetName, info.SHA256, info.Size = custom.AssetName, strings.TrimPrefix(strings.ToLower(custom.SHA256), "sha256:"), custom.Size
		envelopeURL, signatureURL = custom.EnvelopeURL, custom.SignatureURL
		if info.GitCommit == "" {
			info.GitCommit = custom.GitCommit
		}
	} else {
		var gh struct {
			TagName     string               `json:"tag_name"`
			Body        string               `json:"body"`
			PublishedAt string               `json:"published_at"`
			HTMLURL     string               `json:"html_url"`
			Assets      []githubReleaseAsset `json:"assets"`
		}
		if err := json.Unmarshal(body, &gh); err != nil || gh.TagName == "" {
			info.State, info.Error = "error", "更新清单格式无法识别"
			if cacheErr := s.persistReleaseCache(info); cacheErr != nil {
				return info, cacheErr
			}
			return info, fmt.Errorf("%s", info.Error)
		}
		info.LatestVersion, info.Notes, info.PublishedAt, info.ReleaseURL = gh.TagName, gh.Body, gh.PublishedAt, gh.HTMLURL
		var picked *githubReleaseAsset
		for i := range gh.Assets {
			a := &gh.Assets[i]
			lower := strings.ToLower(a.Name)
			if strings.HasSuffix(lower, ".zip") && strings.Contains(lower, "leesandbox") {
				picked = a
				break
			}
			if strings.HasSuffix(lower, ".zip") && picked == nil {
				picked = a
			}
		}
		if picked != nil {
			info.AssetName, info.DownloadURL, info.Size = picked.Name, picked.BrowserDownloadURL, picked.Size
			info.SHA256 = strings.TrimPrefix(strings.ToLower(picked.Digest), "sha256:")
		}
		// R3: discover the signed envelope from the same GitHub release
		// assets. The tag/asset metadata is not a trust anchor; the envelope
		// signature is verified before its version/commit/hash are adopted.
		if envURL, sigURL := findGitHubEnvelopeAssets(gh.Assets); envURL != "" {
			envelopeURL, signatureURL = envURL, sigURL
		}
	}
	// F01/F09: prefer a verified signed envelope. A hard signature/trust
	// failure is never downgraded to unsigned bytes. A missing envelope on a
	// pre-0.2.30 client is explicitly marked as legacy migration.
	var trustedID *ReleaseIdentity
	explicitEnv := firstNonEmpty(os.Getenv("LEE_SANDBOX_ENVELOPE_URL"), envelopeURL)
	if explicitEnv != "" || customFeed || strings.HasPrefix(info.Source, "file://") {
		id, derr := s.DiscoverTrustedRelease(ctx, info.Source, explicitEnv, signatureURL, info.DownloadURL)
		switch {
		case derr == nil:
			trustedID = id
		case errors.Is(derr, errEnvelopeUnavailable):
			// Network/404: fall through to legacy decision.
		default:
			info.State, info.Error = "error", derr.Error()
			_ = s.persistReleaseCache(info)
			return info, derr
		}
	}
	if trustedID != nil {
		info.Trusted = true
		info.LatestVersion = trustedID.Version
		info.GitCommit = trustedID.GitCommit
		info.SHA256 = trustedID.ZIPSHA256
		info.Size = trustedID.ZIPSize
		info.ReleaseKeyID = trustedID.KeyID
		info.ReleaseSeq = trustedID.ReleaseSeq
		info.ManifestSHA256 = trustedID.ManifestSHA256
		if trustedID.ZIPURL != "" {
			info.DownloadURL = trustedID.ZIPURL
		}
		info.Available = strictVersionNewer(trustedID.Version, BuildVersion)
	} else {
		info.LegacyMigration = !isTrustedClientBuild(BuildVersion)
		if isTrustedClientBuild(BuildVersion) && info.LatestVersion != "" &&
			versionNewer(info.LatestVersion, BuildVersion) {
			err := fmt.Errorf("%w: 0.2.30+ 客户端拒绝未签名发布源（缺少有效 release-envelope）", ErrReleaseUntrusted)
			info.State, info.Error = "error", err.Error()
			_ = s.persistReleaseCache(info)
			return info, err
		}
		info.Available = versionNewer(info.LatestVersion, BuildVersion)
	}
	if info.Available {
		info.State = "available"
	} else {
		info.State = "idle"
	}
	if cacheErr := s.persistReleaseCache(info); cacheErr != nil {
		return info, cacheErr
	}
	return info, nil
}

func (s *Service) persistReleaseCache(release UpdateInfo) error {
	// Do not copy active download/apply/rollback job fields into the release
	// cache. LoadUpdateInfo merges the durable job state over these values.
	return s.saveReleaseCache(release)
}

func (s *Service) DownloadUpdate(ctx context.Context) (info UpdateInfo, err error) {
	info = s.LoadUpdateInfo()
	if !info.Available || info.DownloadURL == "" {
		return info, fmt.Errorf("%w: 当前没有可用更新，请先检查更新", ErrInvalid)
	}
	if info.SHA256 == "" {
		return info, fmt.Errorf("%w: 更新清单缺少 SHA-256 校验值，拒绝下载未校验的更新包", ErrInvalid)
	}
	txOp, opErr := s.updateOperationForInfo(info, "download", info.LatestVersion, BuildVersion, "")
	if opErr != nil {
		return info, opErr
	}
	if lockErr := s.acquireUpdateLock(txOp); lockErr != nil {
		return info, lockErr
	}
	// Cross-process install mutex: a concurrent download/apply/rollback in
	// another process is rejected even if the file lock metadata is stale.
	osRelease, osErr := acquireUpdateOSMutex(s.Paths.Roaming)
	if osErr != nil {
		return info, osErr
	}
	defer func() {
		if err != nil {
			txOp.Phase = "failed"
			txOp.Error = err.Error()
			_ = s.saveUpdateOp(txOp)
			s.advanceUpdateJobPhase(txOp.ID, jobPhaseFailed, err.Error())
		}
		s.releaseUpdateLock(txOp.ID)
		if osRelease != nil {
			osRelease()
		}
	}()
	txOp.Phase = "downloading"
	if err = s.saveUpdateOp(txOp); err != nil {
		return info, err
	}
	info.OperationID = txOp.ID
	if info.Trusted {
		// F02: durable download job. CreateOrGetJob makes a repeated download
		// of the same idempotency key return the existing row instead of a
		// second concurrent transaction.
		if ctl, cerr := s.UpdateControl(); cerr == nil {
			job, _, jerr := ctl.CreateOrGetJob(&UpdateJobRecord{
				ID:             txOp.ID,
				IdempotencyKey: txOp.ID,
				Kind:           "download",
				SourceVersion:  txOp.SourceVersion,
				SourceCommit:   txOp.SourceCommit,
				TargetVersion:  info.LatestVersion,
				TargetCommit:   info.GitCommit,
				ReleaseID:      info.ReleaseKeyID + ":" + info.LatestVersion,
				KeyID:          info.ReleaseKeyID,
				ReleaseSeq:     info.ReleaseSeq,
				ZIPURL:         info.DownloadURL,
				ZIPSHA256:      info.SHA256,
				ZIPSize:        info.Size,
				ManifestSHA256: info.ManifestSHA256,
				OwnerIdentity:  txOp.OwnerIdentity,
				OwnerPID:       txOp.PID,
				LeaseEpoch:     txOp.LeaseEpoch,
				Phase:          jobPhaseQueued,
			})
			if jerr == nil && job != nil {
				txOp.OwnerIdentity = job.OwnerIdentity
				txOp.LeaseEpoch = job.LeaseEpoch
				s.advanceUpdateJobPhase(txOp.ID, jobPhaseDownloading, "")
				s.recordUpdateJobStep(txOp.ID, jobPhaseDownloading, "download", "", "started")
				s.appendUpdateJobEvent(txOp.ID, "info", "download job started")
			}
		}
	}
	dir := s.updateDir(info.LatestVersion)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return info, err
	}
	assetName := filepath.Base(info.AssetName)
	if assetName == "" || assetName == "." || assetName == "/" {
		assetName = "LeeSandbox-" + info.LatestVersion + ".zip"
	}
	dst := filepath.Join(dir, assetName)
	op := s.BeginOp("update-download", info.LatestVersion, "下载更新 "+info.LatestVersion)
	n, sum, err := downloadUpdateArtifact(ctx, info.DownloadURL, dst, info.Size, info.SHA256)
	if err != nil {
		s.FinishOp(op, err, "")
		info.State, info.Error = "error", err.Error()
		s.saveUpdateInfo(info)
		return info, err
	}
	shortSha := func(v string) string {
		if len(v) > 12 {
			return v[:12]
		}
		return v
	}
	if !strings.EqualFold(sum, info.SHA256) {
		_ = os.Remove(dst)
		err := fmt.Errorf("更新包校验失败：SHA-256 不匹配（期望 %s…，实际 %s…）", shortSha(info.SHA256), shortSha(sum))
		s.FinishOp(op, err, "")
		info.State, info.Error = "error", err.Error()
		s.saveUpdateInfo(info)
		return info, err
	}
	// F01/F09: for a trusted release, re-verify the immutable identity from
	// disk (envelope signature + exact size) and bind it to this job. The
	// expected commit is the envelope commit, never the downloaded build-info.
	if info.Trusted {
		id, idErr := s.LoadReleaseIdentity()
		if idErr != nil {
			_ = os.Remove(dst)
			s.FinishOp(op, idErr, "")
			info.State, info.Error = "error", idErr.Error()
			s.saveUpdateInfo(info)
			return info, idErr
		}
		if verr := verifyEnvelopePackageBytes(dst, id); verr != nil {
			_ = os.Remove(dst)
			s.FinishOp(op, verr, "")
			info.State, info.Error = "error", verr.Error()
			s.saveUpdateInfo(info)
			return info, verr
		}
		if n != id.ZIPSize {
			err := fmt.Errorf("%w: 下载字节数与 envelope 不一致", ErrReleaseUntrusted)
			_ = os.Remove(dst)
			s.FinishOp(op, err, "")
			info.State, info.Error = "error", err.Error()
			s.saveUpdateInfo(info)
			return info, err
		}
		txOp.GitCommit = id.GitCommit
		txOp.ReleaseKeyID = id.KeyID
		txOp.ReleaseSeq = id.ReleaseSeq
		txOp.ManifestSHA256 = id.ManifestSHA256
		info.GitCommit = id.GitCommit
		info.ManifestSHA256 = id.ManifestSHA256
		if saveErr := s.saveUpdateOp(txOp); saveErr != nil {
			return info, saveErr
		}
		s.advanceUpdateJobPhase(txOp.ID, jobPhaseVerified, "")
		s.recordUpdateJobStep(txOp.ID, jobPhaseVerified, "verify", "envelope+manifest+sha256", "verified")
		s.appendUpdateJobEvent(txOp.ID, "info", "download verified and pinned")
	}
	// Back up the original application tree into <backup>/app and external
	// metadata.json. No state-DB snapshot is created here: a download-time
	// snapshot can become stale before the real switch and the required
	// switch-time VACUUM INTO is taken only after maintenance/DB close.
	exe, err := currentExecutablePath()
	if err != nil {
		s.FinishOp(op, err, "")
		info.State, info.Error = "error", "无法定位当前程序目录："+err.Error()
		s.saveUpdateInfo(info)
		return info, err
	}
	bdir, backupErr := CreateApplicationBackup(s, txOp.ID, filepath.Dir(exe), BuildVersion, BuildCommit)
	if backupErr != nil {
		s.FinishOp(op, backupErr, "")
		info.State, info.Error = "error", "备份当前版本目录失败："+backupErr.Error()
		s.saveUpdateInfo(info)
		return info, fmt.Errorf("备份当前版本目录失败：%w", backupErr)
	}
	txOp.BackupDir = bdir
	txOp.DBBackupPath = ""
	txOp.Phase = "downloaded"
	if saveErr := s.saveUpdateOp(txOp); saveErr != nil {
		_ = os.RemoveAll(bdir)
		return info, saveErr
	}
	info.BackupPath = bdir
	info.DBBackupPath = ""
	info.OperationID = txOp.ID
	info.Size = n
	info.StagedPath = dst
	info.State = "downloaded"
	info.Error = ""
	s.saveUpdateInfo(info)
	s.FinishOp(op, nil, fmt.Sprintf("%d 字节，校验通过", n))
	return info, nil
}

// safeZipRelativePath validates a zip entry before it is joined with target.
// It delegates to the F09 strict validator so archive extraction and manifest
// path checks share one implementation.
func safeZipRelativePath(name string) (string, error) {
	return validateZipEntryName(name)
}

// extractUpdateZip safely unpacks an update archive into an empty target,
// rejecting traversal, links and irregular entries.
func extractUpdateZip(zipPath, target string) error {
	return extractUpdateZipChecked(zipPath, target, freeSpaceBytes)
}

func extractUpdateZipChecked(zipPath, target string, available func(string) (uint64, error)) (result error) {
	// F09: enforce entry count, total/single-file caps, unsafe names and
	// case collisions before writing anything.
	_, declared, err := validateReleaseZip(zipPath)
	if err != nil {
		return err
	}
	// Check the extraction volume, which may differ from the download
	// volume. Another writer can still consume the space during the copy.
	if free, e := available(target); e == nil && free < uint64(declared) {
		return fmt.Errorf("解压更新包的磁盘空间不足，至少需要 %d 字节，可用 %d 字节。请清理后重试", declared, free)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	cleanTarget := filepath.Clean(absTarget)
	// Track only files that this extraction opened exclusively. In
	// particular, never remove an older install or an unrelated file
	// that appeared at a previously extracted path during a failed copy.
	type createdFile struct {
		path string
		info os.FileInfo
	}
	var created []createdFile
	defer func() {
		if result == nil {
			return
		}
		for _, entry := range created {
			current, statErr := os.Lstat(entry.path)
			if os.IsNotExist(statErr) {
				continue
			}
			if statErr != nil || !current.Mode().IsRegular() || !os.SameFile(entry.info, current) {
				result = errors.Join(result, fmt.Errorf("无法确认解压文件归属，已保留 %s", filepath.Base(entry.path)))
				continue
			}
			if removeErr := os.Remove(entry.path); removeErr != nil && !os.IsNotExist(removeErr) {
				result = errors.Join(result, removeErr)
			}
		}
	}()
	var actualTotal int64
	var extractedFiles int
	for _, f := range zr.File {
		rel, err := safeZipRelativePath(f.Name)
		if err != nil {
			return err
		}
		if rel == "" {
			continue
		}
		mode := f.Mode()
		if mode&(os.ModeSymlink|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
			return fmt.Errorf("更新包不允许包含符号链接或特殊文件：%s", f.Name)
		}
		dest := filepath.Join(cleanTarget, filepath.FromSlash(rel))
		absDest, err := filepath.Abs(dest)
		if err != nil {
			return err
		}
		if absDest != cleanTarget && !strings.HasPrefix(absDest, cleanTarget+string(filepath.Separator)) {
			return fmt.Errorf("更新包路径越界：%s", f.Name)
		}
		if f.FileInfo().IsDir() || strings.HasSuffix(rel, "/") {
			if err := os.MkdirAll(absDest, 0o755); err != nil {
				return err
			}
			continue
		}
		// Actual file-count cap (independent of directory entries and of the
		// header-based pre-check), so a bomb cannot keep creating files.
		extractedFiles++
		if extractedFiles > maxReleaseZipEntries {
			return fmt.Errorf("更新包实际文件数超过上限 %d", maxReleaseZipEntries)
		}
		if err := os.MkdirAll(filepath.Dir(absDest), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(absDest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
		if err != nil {
			rc.Close()
			return err
		}
		fi, statErr := out.Stat()
		if statErr != nil {
			out.Close()
			rc.Close()
			return statErr
		}
		created = append(created, createdFile{absDest, fi})
		// Enforce actual streamed bytes, not just the central-directory
		// declared size. The per-file budget is the strict single-file cap;
		// the aggregate budget is shared across every extracted entry.
		reader := &countingZipReader{
			r:        rc,
			total:    &actualTotal,
			fileMax:  maxReleaseSingleFile,
			totalMax: maxReleaseUncompressed,
		}
		n, copyErr := io.Copy(out, reader)
		closeErr := out.Close()
		rc.Close()
		if copyErr != nil {
			if errors.Is(copyErr, ErrZipExtractedLimit) {
				return fmt.Errorf("%w（条目 %s）", ErrZipExtractedLimit, f.Name)
			}
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		// The declared uncompressed size must match the bytes actually
		// written. A zero declaration for a non-empty entry (lying size /
		// data-descriptor mismatch) is rejected just like a truncated file.
		if err := verifyExtractedEntrySize(f.Name, n, f.UncompressedSize64); err != nil {
			return err
		}
	}
	return nil
}

// UpdateAction describes a prepared apply/rollback script.
type UpdateActionResult struct {
	Message                string `json:"message"`
	OperationID            string `json:"operation_id,omitempty"`
	ScriptPath             string `json:"script_path,omitempty"`
	NeedsRestart           bool   `json:"needs_restart"`
	DryRun                 bool   `json:"dry_run"`
	TargetVersion          string `json:"target_version,omitempty"`
	AlreadyRunning         bool   `json:"already_running,omitempty"`
	DBRestorePolicy        string `json:"db_restore_policy,omitempty"`
	DBRestoreConfirmed     bool   `json:"db_restore_confirmed,omitempty"`
	DBConfirmToken         string `json:"db_confirm_token,omitempty"`
	DBSnapshotPath         string `json:"db_snapshot_path,omitempty"`
	DBSnapshotMetaPath     string `json:"db_snapshot_meta_path,omitempty"`
	DBMigrationVersion     string `json:"db_migration_version,omitempty"`
	DBSnapshotCreatedAt    string `json:"db_snapshot_created_at,omitempty"`
	DBDataScope            string `json:"db_data_scope,omitempty"`
	DBCurrentDataBackupDir string `json:"db_current_data_backup_dir,omitempty"`
	DBRestoreStatus        string `json:"db_restore_status,omitempty"`
	DBRestoreWarning       string `json:"db_restore_warning,omitempty"`
}

// UpdateDBRestoreOptions are the explicit API options for switch-time DB
// handling. The default policy preserves data written by the migrated version.
type UpdateDBRestoreOptions struct {
	Policy           string `json:"db_restore_policy,omitempty"`
	Confirmed        bool   `json:"db_restore_confirmed,omitempty"`
	ConfirmToken     string `json:"db_confirm_token,omitempty"`
	ExpectedToken    string `json:"-"`
	AllowEnvFallback bool   `json:"-"`
}

// UpdateApplyOptions carries optional apply request parameters.
type UpdateApplyOptions struct {
	DryRun    bool                   `json:"dry_run"`
	DBRestore UpdateDBRestoreOptions `json:"db_restore,omitempty"`
}

// UpdateRollbackOptions carries optional rollback request parameters.
type UpdateRollbackOptions struct {
	DBRestore UpdateDBRestoreOptions `json:"db_restore,omitempty"`
	// BackupID explicitly selects the backup to roll back to. When empty the
	// legacy latest-backup selection is used. A non-empty ID must match an
	// existing backup (directory name, absolute path, version or metadata id).
	BackupID string `json:"backup_id,omitempty"`
}

const (
	dbRestorePolicyPreserve  = "preserve_current"
	dbRestorePolicySnapshot  = "restore_pre_switch_snapshot"
	dbRestorePolicyLegacy    = "restore_snapshot"
	dbDataScopePreSwitch     = "切换前数据库快照；仅包含旧版本退出前已提交的数据，不包含迁移后新写入"
	dbDataScopePostMigration = "迁移后当前数据库（含 WAL/SHM）；恢复切换前快照前已完整移动到独立目录"
)

var ErrUpdateAlreadyRunning = errors.New("更新脚本已在运行，未重复启动")

func normalizeDBRestorePolicy(policy string) (string, error) {
	switch strings.TrimSpace(policy) {
	case "", dbRestorePolicyPreserve:
		return dbRestorePolicyPreserve, nil
	case dbRestorePolicySnapshot, dbRestorePolicyLegacy:
		return dbRestorePolicySnapshot, nil
	default:
		return "", fmt.Errorf("%w: 未知数据库恢复策略 %q", ErrInvalid, policy)
	}
}

func dbRestoreConfirmed(opts UpdateDBRestoreOptions, expectedToken string) bool {
	if opts.Confirmed {
		return true
	}
	token := strings.TrimSpace(opts.ConfirmToken)
	if token == "" {
		return false
	}
	if expectedToken == "" {
		return true
	}
	return subtleConstantEqual(token, expectedToken)
}

func subtleConstantEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// resolveDBRestorePolicy is the single parser used by apply and rollback.
// Explicit restore requests without confirmation are rejected. Environment
// fallback (legacy callers) is degraded to preserve_current with a warning.
func resolveDBRestorePolicy(requested string, opts UpdateDBRestoreOptions, _ bool) (string, bool, string, error) {
	policy, err := normalizeDBRestorePolicy(requested)
	if err != nil {
		return "", false, "", err
	}
	if policy == dbRestorePolicyPreserve {
		return policy, false, "", nil
	}
	confirmed := dbRestoreConfirmed(opts, opts.ExpectedToken)
	if !confirmed {
		if opts.AllowEnvFallback {
			return dbRestorePolicyPreserve, false, "检测到未确认的数据库恢复请求，已降级为 preserve_current；如需恢复切换前快照，请显式携带 db_restore_confirmed=true 或有效 confirmToken", nil
		}
		return "", false, "", fmt.Errorf("%w: restore_pre_switch_snapshot 必须显式确认（db_restore_confirmed=true 或有效 db_confirm_token）；未确认时不会恢复数据库", ErrInvalid)
	}
	return dbRestorePolicySnapshot, true, "", nil
}

func resolveDBSnapshotMetadataPath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("数据库快照元数据路径为空")
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return path, nil
	}
	var newest string
	var newestTime time.Time
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || d.Name() != "metadata.json" {
			return nil
		}
		if info, err := d.Info(); err == nil {
			if newest == "" || info.ModTime().After(newestTime) {
				newest, newestTime = p, info.ModTime()
			}
		}
		return nil
	})
	if newest == "" {
		return "", fmt.Errorf("目录中缺少 metadata.json: %s", path)
	}
	return newest, nil
}

func quotePS(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// ApplyUpdate validates and extracts the downloaded package into an immutable
// operation candidate directory, verifies the complete manifest, backs up the
// database, and writes a restart script. The script waits for this process to
// exit, moves the current directory aside, and starts the verified candidate
// with an authenticated ready-file/HTTP handshake. The old directory and DB
// snapshot remain recoverable until the handshake commits.
func (s *Service) ApplyUpdate(ctx context.Context, dryRun bool) (UpdateActionResult, error) {
	return s.ApplyUpdateWithOptions(ctx, UpdateApplyOptions{DryRun: dryRun})
}

func (s *Service) ApplyUpdateWithOptions(ctx context.Context, opts UpdateApplyOptions) (UpdateActionResult, error) {
	dryRun := opts.DryRun
	info := s.LoadUpdateInfo()
	// Idempotent concurrent/double-click Apply: an active prepared job is
	// returned instead of creating a second operation or script.
	if info.ApplyOpID != "" && !dryRun {
		if existing, err := s.loadUpdateOp(info.ApplyOpID); err == nil && existing != nil &&
			(existing.Phase == "staged" || existing.Phase == "launching" || existing.Phase == "waiting_exit" ||
				existing.Phase == "swapping" || existing.Phase == "ready_check") {
			res := updateActionResultFromOp(existing, "更新脚本已在运行或已准备完成，未重复启动", true)
			res.NeedsRestart = res.NeedsRestart && info.State == "applying" && existing.ID == info.ApplyOpID
			return res, nil
		}
	}
	if info.StagedPath == "" || (info.State != "downloaded" && info.State != "staged") {
		return UpdateActionResult{}, fmt.Errorf("%w: 尚未下载已验证的更新包", ErrInvalid)
	}
	if info.SHA256 == "" {
		return UpdateActionResult{}, fmt.Errorf("%w: 更新清单缺少 SHA-256，拒绝应用", ErrInvalid)
	}
	if sum, serr := sha256File(info.StagedPath); serr != nil || !strings.EqualFold(sum, info.SHA256) {
		info.State, info.Error = "error", "更新包 SHA-256 校验失败，拒绝应用"
		s.saveUpdateInfo(info)
		return UpdateActionResult{}, fmt.Errorf("%w: %s", ErrInvalid, info.Error)
	}

	strict := updateManifestRequired(info.LatestVersion)
	// F01: trusted apply must reuse the verified envelope identity. The
	// expected commit comes from the envelope, never from the candidate.
	var releaseID *ReleaseIdentity
	if info.Trusted {
		id, idErr := s.LoadReleaseIdentity()
		if idErr != nil {
			info.State, info.Error = "error", idErr.Error()
			_ = s.saveUpdateInfo(info)
			return UpdateActionResult{}, fmt.Errorf("%w: %v", ErrReleaseUntrusted, idErr)
		}
		if id.Version != info.LatestVersion || !strings.EqualFold(id.GitCommit, info.GitCommit) ||
			id.ZIPSHA256 != info.SHA256 || id.ManifestSHA256 != info.ManifestSHA256 {
			info.State, info.Error = "error", "持久化 release identity 与更新信息不一致"
			_ = s.saveUpdateInfo(info)
			return UpdateActionResult{}, fmt.Errorf("%w: release identity 不一致", ErrReleaseUntrusted)
		}
		releaseID = id
	}

	op, err := s.updateOperationForInfo(info, "apply", info.LatestVersion, BuildVersion, info.GitCommit)
	if err != nil {
		return UpdateActionResult{}, err
	}
	op.WaitPID = updateWaitPID()
	op.Phase = "validating"
	if info.Trusted {
		// F02: stable owner fencing token and initial lease epoch are written
		// into both the file lock and the durable control job.
		if op.OwnerIdentity == "" {
			op.OwnerIdentity = currentOwnerIdentity()
		}
		if op.LeaseEpoch == 0 {
			op.LeaseEpoch = 1
		}
	}
	if err := s.saveUpdateOp(op); err != nil {
		return UpdateActionResult{}, err
	}
	if err := s.acquireUpdateLock(op); err != nil {
		op.Phase = "failed"
		op.Error = err.Error()
		_ = s.saveUpdateOp(op)
		return UpdateActionResult{}, err
	}
	// F02: durable control job + cross-process OS mutex for trusted updates.
	if !dryRun {
		if taskErr := s.requireIdleTasks(""); taskErr != nil {
			s.releaseUpdateLock(op.ID)
			_ = s.setUpdateOpPhase(op, "failed", taskErr.Error())
			return UpdateActionResult{}, taskErr
		}
	}
	var ctlJob *UpdateJobRecord
	var osRelease func() error
	if info.Trusted {
		ctl, cerr := s.UpdateControl()
		if cerr != nil {
			s.releaseUpdateLock(op.ID)
			return UpdateActionResult{}, fmt.Errorf("打开更新控制库失败: %w", cerr)
		}
		job, _, jerr := ctl.CreateOrGetJob(&UpdateJobRecord{
			ID:             op.ID,
			IdempotencyKey: op.ID,
			Kind:           "apply",
			SourceVersion:  op.SourceVersion,
			SourceCommit:   op.SourceCommit,
			TargetVersion:  info.LatestVersion,
			TargetCommit:   info.GitCommit,
			ReleaseID:      info.ReleaseKeyID + ":" + info.LatestVersion,
			KeyID:          info.ReleaseKeyID,
			ReleaseSeq:     info.ReleaseSeq,
			ZIPURL:         info.DownloadURL,
			ZIPSHA256:      info.SHA256,
			ZIPSize:        info.Size,
			ManifestSHA256: info.ManifestSHA256,
			ScriptPath:     "",
			OwnerIdentity:  op.OwnerIdentity,
			OwnerPID:       op.PID,
			LeaseEpoch:     op.LeaseEpoch,
			Phase:          jobPhasePrepared,
		})
		if jerr != nil {
			s.releaseUpdateLock(op.ID)
			return UpdateActionResult{}, fmt.Errorf("创建更新作业失败: %w", jerr)
		}
		ctlJob = job
		// A03: bind the immutable release identity to this job exactly once.
		// A later Check/download must never rewrite it; a different identity
		// is a hard mismatch and fails closed before any file mutation.
		if releaseID != nil {
			if _, berr := ctl.BindJobReleaseIdentity(op.ID, releaseID); berr != nil {
				s.releaseUpdateLock(op.ID)
				return UpdateActionResult{OperationID: op.ID}, fmt.Errorf("%w: %v", ErrJobIdentityMismatch, berr)
			}
		}
		// F02/A04: fenced lease claim for the real apply owner. A claim CAS or
		// control failure fails closed instead of launching the updater with a
		// stale/zero epoch.
		claimedJob, newEpoch, newOwner, claimErr := s.claimUpdateJobLease(op.ID, job.OwnerIdentity, job.LeaseEpoch)
		if claimErr != nil {
			s.releaseUpdateLock(op.ID)
			return UpdateActionResult{OperationID: op.ID}, fmt.Errorf("更新作业租约 claim 失败，拒绝应用: %w", claimErr)
		}
		if claimedJob != nil {
			ctlJob = claimedJob
		}
		op.OwnerIdentity = newOwner
		op.LeaseEpoch = newEpoch
		// The lock file was created with the pre-claim epoch. Publish the
		// claimed fence before rendering the updater script, which verifies
		// that lock.epoch == expectedEpoch before swapping any files.
		if fenceErr := s.syncUpdateLockFence(op.ID, op.LeaseID, op.OwnerIdentity, op.LeaseEpoch); fenceErr != nil {
			s.releaseUpdateLock(op.ID)
			return UpdateActionResult{}, fmt.Errorf("同步更新锁围栏失败: %w", fenceErr)
		}
		if ctlJob.Phase != jobPhasePrepared {
			ctlJob, jerr = ctl.CASPhase(op.ID, ctlJob.Revision, newOwner, newEpoch, jobPhasePrepared, "")
			if jerr != nil {
				s.releaseUpdateLockLease(op.ID, op.LeaseID)
				return UpdateActionResult{OperationID: op.ID}, jerr
			}
		}
		if ctlJob == nil || ctlJob.Kind != "apply" {
			s.releaseUpdateLockLease(op.ID, op.LeaseID)
			return UpdateActionResult{OperationID: op.ID}, ErrUpdateCASConflict
		}
		op.Kind = "apply"
		s.recordUpdateJobStep(op.ID, jobPhasePrepared, "apply-prepare", "", "prepared")
		_ = ctl.AppendEvent(op.ID, "info", "更新作业已持久化 owner="+job.OwnerIdentity)
		if rel, merr := acquireUpdateOSMutex(s.Paths.Roaming); merr != nil {
			s.releaseUpdateLock(op.ID)
			return UpdateActionResult{}, merr
		} else {
			osRelease = rel
		}
	}
	releaseOnError := true
	defer func() {
		if releaseOnError {
			s.releaseUpdateLock(op.ID)
			if osRelease != nil {
				// A04: surface a failed OS-mutex release instead of swallowing it.
				if relErr := osRelease(); relErr != nil {
					s.appendUpdateJobEvent(op.ID, "error", "OS mutex release failed: "+relErr.Error())
				}
			}
		}
	}()

	candidateDir := s.updateCandidateDir(op.ID)
	if err := os.RemoveAll(candidateDir); err != nil {
		return s.failApplyPreparation(op, info, err, "清理候选目录失败")
	}
	if err := os.MkdirAll(candidateDir, 0o755); err != nil {
		return s.failApplyPreparation(op, info, err, "创建候选目录失败")
	}
	if strings.HasSuffix(strings.ToLower(info.StagedPath), ".zip") {
		if err := extractUpdateZip(info.StagedPath, candidateDir); err != nil {
			return s.failApplyPreparation(op, info, err, "解压更新包失败")
		}
	} else {
		if err := copyFile(info.StagedPath, filepath.Join(candidateDir, filepath.Base(info.StagedPath))); err != nil {
			return s.failApplyPreparation(op, info, err, "复制更新包失败")
		}
	}
	// A zip may wrap everything in one top folder: flatten that folder inside
	// the immutable candidate directory.
	if entries, readErr := os.ReadDir(candidateDir); readErr == nil && len(entries) == 1 && entries[0].IsDir() {
		nested := filepath.Join(candidateDir, entries[0].Name())
		flat := filepath.Join(s.Paths.Local, "updates", op.ID, "candidate-flat")
		_ = os.RemoveAll(flat)
		if err := os.Rename(nested, flat); err == nil {
			_ = os.RemoveAll(candidateDir)
			_ = os.Rename(flat, candidateDir)
		}
	}
	if children, _ := os.ReadDir(candidateDir); len(children) == 0 {
		return s.failApplyPreparation(op, info, fmt.Errorf("更新包内容为空"), "更新包内容为空")
	}

	mainSHA, err := validateUpdateCandidate(candidateDir, info.LatestVersion, info.GitCommit, strict)
	if err != nil {
		return s.failApplyPreparation(op, info, err, "候选完整性校验失败")
	}
	// F09: the internal manifest bytes must match the digest pinned by the
	// verified envelope (not merely the manifest's own file hashes).
	if releaseID != nil {
		if merr := verifyInternalManifestHash(candidateDir, releaseID); merr != nil {
			return s.failApplyPreparation(op, info, merr, "候选清单摘要与签名 envelope 不一致")
		}
	}
	op.CandidateDir = candidateDir
	op.MainSHA256 = mainSHA
	op.Phase = "validated"
	if err := s.saveUpdateOp(op); err != nil {
		return UpdateActionResult{}, err
	}

	exe, err := currentExecutablePath()
	if err != nil {
		return s.failApplyPreparation(op, info, err, "无法定位当前程序目录")
	}
	appDir := filepath.Dir(exe)
	launchName := filepath.Base(exe)
	if _, statErr := os.Stat(filepath.Join(candidateDir, "LeeSandbox.exe")); statErr == nil {
		launchName = "LeeSandbox.exe"
	}
	backup := info.BackupPath
	if backup == "" {
		return s.failApplyPreparation(op, info, fmt.Errorf("没有可用的上一版本备份"), "没有可用的上一版本备份，拒绝应用更新（请先重新下载更新）")
	}
	backupApp := backupAppDir(backup)
	if _, serr := os.Stat(filepath.Join(backupApp, launchName)); serr != nil {
		return s.failApplyPreparation(op, info, serr, "版本备份不完整或不存在，拒绝应用更新")
	}
	// R02: no download/apply-preparation DB snapshot reuse. The unique switch
	// snapshot is created by PrepareUpdateExitSnapshot during maintenance,
	// immediately before the old process exits and the script moves files.
	info.DBBackupPath = ""
	info.DBSnapshotMetaPath = ""
	info.DBSnapshotCreatedAt = ""
	op.DBBackupPath = ""
	op.DBSnapshotMetaPath = ""
	op.DBSnapshotCreatedAt = ""

	dbOpts := opts.DBRestore
	if dbOpts.ExpectedToken == "" {
		dbOpts.ExpectedToken = info.DBConfirmToken
	}
	requestedDBPolicy := strings.TrimSpace(dbOpts.Policy)
	envPolicyFallback := false
	if requestedDBPolicy == "" {
		requestedDBPolicy = strings.TrimSpace(os.Getenv("LEE_SANDBOX_DB_RESTORE_POLICY"))
		envPolicyFallback = requestedDBPolicy != ""
	}
	dbOpts.AllowEnvFallback = envPolicyFallback
	dbPolicy, restoreDBOnFailure, dbPolicyWarning, dbPolicyErr := resolveDBRestorePolicy(requestedDBPolicy, dbOpts, strict)
	if dbPolicyErr != nil {
		return s.failApplyPreparation(op, info, dbPolicyErr, dbPolicyErr.Error())
	}
	// F03: preserve_current only decides successful data retention. A trusted
	// transactional release must restore the pre-switch DB on candidate
	// failure regardless of that choice; with isolated candidate DB the
	// original file is never moved, so this is a verified no-op recovery.
	failureRestore := failureDBRestoreEnabled(info.Trusted && strict, true)
	if failureRestore {
		restoreDBOnFailure = true
		op.FailureRestoreDB = true
		info.FailureRestoreDB = true
	}
	if dbPolicyWarning != "" {
		info.DBRestoreWarning = dbPolicyWarning
	} else {
		info.DBRestoreWarning = ""
	}
	info.DBRestorePolicy = dbPolicy
	info.DBRestoreConfirmed = dbPolicy == dbRestorePolicySnapshot
	info.DBMigrationVersion = info.LatestVersion
	info.DBDataScope = dbDataScopePreSwitch
	op.DBRestorePolicy = dbPolicy
	op.DBRestoreConfirmed = info.DBRestoreConfirmed
	op.DBConfirmToken = dbOpts.ConfirmToken
	op.DBMigrationVersion = info.LatestVersion
	op.DBDataScope = dbDataScopePreSwitch
	op.DBRestoreBeforeSwitch = false
	op.DBRestoreWarning = info.DBRestoreWarning

	if dryRun {
		releaseOnError = false
		s.releaseUpdateLock(op.ID)
		op.Phase = "dry_run"
		_ = s.saveUpdateOp(op)
		return updateActionResultFromOp(op, "预演：更新包可正常解压并通过清单校验，将替换 "+appDir+" 下的应用文件，失败自动回滚", false), nil
	}

	dir := s.updateDir(info.LatestVersion)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return s.failApplyPreparation(op, info, err, "创建更新脚本目录失败")
	}
	scriptPath := filepath.Join(dir, "apply-update.ps1")
	logPath := filepath.Join(dir, "apply.log")
	readyFile := filepath.Join(s.Paths.Local, "updates", op.ID, "ready.json")
	readyToken := randomHex(16)
	swapParent := filepath.Dir(appDir)
	if swapParent == "" || swapParent == "." {
		swapParent = appDir
	}
	params := updateScriptParams{
		OpID:                   op.ID,
		Kind:                   "apply",
		TargetVersion:          info.LatestVersion,
		ExpectedCommit:         info.GitCommit,
		SourceVersion:          op.SourceVersion,
		SourceCommit:           op.SourceCommit,
		SourceRequireReady:     updateManifestRequired(op.SourceVersion),
		SourceAllowLegacyReady: legacyReadyDegraded(op.SourceVersion),
		ExpectedOperationID:    op.ID,
		AppDir:                 appDir,
		CandidateDir:           candidateDir,
		BackupDir:              backupApp,
		LaunchName:             launchName,
		LockPath:               s.updateLockPath(),
		JournalPath:            s.updateOpPath(op.ID),
		LogPath:                logPath,
		ReadyFile:              readyFile,
		ReadyToken:             readyToken,
		DBPath:                 s.Paths.StateDB(),
		DBBackup:               "",
		DBSnapshotMeta:         s.updateDBSnapshotDir(op.ID),
		SwitchBlockedPath:      s.switchBlockedPath(op.ID),
		DBRestorePolicy:        dbPolicy,
		RestoreDBOnFailure:     restoreDBOnFailure,
		RestoreDBBeforeSwitch:  false,
		DBRestoreConfirmed:     info.DBRestoreConfirmed,
		DBConfirmToken:         dbOpts.ConfirmToken,
		DBMigrationVersion:     info.LatestVersion,
		DBDataScope:            dbDataScopePreSwitch,
		RequireReady:           strict,
		AllowLegacyReady:       legacyReadyDegraded(info.LatestVersion),
		OldPID:                 updateWaitPID(),
		HealthWaitMS:           updateCandidateHealthWait.Milliseconds(),
		ReadyTimeoutMS:         updateReadyTimeout.Milliseconds(),
		SwapParent:             swapParent,
		OSMutexName:            updateOSMutexName(s.Paths.Roaming),
		ExpectedOwner:          op.OwnerIdentity,
		ExpectedEpoch:          op.LeaseEpoch,
		CandidateDBPath:        filepath.Join(s.Paths.Roaming, dbGenerationsDir, "gen-"+op.ID, candidateDBSubdir, "state.db"),
		DBGenerationID:         "gen-" + op.ID,
		DBActivePointerPath:    s.Paths.ActiveDBPointer(),
		FailureRestoreDB:       failureRestore,
		ExpectedMainSHA256:     mainSHA,
		ExpectedManifestSHA256: info.ManifestSHA256,
	}
	if !info.Trusted {
		// Legacy 0.2.28/0.2.29 scripts do not understand the F02/F03 handoff.
		params.OSMutexName = ""
		params.ExpectedOwner = ""
		params.ExpectedEpoch = 0
		params.CandidateDBPath = ""
		params.DBGenerationID = ""
		params.DBActivePointerPath = ""
		params.ExpectedMainSHA256 = ""
		params.ExpectedManifestSHA256 = ""
	}
	script := renderUpdatePowerShell(params)
	if err := os.WriteFile(scriptPath, []byte("\ufeff"+script), 0o700); err != nil {
		return s.failApplyPreparation(op, info, err, "写入更新脚本失败")
	}

	op.ScriptPath = scriptPath
	op.LogPath = logPath
	op.CandidateDBPath = params.CandidateDBPath
	op.DBGenerationID = params.DBGenerationID
	op.DBActivePointerPath = params.DBActivePointerPath
	op.Phase = "staged"
	if err := s.saveUpdateOp(op); err != nil {
		return UpdateActionResult{}, err
	}
	if ctlJob != nil {
		if ctl, cerr := s.UpdateControl(); cerr == nil {
			if bindErr := ctl.BindJobPaths(op.ID, scriptPath, candidateDir, op.DBBackupPath,
				params.CandidateDBPath, params.DBGenerationID); bindErr != nil {
				_ = ctl.AppendEvent(op.ID, "warn", "绑定作业路径失败: "+bindErr.Error())
			}
		}
	}
	info.OperationID = op.ID
	info.ApplyOpID = op.ID
	info.CandidateDir = candidateDir
	info.MainSHA256 = mainSHA
	info.State = "staged"
	info.Error = ""
	if err := s.saveUpdateInfo(info); err != nil {
		return UpdateActionResult{}, fmt.Errorf("持久化更新任务状态失败，未启动更新脚本：%w", err)
	}
	runOp := s.BeginOp("update-apply", info.LatestVersion, "准备安装更新 "+info.LatestVersion)
	s.FinishOp(runOp, nil, scriptPath)
	// The lock intentionally remains for the detached script. It is released
	// only after the old process exits and the script reaches a terminal state.
	releaseOnError = false
	message := "更新已暂存，请启动更新脚本，等确认接管后再退出应用"
	if dbPolicy == dbRestorePolicySnapshot {
		message += "，并在确认后恢复切换前数据库快照（迁移后当前数据会先完整保留）"
	} else {
		message += "；默认保留迁移后的当前数据库数据"
	}
	if dbPolicyWarning != "" {
		message += "；" + dbPolicyWarning
	}
	return updateActionResultFromOp(op, message, false), nil
}

func updateActionResultFromOp(op *UpdateOperation, message string, alreadyRunning bool) UpdateActionResult {
	if op == nil {
		return UpdateActionResult{Message: message, AlreadyRunning: alreadyRunning}
	}
	return UpdateActionResult{
		Message:                message,
		OperationID:            op.ID,
		ScriptPath:             op.ScriptPath,
		NeedsRestart:           op.Phase == "waiting_exit",
		TargetVersion:          op.TargetVersion,
		AlreadyRunning:         alreadyRunning,
		DBRestorePolicy:        op.DBRestorePolicy,
		DBRestoreConfirmed:     op.DBRestoreConfirmed,
		DBConfirmToken:         op.DBConfirmToken,
		DBSnapshotPath:         op.DBBackupPath,
		DBSnapshotMetaPath:     op.DBSnapshotMetaPath,
		DBMigrationVersion:     op.DBMigrationVersion,
		DBSnapshotCreatedAt:    op.DBSnapshotCreatedAt,
		DBDataScope:            op.DBDataScope,
		DBCurrentDataBackupDir: op.DBCurrentDataBackupDir,
		DBRestoreStatus:        op.DBRestoreStatus,
		DBRestoreWarning:       op.DBRestoreWarning,
	}
}

func (s *Service) failApplyPreparation(op *UpdateOperation, info UpdateInfo, cause error, userMessage string) (UpdateActionResult, error) {
	if op != nil {
		op.Phase = "failed"
		op.Error = cause.Error()
		_ = s.saveUpdateOp(op)
		s.advanceUpdateJobPhase(op.ID, jobPhaseFailed, cause.Error())
		s.releaseUpdateLock(op.ID)
	}
	info.State = "error"
	info.Error = userMessage
	if info.OperationID == "" && op != nil {
		info.OperationID = op.ID
	}
	s.saveUpdateInfo(info)
	return UpdateActionResult{}, fmt.Errorf("%w: %s: %v", ErrInvalid, userMessage, cause)
}

type updateScriptParams struct {
	OpID                   string
	Kind                   string
	TargetVersion          string
	ExpectedCommit         string
	SourceVersion          string
	SourceCommit           string
	SourceRequireReady     bool
	SourceAllowLegacyReady bool
	ExpectedOperationID    string
	AppDir                 string
	CandidateDir           string
	BackupDir              string
	LaunchName             string
	LockPath               string
	JournalPath            string
	LogPath                string
	ReadyFile              string
	ReadyToken             string
	DBPath                 string
	DBBackup               string
	DBSnapshotMeta         string
	SwitchBlockedPath      string
	DBRestorePolicy        string
	RestoreDBOnFailure     bool
	RestoreDBBeforeSwitch  bool
	DBRestoreConfirmed     bool
	DBConfirmToken         string
	DBMigrationVersion     string
	DBDataScope            string
	DBCurrentDataBackupDir string
	RequireReady           bool
	AllowLegacyReady       bool
	OldPID                 int
	HealthWaitMS           int64
	ReadyTimeoutMS         int64
	SwapParent             string
	// F02/F03 transaction handoff.
	OSMutexName         string
	ExpectedOwner       string
	ExpectedEpoch       int64
	CandidateDBPath     string
	DBGenerationID      string
	DBActivePointerPath string
	FailureRestoreDB    bool
	// Legacy rollback (<0.2.30) DB materialization. The current effective DB
	// is copied to the default state.db and the active pointer is archived
	// before a legacy target is launched; failure reverses the operation.
	LegacyMaterialize bool
	LegacyCurrentDB   string
	LegacyDefaultDB   string
	LegacyPointerPath string
	LegacyBackupDir   string
	LegacySnapshotDir string
	// F09 post-swap byte verification (trusted only). The main SHA is the
	// validated launcher hash; the manifest SHA is the envelope-pinned
	// internal update-manifest.json hash. Empty for legacy feeds.
	ExpectedMainSHA256     string
	ExpectedManifestSHA256 string
}

func renderUpdatePowerShell(p updateScriptParams) string {
	// Journal kind is "apply". The two-phase script calls that operation
	// "update". A non-isolated legacy apply has no candidate DB to commit.
	if p.Kind == "apply" && p.CandidateDBPath != "" {
		p.Kind = "update"
	}
	template := `$ErrorActionPreference = 'Stop'
$log = __LOG__
function Log([string]$m) { "$(Get-Date -Format o) $m" | Out-File -LiteralPath $log -Append -Encoding utf8 }
$script:journalRevision = 0
function Set-Phase([string]$phase, [string]$errText, [int64]$ExpectedRevision = -1, $Extra = $null) {
  $j = $null
  if (Test-Path -LiteralPath $journalPath) { $j = Get-Content -LiteralPath $journalPath -Raw -Encoding UTF8 | ConvertFrom-Json }
  if ($null -eq $j) { $j = [pscustomobject]@{ id=$opId; kind=$kind; revision=0 } }
  if ($null -eq $j.PSObject.Properties['revision']) { $j | Add-Member -NotePropertyName revision -NotePropertyValue 0 }
  $actualRevision = [int64]$j.revision
  if ($ExpectedRevision -ge 0 -and $actualRevision -ne $ExpectedRevision) {
    throw ("journal revision conflict: expected " + $ExpectedRevision + " actual " + $actualRevision + "; aborting before commit or old-version deletion")
  }
  $j.phase = $phase
  $updatedAt = (Get-Date).ToUniversalTime().ToString('o')
  if ($null -ne $j.PSObject.Properties['updated_at']) { $j.updated_at = $updatedAt }
  else { $j | Add-Member -NotePropertyName updated_at -NotePropertyValue $updatedAt }
  $j.revision = $actualRevision + 1
  if ($phase -eq 'committed') {
    if ($null -ne $j.PSObject.Properties['committed']) { $j.committed = $true }
    else { $j | Add-Member -NotePropertyName committed -NotePropertyValue $true }
  }
  if ($errText) {
    if ($null -ne $j.PSObject.Properties['error']) { $j.error = $errText }
    else { $j | Add-Member -NotePropertyName error -NotePropertyValue $errText }
  }
  if ($null -ne $Extra) {
    foreach ($prop in $Extra.PSObject.Properties) {
      if ($null -ne $j.PSObject.Properties[$prop.Name]) { $j.$($prop.Name) = $prop.Value }
      else { $j | Add-Member -NotePropertyName $prop.Name -NotePropertyValue $prop.Value }
    }
  }
  $tmp = $journalPath + '.tmp-' + [guid]::NewGuid().ToString('N')
  try {
    $json = $j | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $journalPath -Force -ErrorAction Stop
    $readback = Get-Content -LiteralPath $journalPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([string]$readback.phase -ne $phase) { throw ("journal readback phase mismatch: " + $readback.phase) }
    if ($phase -eq 'committed' -and -not $readback.committed) { throw 'journal committed flag was not persisted' }
    $script:journalRevision = [int64]$readback.revision
  } catch {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    Log ("phase write failed: " + $_.Exception.Message)
    throw
  }
}
function Exit-UpdateAbort([string]$Reason) {
  Log $Reason
  try {
    Set-Phase 'failed' $Reason $script:journalRevision $lastDBRestore
  } catch {
    Log ("CRITICAL: failed to persist abort phase: " + $_.Exception.Message)
  }
  exit 1
}
function Test-ReadyFileIdentity($rf, [int]$ExpectedPid, [string]$ExpectedOp, [string]$ExpectedNonce, [bool]$StrictIdentity, [bool]$AllowLegacyReady = $false) {
  if ($null -eq $rf) { return 'ready file is empty' }
  $rfPid = 0
  try { if ($rf.pid) { $rfPid = [int]$rf.pid } } catch { return 'ready file PID is invalid' }
  $legacyMissingPid = $AllowLegacyReady -and $ExpectedPid -gt 0 -and $rfPid -eq 0
  if (-not $legacyMissingPid -and $rfPid -ne $ExpectedPid) { return ("ready file PID mismatch: expected " + $ExpectedPid + " got " + $rfPid) }
  if (-not $rf.url) { return 'ready file URL is missing' }
  try {
    $u = [Uri]$rf.url
    if ($u.Scheme -ne 'http' -or $u.Host -ne '127.0.0.1') { return ('ready URL is not loopback http: ' + $rf.url) }
    $legacyRootPath = $AllowLegacyReady -and ($u.AbsolutePath -eq '' -or $u.AbsolutePath -eq '/')
    if (-not $legacyRootPath -and $u.AbsolutePath -ne '/api/update/ready') { return ('ready URL path is not fixed endpoint: ' + $u.AbsolutePath) }
    if ($u.Port -le 0) { return 'ready URL port is missing' }
  } catch { return ('ready URL invalid: ' + $_.Exception.Message) }
  if ($StrictIdentity -and -not $AllowLegacyReady) {
    if ($ExpectedOp -and [string]$rf.operation_id -ne $ExpectedOp) { return ("ready file operation mismatch: expected " + $ExpectedOp + " got " + $rf.operation_id) }
    if ($ExpectedNonce -and [string]$rf.nonce -ne $ExpectedNonce) { return 'ready file nonce mismatch' }
  }
  return $null
}
function Normalize-Version([string]$v) {
  if (-not $v) { return '' }
  $v = $v.Trim().TrimStart('v','V')
  $idx = $v.IndexOfAny(@('-','+',' '))
  if ($idx -ge 0) { $v = $v.Substring(0,$idx) }
  return $v
}
function Resolve-ReadyHttpUrl([string]$raw, [bool]$allowLegacyReady = $false) {
  if (-not $allowLegacyReady) { return $raw }
  try {
    $u = [Uri]$raw
    if ($u.Scheme -eq 'http' -and $u.Host -eq '127.0.0.1' -and $u.Port -gt 0 -and ($u.AbsolutePath -eq '' -or $u.AbsolutePath -eq '/')) {
      return ('http://127.0.0.1:' + $u.Port + '/api/update/ready')
    }
  } catch {}
  return $raw
}
function Test-ReadyHttp([string]$url, [string]$token) {
  try {
    $req = [System.Net.HttpWebRequest]::Create($url)
    $req.Method = 'GET'
    $req.Proxy = $null
    $req.Timeout = 3000
    $req.Headers.Add('X-Lee-Token', $token)
    $resp = $req.GetResponse()
    try {
      $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
      $body = $sr.ReadToEnd()
      $sr.Close()
      return ($body | ConvertFrom-Json)
    } finally { $resp.Close() }
  } catch {
    if ($_.Exception.Response) {
      try {
        $httpCode = [int]$_.Exception.Response.StatusCode
        if ($httpCode -eq 401 -or $httpCode -eq 403) { throw ("ready HTTP authentication failed: " + $httpCode) }
      } catch {
        if ($_.Exception.Message -like 'ready HTTP authentication failed*') { throw }
      }
    }
    return $null
  }
}
# A01: the ready self-check is read-only. The old application directory is
# removed only after the candidate process returns a durable commit receipt
# (authenticated decision + job/active/seq CAS + pointer readback). The commit
# call is idempotent, so a network/pointer failure can be retried safely.
function Invoke-ExplicitCommit([string]$readyUrl, [string]$token, [string]$opId) {
  if ([string]::IsNullOrWhiteSpace($readyUrl)) { throw 'commit failed: ready URL is empty' }
  $commitUrl = $readyUrl -replace '/api/update/ready(\?.*)?$', '/api/update/commit'
  if ($commitUrl -eq $readyUrl) { throw 'commit failed: cannot derive commit URL from ready URL' }
  $bodyJson = @{ operation_id = $opId; nonce = [string]$status.nonce; lease_epoch = [int64]$expectedEpoch } | ConvertTo-Json -Compress
  $lastErr = ''
  for ($attempt = 1; $attempt -le 6; $attempt++) {
    $req = $null
    try {
      $req = [System.Net.HttpWebRequest]::Create($commitUrl)
      $req.Method = 'POST'
      $req.Proxy = $null
      $req.Timeout = 10000
      $req.ContentType = 'application/json; charset=utf-8'
      $req.Headers.Add('X-Lee-Token', $token)
      $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($bodyJson)
      $req.ContentLength = $bodyBytes.Length
      $stream = $req.GetRequestStream()
      $stream.Write($bodyBytes, 0, $bodyBytes.Length)
      $stream.Close()
      $resp = $req.GetResponse()
      try {
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
        $raw = $sr.ReadToEnd()
        $sr.Close()
      } finally { $resp.Close() }
      $parsed = $null
      try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null }
      if ($null -ne $parsed -and $parsed.ok -eq $true -and $parsed.receipt -and $parsed.receipt.status -eq 'committed' -and $parsed.receipt.operation_id -eq $opId -and $parsed.receipt.generation_id -eq ("gen-" + $opId) -and $parsed.receipt.pointer_materialized -eq $true) {
        Log ("explicit commit confirmed op=" + $opId + " decision=" + $parsed.receipt.decision_id + " seq=" + $parsed.receipt.accepted_seq)
        return $parsed.receipt
      }
      throw ('commit response did not contain a committed receipt: ' + $raw)
    } catch {
      $httpCode = 0
      $errBody = ''
      if ($_.Exception.Response) {
        try {
          $httpCode = [int]$_.Exception.Response.StatusCode
          $rs = $_.Exception.Response.GetResponseStream()
          if ($rs) { $sr2 = New-Object System.IO.StreamReader($rs); $errBody = $sr2.ReadToEnd(); $sr2.Close() }
        } catch {}
      }
      # 4xx (authentication/authorization/conflict/validation) is not safely
      # retryable and must abort before old files are removed.
      if ($httpCode -ge 400 -and $httpCode -lt 500) {
        throw ('explicit commit rejected HTTP ' + $httpCode + ': ' + $errBody)
      }
      $lastErr = $_.Exception.Message
      if ($attempt -lt 6) { Start-Sleep -Milliseconds ([Math]::Min(2000, 500 * $attempt)) }
    }
  }
  throw ('explicit commit failed after retries; old application retained: ' + $lastErr)
}
function Check-ReadyStatus($status, [int]$expectedPid, [string]$expectedVersion, [string]$expectedCommit, [string]$expectedOp, [string]$expectedNonce, [bool]$strictIdentity, [bool]$allowLegacyReady = $false) {
  if ($null -eq $status) { return 'ready endpoint returned no response' }
  if ($null -ne $status.ok -and -not $status.ok) { return 'ready status ok=false' }
  $statusPid = 0
  try { if ($status.pid) { $statusPid = [int]$status.pid } } catch { return 'ready status PID is invalid' }
  $legacyMissingPid = $allowLegacyReady -and $expectedPid -gt 0 -and $statusPid -eq 0
  if (-not $legacyMissingPid -and $statusPid -ne $expectedPid) { return ("ready PID mismatch: expected " + $expectedPid + " got " + $statusPid) }
  if ($strictIdentity -and -not $allowLegacyReady) {
    if (-not $status.build_info_ok) { return 'build_info_ok is false' }
  }
  if ($strictIdentity -and -not $allowLegacyReady) {
    if ($expectedOp -and [string]$status.operation_id -ne $expectedOp) { return ("ready operation mismatch: expected " + $expectedOp + " got " + $status.operation_id) }
    if ($expectedNonce -and [string]$status.nonce -ne $expectedNonce) { return 'ready nonce mismatch between file and HTTP response' }
    if (-not $status.git_commit) { return 'ready response is missing embedded git commit' }
  }
  $gotVersion = Normalize-Version ([string]$status.version)
  $wantVersion = Normalize-Version $expectedVersion
  if ($wantVersion -and $gotVersion -ne $wantVersion) { return ("ready version mismatch: expected " + $wantVersion + " got " + $gotVersion) }
  if ($expectedCommit) {
    if (-not $status.git_commit) { return 'ready response is missing git commit' }
    if ("$($status.git_commit)".ToLower() -ne $expectedCommit.ToLower()) {
      return ("ready commit mismatch: expected " + $expectedCommit + " got " + $status.git_commit)
    }
  }
  $dbReady = $status.db_ready
  if ($null -eq $dbReady) { $dbReady = $status.db_ok }
  if (-not $dbReady) { return 'database is not ready' }
  if (-not $status.migration_ok) { return 'database migration check failed' }
  if (-not $status.assets_ok) { return ('core assets check failed: ' + $status.assets_error) }
  return $null
}
function Test-CandidateIdentity($Proc, [string]$AppDir, [string]$ExpectedVersion) {
  if ($ExpectedVersion) {
    $bi = Join-Path $AppDir 'build-info.json'
    if (Test-Path -LiteralPath $bi) {
      try {
        $cj = Get-Content -LiteralPath $bi -Raw -Encoding UTF8 | ConvertFrom-Json
        if ((Normalize-Version "$($cj.version)") -ne (Normalize-Version $ExpectedVersion)) {
          return ("build-info version mismatch: expected " + $ExpectedVersion + " got " + $cj.version)
        }
      } catch { return ("build-info unreadable: " + $_.Exception.Message) }
    }
  }
  try {
    if ($Proc -and $Proc.Path) {
      $appFull = [IO.Path]::GetFullPath($AppDir).TrimEnd('\')
      $procDir = [IO.Path]::GetFullPath([IO.Path]::GetDirectoryName($Proc.Path)).TrimEnd('\')
      if ($procDir -and ($procDir -ne $appFull)) { return ("process image outside target dir: " + $Proc.Path) }
    }
  } catch {}
  return $null
}
$script:recoveryStarted = $false
function Start-RecoveryOnce([string]$Path, [string]$Reason, [string]$ReadyFile, [string]$ReadyToken, [string]$OperationID, [bool]$PassOperationID = $true) {
  if ($script:recoveryStarted) { Log ("recovery launch skipped (already started): " + $Reason); return $null }
  if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { Log ("CRITICAL: recovery launcher missing: " + $Path); return $null }
  # The failed candidate was launched with the isolated-DB environment
  # (STATE_DB/CANDIDATE/ACTIVE_POINTER). The recovered process is the previous
  # version and must not inherit those variables, otherwise its ready hook can
  # commit the candidate pointer / clear maintenance as if it were the new
  # release. Remove them for the recovery child only; the candidate process has
  # already been stopped.
  foreach ($recoveryEnvName in @('LEE_SANDBOX_STATE_DB','LEE_SANDBOX_DB_PATH','LEE_SANDBOX_CANDIDATE','LEE_SANDBOX_ACTIVE_POINTER')) {
    try { Remove-Item -Path ("Env:" + $recoveryEnvName) -ErrorAction SilentlyContinue } catch {}
  }
  try {
    $startParams = @{ FilePath = $Path; WorkingDirectory = (Split-Path $Path -Parent); PassThru = $true }
    if ($ReadyFile) {
      $startParams.ArgumentList = @('--update-ready-file', $ReadyFile, '--update-ready-token', $ReadyToken)
      if ($OperationID -and $PassOperationID) { $startParams.ArgumentList += @('--update-operation-id', $OperationID) }
    }
    $recoveryProc = Start-Process @startParams
    $script:recoveryStarted = $true
    Log ("recovery version started: " + $Path + " (" + $Reason + ")")
    return $recoveryProc
  } catch {
    Log ("recovery start failed: " + $Path + " :: " + $_.Exception.Message)
    return $null
  }
}
$script:recoveryLegacyDegraded = $false
# Clear-UpdateMaintenanceMarker removes the cross-process write barrier after
# a healthy target/recovery start. The barrier is intentionally left in place
# while a switch or DB recovery is unconfirmed; a stale marker must not block
# the recovered application's own writes for the full 15-minute TTL once the
# rollback has actually completed.
function Clear-UpdateMaintenanceMarker {
  $markerName = 'update-maintenance.json'
  $dirs = @()
  foreach ($dbFile in @($dbPath, $legacyDefaultDB, $candidateDbPath)) {
    if ($dbFile) {
      $d = Split-Path -Parent $dbFile
      if ($d) { $dirs += $d }
    }
  }
  foreach ($d in ($dirs | Select-Object -Unique)) {
    $mf = Join-Path $d $markerName
    if (Test-Path -LiteralPath $mf) {
      try {
        Remove-Item -LiteralPath $mf -Force -ErrorAction Stop
        Log ("maintenance barrier cleared after healthy start: " + $mf)
      } catch {
        Log ("WARN: failed to remove maintenance marker " + $mf + ": " + $_.Exception.Message)
      }
    }
  }
}
function Wait-RecoveryHealth($RecoveryProc, [string]$AppDir, [string]$ReadyFile, [string]$ReadyToken, [int]$TimeoutMS, [string]$ExpectedVersion = '', [string]$ExpectedCommit = '', [string]$ExpectedOperationID = '', [bool]$RequireReady = $true, [bool]$AllowLegacyReady = $false) {
  $deadline = (Get-Date).AddMilliseconds($TimeoutMS)
  $lastReadyError = ''
  $sawReadyResponse = $false
  while ((Get-Date) -lt $deadline) {
    if ($RecoveryProc -and $RecoveryProc.HasExited) {
      return ('recovered process exited early with code ' + $RecoveryProc.ExitCode)
    }
    if ($ReadyFile -and (Test-Path -LiteralPath $ReadyFile)) {
      try {
        $rf = Get-Content -LiteralPath $ReadyFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $rfPid = 0
        try { if ($rf.pid) { $rfPid = [int]$rf.pid } } catch { return 'recovery ready file PID is invalid' }
        if ($RecoveryProc -and $rfPid -ne 0 -and $rfPid -ne $RecoveryProc.Id) {
          return ("recovery ready file PID mismatch: expected " + $RecoveryProc.Id + " got " + $rfPid)
        }
        $pidAllowed = $RecoveryProc -and ($rfPid -eq $RecoveryProc.Id -or ($AllowLegacyReady -and $rfPid -eq 0))
        if ($pidAllowed) {
          $identityStrict = $RequireReady -and -not $AllowLegacyReady
          $fileIdentityErr = Test-ReadyFileIdentity $rf $RecoveryProc.Id $ExpectedOperationID '' $identityStrict $AllowLegacyReady
          if ($fileIdentityErr) {
            $lastReadyError = $fileIdentityErr
          } else {
            $url = $rf.url
            if (-not $url) { $url = 'http://127.0.0.1:' + $rf.port + '/api/update/ready' }
            $url = Resolve-ReadyHttpUrl ([string]$url) $AllowLegacyReady
            if ($rf.token -and "$($rf.token)" -ne $ReadyToken) { $lastReadyError = 'recovery ready file token mismatch' }
            else {
              $status = Test-ReadyHttp $url $ReadyToken
              if ($null -ne $status) {
                $sawReadyResponse = $true
                $readyErr = Check-ReadyStatus $status $RecoveryProc.Id $ExpectedVersion $ExpectedCommit $ExpectedOperationID '' $identityStrict $AllowLegacyReady
                if (-not $readyErr) {
                  $bi = Join-Path $AppDir 'build-info.json'
                  if (Test-Path -LiteralPath $bi) {
                    $cj = Get-Content -LiteralPath $bi -Raw -Encoding UTF8 | ConvertFrom-Json
                    if ($cj.version -and $status.version -and ((Normalize-Version "$($cj.version)") -ne (Normalize-Version "$($status.version)"))) {
                      $readyErr = 'recovery ready version mismatch: build-info ' + $cj.version + ' ready ' + $status.version
                    }
                    if ($ExpectedCommit -and $cj.git_commit -and ("$($cj.git_commit)".ToLower() -ne $ExpectedCommit.ToLower())) {
                      $readyErr = 'recovery build-info commit mismatch: expected ' + $ExpectedCommit + ' got ' + $cj.git_commit
                    }
                  }
                }
                if ($readyErr) { $lastReadyError = $readyErr } else { return $null }
              }
            }
          }
        }
      } catch {
        $lastReadyError = $_.Exception.Message
        if ($lastReadyError -match 'ready HTTP authentication failed|ready file PID mismatch|ready status ok=false|database|migration|assets|version mismatch|commit mismatch|operation mismatch|nonce mismatch') {
          return $lastReadyError
        }
      }
    }
    Start-Sleep -Milliseconds 100
  }
  if ($sawReadyResponse) { return ('recovered service ready check failed: ' + $lastReadyError) }
  if ($RecoveryProc -and -not $RecoveryProc.HasExited) {
    if ($RequireReady -and -not $AllowLegacyReady) {
      return ('strict recovery health check did not receive a valid authenticated ready response: ' + $lastReadyError)
    }
    if ($AllowLegacyReady -and $lastReadyError -and $lastReadyError -notmatch 'did not receive|no response|timeout|timed out|connection|connect|远程|无法连接') {
      return ('legacy recovery ready check failed: ' + $lastReadyError)
    }
    $bi = Join-Path $AppDir 'build-info.json'
    if (Test-Path -LiteralPath $bi) {
      if ($AllowLegacyReady) {
        $script:recoveryLegacyDegraded = $true
        Log 'legacy_degraded=true: recovery used process-alive/build-info fallback because this recovered source explicitly supports legacy ready protocol'
        return $null
      }
      return 'recovered process is alive but authenticated ready handshake is required and legacy fallback is disabled'
    }
    return 'recovered process is alive but build-info.json is missing'
  }
  return 'recovered process did not remain alive'
}
function Find-DBSnapshotMeta([string]$MetaPath) {
  if (-not $MetaPath) { return $null }
  if (Test-Path -LiteralPath $MetaPath -PathType Leaf) { return $MetaPath }
  if (Test-Path -LiteralPath $MetaPath -PathType Container) {
    $latest = Get-ChildItem -LiteralPath $MetaPath -Recurse -Filter 'metadata.json' -File -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latest) { return $latest.FullName }
  }
  return $null
}
function Write-DBMoveJournal([string]$JournalPath, $Entries) {
  $tmp = $JournalPath + '.tmp-' + [guid]::NewGuid().ToString('N')
  $json = @{ moved_at=(Get-Date).ToUniversalTime().ToString('o'); entries=$Entries } | ConvertTo-Json -Depth 6
  [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
  Move-Item -LiteralPath $tmp -Destination $JournalPath -Force -ErrorAction Stop
}
function Get-FileSha256Hex([string]$Path) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $stream = [System.IO.File]::OpenRead($Path)
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
    finally { $stream.Close() }
  } finally { $sha.Dispose() }
}
function Verify-DBSnapshotMeta([string]$MetaPath) {
  if (-not $MetaPath -or -not (Test-Path -LiteralPath $MetaPath -PathType Leaf)) { return 'switch DB snapshot metadata is missing' }
  try { $meta = Get-Content -LiteralPath $MetaPath -Raw -Encoding UTF8 | ConvertFrom-Json }
  catch { return ('snapshot metadata is unreadable: ' + $_.Exception.Message) }
  if (-not $meta.snapshot_path) { return 'snapshot metadata lacks snapshot_path' }
  if (-not (Test-Path -LiteralPath $meta.snapshot_path -PathType Leaf)) { return ('snapshot file is missing: ' + $meta.snapshot_path) }
  if ([int]$meta.schema_version -ne 1) { return ('snapshot schema version mismatch: ' + $meta.schema_version) }
  if ($meta.quick_check -and "$($meta.quick_check)" -ne 'ok') { return ('snapshot quick_check failed: ' + $meta.quick_check) }
  if ($meta.sha256) {
    $actual = Get-FileSha256Hex $meta.snapshot_path
    if ("$actual".ToLowerInvariant() -ne "$($meta.sha256)".ToLowerInvariant()) { return 'snapshot SHA256 mismatch' }
  }
  return $null
}
function Move-DBFilesWithJournal([string]$DbPath, [string]$BackupDir, [string]$BackupKind = 'pre-restore', [string]$Reason = '', [string]$DataScope = '', [string]$MigrationVersion = '') {
  $dbDir = Split-Path $DbPath -Parent
  New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
  $journalPath = Join-Path $BackupDir 'db-move-journal.json'
  $entries = @()
  foreach ($name in @('state.db','state.db-wal','state.db-shm')) {
    $source = Join-Path $dbDir $name
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { continue }
    $destination = Join-Path $BackupDir $name
    if (Test-Path -LiteralPath $destination) { throw ("destination already exists: " + $destination) }
    Move-Item -LiteralPath $source -Destination $destination -ErrorAction Stop
    $entries += [pscustomobject]@{
      name=$name; source=$source; destination=$destination;
      moved_at=(Get-Date).ToUniversalTime().ToString('o')
    }
    Write-DBMoveJournal $journalPath $entries
  }
  $manifest = [pscustomobject]@{
    backup_kind=$BackupKind
    reason=$Reason
    source_db=$DbPath
    backup_dir=$BackupDir
    moved_at=(Get-Date).ToUniversalTime().ToString('o')
    data_scope=$(if ($DataScope) { $DataScope } else { $dbDataScope })
    migration_version=$(if ($MigrationVersion) { $MigrationVersion } else { $dbMigrationVersion })
    snapshot_meta=$dbSnapshotMeta
    entries=$entries
  }
  $manifestPath = Join-Path $BackupDir 'current-data-backup.json'
  [System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
  return [pscustomobject]@{ entries=$entries; journal=$journalPath; manifest=$manifestPath; backup_dir=$BackupDir }
}
function Restore-DatabaseSnapshot([string]$DbPath, [string]$Snapshot, [string]$Reason, [string]$MetaPath, [string]$CurrentDataDir = '', [string]$DataScope = '', [string]$MigrationVersion = '') {
  $script:lastDBRestore = [pscustomobject]@{ status='failed'; reason=$Reason; snapshot=$Snapshot; meta=$MetaPath; current_data_backup_dir=''; restored_at=(Get-Date).ToUniversalTime().ToString('o') }
  $metaError = Verify-DBSnapshotMeta $MetaPath
  if ($metaError) { Log ("database snapshot metadata verification failed: " + $metaError); return $false }
  if ($MetaPath) {
    try {
      $meta = Get-Content -LiteralPath $MetaPath -Raw -Encoding UTF8 | ConvertFrom-Json
      if ($meta.snapshot_path) { $Snapshot = $meta.snapshot_path }
    } catch {}
  }
  if (-not $Snapshot -or -not (Test-Path -LiteralPath $Snapshot -PathType Leaf)) {
    Log ("database snapshot unavailable for restore: " + $Snapshot)
    return $false
  }
  $dbDir = Split-Path $DbPath -Parent
  if (-not (Test-Path -LiteralPath $dbDir)) { New-Item -ItemType Directory -Path $dbDir -Force | Out-Null }
  $stamp = Get-Date -Format 'yyyyMMddHHmmssfff'
  $tmpPath = Join-Path $dbDir ("state.db.restore-" + $PID + "-" + $stamp + ".tmp")
  if ($CurrentDataDir) {
    $oldBackupDir = $CurrentDataDir
  } else {
    $oldBackupDir = Join-Path $dbDir ("post-migration-current-db-" + $stamp)
  }
  $moved = $null
  try {
    if (Test-Path -LiteralPath $tmpPath) { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction Stop }
    Copy-Item -LiteralPath $Snapshot -Destination $tmpPath -Force -ErrorAction Stop
    $snapshotInfo = Get-Item -LiteralPath $tmpPath
    if ($snapshotInfo.Length -lt 16) { throw ("copied snapshot is too small: " + $snapshotInfo.Length + " bytes") }
    $stream = [System.IO.File]::OpenRead($tmpPath)
    try {
      $header = New-Object byte[] 16
      $read = $stream.Read($header, 0, 16)
      if ($read -ne 16) { throw "copied snapshot header is truncated" }
      $headerText = [System.Text.Encoding]::ASCII.GetString($header)
      if (-not $headerText.StartsWith("SQLite format 3")) { throw "copied snapshot is not a SQLite database" }
    } finally { $stream.Close() }
    if ($MetaPath) {
      $meta = Get-Content -LiteralPath $MetaPath -Raw -Encoding UTF8 | ConvertFrom-Json
      if ($meta.sha256) {
        $copiedHash = Get-FileSha256Hex $tmpPath
        if ("$copiedHash".ToLowerInvariant() -ne "$($meta.sha256)".ToLowerInvariant()) { throw 'copied snapshot SHA256 mismatch' }
      }
    }

    $moved = Move-DBFilesWithJournal $DbPath $oldBackupDir 'post-migration-current-data' $Reason $DataScope $MigrationVersion
    Move-Item -LiteralPath $tmpPath -Destination $DbPath -Force -ErrorAction Stop
    Log ("restored database snapshot: " + $Snapshot + " (" + $Reason + ")")
    if ($moved.entries.Count -gt 0) { Log ("post-migration current database files retained in independent directory with manifest: " + $oldBackupDir) }
    $script:lastDBRestore = [pscustomobject]@{
      status='restored'; reason=$Reason; snapshot=$Snapshot; meta=$MetaPath;
      current_data_backup_dir=$oldBackupDir; move_journal=$moved.journal; manifest=$moved.manifest;
      data_scope=($(if ($DataScope) { $DataScope } else { $dbDataScope }));
      migration_version=($(if ($MigrationVersion) { $MigrationVersion } else { $dbMigrationVersion }));
      restored_at=(Get-Date).ToUniversalTime().ToString('o')
    }
    return $true
  } catch {
    $restoreError = $_.Exception.Message
    Log ("database restore failed; original database was not replaced: " + $restoreError)
    $script:lastDBRestore = [pscustomobject]@{
      status='failed'; reason=$Reason; error=$restoreError; snapshot=$Snapshot; meta=$MetaPath;
      current_data_backup_dir=$(if ($moved) { $moved.backup_dir } else { $oldBackupDir });
      preserved_current_db=$true; restored_at=(Get-Date).ToUniversalTime().ToString('o')
    }
    if ($moved -and $moved.entries.Count -gt 0) {
      try {
        [array]::Reverse($moved.entries)
        foreach ($entry in $moved.entries) {
          if (Test-Path -LiteralPath $entry.destination -PathType Leaf) {
            Move-Item -LiteralPath $entry.destination -Destination $entry.source -Force -ErrorAction Stop
          }
        }
        Log ("original database files were reverse-restored from journal: " + $oldBackupDir)
      } catch {
        Log ("CRITICAL: failed to reverse database file moves; manual recovery directory=" + $oldBackupDir + " journal=" + $moved.journal + " error=" + $_.Exception.Message)
      }
    }
    if (Test-Path -LiteralPath $tmpPath) { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue }
    return $false
  }
}
function Stop-Candidate($Proc) {
  if ($Proc -and -not $Proc.HasExited) {
    try { $Proc.Kill(); $Proc.WaitForExit(3000) | Out-Null } catch {}
  }
}
function Test-SQLiteHeader([string]$Path) {
  if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
  try {
    $stream = [System.IO.File]::OpenRead($Path)
    try {
      if ($stream.Length -lt 16) { return $false }
      $header = New-Object byte[] 16
      $read = $stream.Read($header, 0, 16)
      if ($read -ne 16) { return $false }
      return ([System.Text.Encoding]::ASCII.GetString($header)).StartsWith('SQLite format 3')
    } finally { $stream.Close() }
  } catch { return $false }
}
function Move-LegacyFileWithRetry([string]$From, [string]$To, [int]$Attempts = 12, [int]$DelayMS = 200) {
  for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
    try {
      Move-Item -LiteralPath $From -Destination $To -Force -ErrorAction Stop
      return
    } catch {
      if ($attempt -ge $Attempts) { throw }
      Start-Sleep -Milliseconds $DelayMS
    }
  }
}
function Write-LegacyDBJournal([string]$JournalPath, $Entry) {
  $dir = Split-Path $JournalPath -Parent
  if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  $tmp = $JournalPath + '.tmp-' + [guid]::NewGuid().ToString('N')
  $json = $Entry | ConvertTo-Json -Depth 8
  [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
  Move-Item -LiteralPath $tmp -Destination $JournalPath -Force -ErrorAction Stop
}
function Move-LegacySidecarAside([string]$DbPath, [string]$DestDir, [string]$Reason) {
  $moved = @()
  if (-not $DbPath) { return $moved }
  New-Item -ItemType Directory -Path $DestDir -Force | Out-Null
  foreach ($f in @($DbPath, ($DbPath + '-wal'), ($DbPath + '-shm'), ($DbPath + '-journal'))) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
    $name = Split-Path $f -Leaf
    $dest = Join-Path $DestDir $name
    if (Test-Path -LiteralPath $dest) {
      $dest = Join-Path $DestDir ($name + '-' + (Get-Date -Format 'yyyyMMddHHmmssfff') + '-' + (Get-Random))
    }
    Move-LegacyFileWithRetry $f $dest
    $moved += [pscustomobject]@{ name=$name; source=$f; destination=$dest; reason=$Reason; moved_at=(Get-Date).ToUniversalTime().ToString('o') }
  }
  return $moved
}
# Reverse a completed legacy materialization: move the materialized default
# trio aside for forensics, restore the preserved original default trio in
# reverse order, and restore the archived active pointer. Returns $true only
# when every step is confirmed and the restored DB has a SQLite header.
function Undo-LegacyDBMaterialization([string]$JournalPath) {
  if (-not $JournalPath -or -not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) { return $true }
  $j = $null
  try { $j = Get-Content -LiteralPath $JournalPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $false }
  if ($null -eq $j) { return $false }
  # Idempotent: a previous inverse already restored the original files.
  if ($j.phase -eq 'rolled_back') {
    $alreadyOK = $true
    if ($j.default_db -and -not (Test-SQLiteHeader $j.default_db)) { $alreadyOK = $false }
    if ($j.pointer -and $j.pointer_move -and [string]$j.pointer_move.action -eq 'archived' -and -not (Test-Path -LiteralPath $j.pointer -PathType Leaf)) { $alreadyOK = $false }
    if ($alreadyOK) { return $true }
  }
  try {
    $backupDir = [string]$j.backup_dir
    if (-not $backupDir) { return $false }
    $forensicDir = Join-Path $backupDir ('materialized-failed-' + (Get-Date -Format 'yyyyMMddHHmmssfff'))
    # 1) Sweep whatever currently occupies the default path only once the
    #    materialization copy has started (the materialized copy and any
    #    WAL/SHM the legacy target may have created). During preservation
    #    failures the untouched original sidecars must stay in place. This
    #    never deletes data and avoids overwriting a restored original.
    if ($j.copy_started -eq $true -and $j.default_db) {
      $swept = Move-LegacySidecarAside $j.default_db $forensicDir 'legacy-materialized-default-before-rollback'
      if ($null -ne $j.PSObject.Properties['failure_artifacts']) {
        $j.failure_artifacts = @($j.failure_artifacts) + @($swept)
      } else {
        $j | Add-Member -NotePropertyName failure_artifacts -NotePropertyValue @($swept)
      }
    }
    # 2) Restore the original default trio in reverse move order.
    if ($j.default_moves) {
      $moves = @($j.default_moves)
      [array]::Reverse($moves)
      foreach ($m in $moves) {
        if ([string]$m.action -ne 'moved') { continue }
        if (-not (Test-Path -LiteralPath $m.destination -PathType Leaf)) {
          Log ("legacy inverse: preserved file missing: " + $m.destination)
          return $false
        }
        if (Test-Path -LiteralPath $m.source -PathType Leaf) {
          $conflictDir = Join-Path $backupDir ('restore-conflict-' + (Get-Date -Format 'yyyyMMddHHmmssfff'))
          Move-LegacySidecarAside $m.source $conflictDir 'conflict-before-original-restore' | Out-Null
        }
        Move-LegacyFileWithRetry $m.destination $m.source
      }
    }
    # 3) Restore the archived active pointer.
    if ($j.pointer_move -and [string]$j.pointer_move.action -eq 'archived') {
      $pDest = [string]$j.pointer_move.destination
      $pSrc = [string]$j.pointer_move.source
      if (Test-Path -LiteralPath $pDest -PathType Leaf) {
        if (Test-Path -LiteralPath $pSrc -PathType Leaf) {
          $ptrConflict = Join-Path $backupDir ('pointer-conflict-' + (Get-Date -Format 'yyyyMMddHHmmssfff'))
          New-Item -ItemType Directory -Path $ptrConflict -Force | Out-Null
          Move-Item -LiteralPath $pSrc -Destination (Join-Path $ptrConflict 'active-db-pointer.json') -Force -ErrorAction Stop
        }
        Move-LegacyFileWithRetry $pDest $pSrc
      }
    }
    # 4) Confirm the restored default DB and pointer.
    if ($j.default_db -and -not (Test-SQLiteHeader $j.default_db)) {
      Log ("legacy inverse: restored default DB header invalid: " + $j.default_db)
      return $false
    }
    if ($j.pointer -and $j.pointer_move -and [string]$j.pointer_move.action -eq 'archived') {
      if (-not (Test-Path -LiteralPath $j.pointer -PathType Leaf)) {
        Log ("legacy inverse: active pointer not restored: " + $j.pointer)
        return $false
      }
    }
    $j.phase = 'rolled_back'
    if ($null -ne $j.PSObject.Properties['rolled_back_at']) { $j.rolled_back_at = (Get-Date).ToUniversalTime().ToString('o') }
    else { $j | Add-Member -NotePropertyName rolled_back_at -NotePropertyValue ((Get-Date).ToUniversalTime().ToString('o')) }
    Write-LegacyDBJournal $JournalPath $j
    return $true
  } catch {
    Log ("CRITICAL: undo legacy DB materialization failed: " + $_.Exception.Message)
    return $false
  }
}
# Materialize the current effective DB at the legacy default path and archive
# the active pointer before a <0.2.30 target starts. The original default trio
# is preserved in the operation backup directory. Returns a result object; on
# failure the journal-driven inverse is attempted and the error is rethrown.
function Invoke-LegacyCurrentDBMaterialization {
  $script:legacyDBMaterializeAttempted = $true
  $result = [pscustomobject]@{ ok=$false; materialized=$false; pointer_archived=$false; inverse_confirmed=$false; journal=''; error='' }
  if (-not $legacyMaterialize) { return $result }
  if (-not $legacyDefaultDB) { $result.error = 'legacy default DB path is empty'; return $result }
  $defaultDir = Split-Path $legacyDefaultDB -Parent
  if (-not (Test-Path -LiteralPath $defaultDir)) { New-Item -ItemType Directory -Path $defaultDir -Force | Out-Null }
  if ($legacyBackupDir) { New-Item -ItemType Directory -Path $legacyBackupDir -Force | Out-Null }
  $journalPath = Join-Path $legacyBackupDir 'legacy-db-materialization-journal.json'
  $result.journal = $journalPath

  # Idempotent resume: a completed journal with a valid default means a prior
  # attempt already materialized; adopt it instead of moving files again.
  if (Test-Path -LiteralPath $journalPath -PathType Leaf) {
    try {
      $prior = Get-Content -LiteralPath $journalPath -Raw -Encoding UTF8 | ConvertFrom-Json
      if ($prior.phase -eq 'completed' -and (Test-SQLiteHeader $legacyDefaultDB)) {
        $script:legacyDBMaterialized = $true
        $script:legacyDBJournal = $journalPath
        $script:legacyPointerArchived = ($null -ne $prior.pointer_move)
        $result.ok = $true
        $result.materialized = $true
        $result.pointer_archived = ($null -ne $prior.pointer_move)
        $result.inverse_confirmed = $true
        return $result
      }
    } catch {}
  }

  $entries = [pscustomobject]@{
    phase='planned'
    created_at=(Get-Date).ToUniversalTime().ToString('o')
    op_id=$opId
    default_db=$legacyDefaultDB
    current_db=$legacyCurrentDB
    pointer=$legacyPointerPath
    backup_dir=$legacyBackupDir
    snapshot_dir=$legacySnapshotDir
    explicit_snapshot=$dbBackup
    explicit_meta=$dbSnapshotMeta
    snapshot_meta=$null
    source_kind=''
    default_moves=@()
    copied=@()
    pointer_move=$null
    copy_started=$false
    completed_at=''
    error=''
  }
  Write-LegacyDBJournal $journalPath $entries

  try {
    # 1) Choose a consistent source. Explicit confirmed history snapshot wins;
    #    otherwise prefer the verified exit-switch VACUUM snapshot; finally
    #    fall back to the stopped-writer raw DB trio.
    $sourceFile = ''
    $sourceKind = ''
    if ($dbBackup -and (Test-Path -LiteralPath $dbBackup -PathType Leaf)) {
      $metaErr = $null
      if ($dbSnapshotMeta) { $metaErr = Verify-DBSnapshotMeta $dbSnapshotMeta }
      if (-not $metaErr) {
        $sourceFile = $dbBackup
        $sourceKind = 'explicit_snapshot'
      } else {
        Log ("legacy materialization: explicit snapshot meta invalid (" + $metaErr + "); trying exit snapshot/raw files")
      }
    }
    if (-not $sourceFile -and $legacySnapshotDir) {
      $exitMeta = Find-DBSnapshotMeta $legacySnapshotDir
      if ($exitMeta) {
        $metaErr = Verify-DBSnapshotMeta $exitMeta
        if (-not $metaErr) {
          try {
            $exitSnap = (Get-Content -LiteralPath $exitMeta -Raw -Encoding UTF8 | ConvertFrom-Json).snapshot_path
            if ($exitSnap -and (Test-Path -LiteralPath $exitSnap -PathType Leaf)) {
              $sourceFile = $exitSnap
              $sourceKind = 'exit_snapshot'
              $entries.snapshot_meta = $exitMeta
            }
          } catch {}
        } else {
          Log ("legacy materialization: exit snapshot unusable (" + $metaErr + "); falling back to raw DB trio")
        }
      }
    }
    if (-not $sourceFile) {
      $sourceKind = 'raw_trio'
      if ($legacyCurrentDB -and (Test-SQLiteHeader $legacyCurrentDB)) {
        $sourceFile = $legacyCurrentDB
      } elseif (Test-SQLiteHeader $legacyDefaultDB) {
        $sourceFile = $legacyDefaultDB
      }
    }
    if (-not $sourceFile) { throw 'no valid current SQLite database source for legacy materialization' }
    $entries.source_kind = $sourceKind

    # 2) Preserve the original default trio. When the source is the default
    #    itself (same file), copy a safety snapshot instead of moving the
    #    live file out from under the source selection.
    $samePath = $false
    try {
      $samePath = ([IO.Path]::GetFullPath($sourceFile).TrimEnd('\') -ieq [IO.Path]::GetFullPath($legacyDefaultDB).TrimEnd('\'))
    } catch {}
    foreach ($f in @($legacyDefaultDB, ($legacyDefaultDB + '-wal'), ($legacyDefaultDB + '-shm'), ($legacyDefaultDB + '-journal'))) {
      if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
      $name = Split-Path $f -Leaf
      $dest = Join-Path $legacyBackupDir $name
      if ($samePath) {
        if (Test-Path -LiteralPath $dest) { throw ("safety backup already exists: " + $dest) }
        Copy-Item -LiteralPath $f -Destination $dest -Force -ErrorAction Stop
        $entries.default_moves += [pscustomobject]@{ name=$name; source=$f; destination=$dest; action='copied_safety' }
      } else {
        if (Test-Path -LiteralPath $dest) { throw ("backup destination already exists: " + $dest) }
        Move-LegacyFileWithRetry $f $dest
        $entries.default_moves += [pscustomobject]@{ name=$name; source=$f; destination=$dest; action='moved' }
      }
      $entries.phase = 'default_preserving'
      Write-LegacyDBJournal $journalPath $entries
    }
    $entries.phase = 'default_preserved'
    Write-LegacyDBJournal $journalPath $entries

    # 3) Materialize the chosen source at the default path. When the source
    #    is already the default DB there is nothing to copy; the safety copies
    #    above are retained and only the pointer is archived.
    if (-not $samePath) {
      $entries.copy_started = $true
      Write-LegacyDBJournal $journalPath $entries
      if ($sourceKind -ne 'raw_trio') {
        $tmpPath = $legacyDefaultDB + '.materialize-' + $PID + '-' + (Get-Date -Format 'yyyyMMddHHmmssfff') + '.tmp'
        if (Test-Path -LiteralPath $tmpPath) { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue }
        Copy-Item -LiteralPath $sourceFile -Destination $tmpPath -Force -ErrorAction Stop
        if (-not (Test-SQLiteHeader $tmpPath)) {
          Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
          throw 'materialized snapshot failed SQLite header check'
        }
        if (Test-Path -LiteralPath $legacyDefaultDB -PathType Leaf) { throw 'default DB still present after preservation' }
        Move-Item -LiteralPath $tmpPath -Destination $legacyDefaultDB -Force -ErrorAction Stop
        $entries.copied += [pscustomobject]@{ name=(Split-Path $legacyDefaultDB -Leaf); source=$sourceFile; destination=$legacyDefaultDB; action='moved_tmp' }
      } else {
        foreach ($suffix in @('', '-wal', '-shm', '-journal')) {
          $sf = $sourceFile + $suffix
          if (-not (Test-Path -LiteralPath $sf -PathType Leaf)) { continue }
          $df = $legacyDefaultDB + $suffix
          if (Test-Path -LiteralPath $df) { throw ("destination already exists before raw copy: " + $df) }
          Copy-Item -LiteralPath $sf -Destination $df -Force -ErrorAction Stop
          $entries.copied += [pscustomobject]@{ name=(Split-Path $df -Leaf); source=$sf; destination=$df; action='copied' }
        }
        if (-not (Test-SQLiteHeader $legacyDefaultDB)) { throw 'materialized raw DB failed SQLite header check' }
      }
      $entries.phase = 'materialized'
      Write-LegacyDBJournal $journalPath $entries
    } else {
      $entries.phase = 'data_already_default'
      Write-LegacyDBJournal $journalPath $entries
    }

    # 4) Archive (never delete) the active pointer so a legacy target cannot
    #    be confused by it and a later 0.2.30 restart falls back to default.
    if ($legacyPointerPath -and (Test-Path -LiteralPath $legacyPointerPath -PathType Leaf)) {
      $pDest = Join-Path $legacyBackupDir 'active-db-pointer.json'
      if (Test-Path -LiteralPath $pDest) { throw ("pointer archive already exists: " + $pDest) }
      Move-LegacyFileWithRetry $legacyPointerPath $pDest
      $entries.pointer_move = [pscustomobject]@{ source=$legacyPointerPath; destination=$pDest; action='archived' }
      $script:legacyPointerArchived = $true
    }
    $entries.phase = 'completed'
    $entries.completed_at = (Get-Date).ToUniversalTime().ToString('o')
    Write-LegacyDBJournal $journalPath $entries

    $script:legacyDBMaterialized = $true
    $script:legacyDBJournal = $journalPath
    $result.ok = $true
    $result.materialized = $true
    $result.pointer_archived = ($null -ne $entries.pointer_move)
    $result.inverse_confirmed = $true
    Log ("legacy DB materialization complete: source=" + $sourceKind + " default=" + $legacyDefaultDB + " backup=" + $legacyBackupDir)
    return $result
  } catch {
    $err = $_.Exception.Message
    Log ("legacy DB materialization failed; attempting journal inverse: " + $err)
    $entries.phase = 'materialize_failed'
    $entries.error = $err
    try { Write-LegacyDBJournal $journalPath $entries } catch {}
    $undoOK = Undo-LegacyDBMaterialization $journalPath
    $result.error = $err
    $result.inverse_confirmed = $undoOK
    $script:legacyDBJournal = $journalPath
    $script:legacyDBInverseConfirmed = $undoOK
    if (-not $undoOK) {
      throw ("legacy DB materialization failed and reverse recovery is unconfirmed (manual recovery dir=" + $legacyBackupDir + " journal=" + $journalPath + "): " + $err)
    }
    throw ("legacy DB materialization failed and was reversed: " + $err)
  }
}
function Stop-Candidate($Proc) {
  if ($Proc -and -not $Proc.HasExited) {
    try { $Proc.Kill(); $Proc.WaitForExit(3000) | Out-Null } catch {}
  }
}
function Clear-AppDirectoryForRestore([string]$AppDir, [string]$SwapRoot, [int]$RetryCount = 12, [int]$RetryDelayMS = 500) {
  if (-not $AppDir -or -not (Test-Path -LiteralPath $AppDir)) { return $true }
  for ($attempt = 1; $attempt -le $RetryCount; $attempt++) {
    try {
      Remove-Item -LiteralPath $AppDir -Recurse -Force -ErrorAction Stop
    } catch {
      Log ("attempt " + $attempt + " to remove candidate app directory failed: " + $_.Exception.Message)
    }
    if (-not (Test-Path -LiteralPath $AppDir)) { return $true }
    if ($attempt -lt $RetryCount) { Start-Sleep -Milliseconds $RetryDelayMS }
  }
  if (Test-Path -LiteralPath $AppDir) {
    if (-not $SwapRoot) { throw 'cannot quarantine locked candidate directory: swap root is empty' }
    New-Item -ItemType Directory -Force -Path $SwapRoot | Out-Null
    $quarantine = Join-Path $SwapRoot ('failed-candidate-' + (Get-Date -Format 'yyyyMMddHHmmssfff'))
    $suffix = 1
    while (Test-Path -LiteralPath $quarantine) {
      $quarantine = Join-Path $SwapRoot ('failed-candidate-' + (Get-Date -Format 'yyyyMMddHHmmssfff') + '-' + $suffix)
      $suffix++
    }
    Log ("candidate directory still locked; moving it aside to " + $quarantine)
    Move-Item -LiteralPath $AppDir -Destination $quarantine -ErrorAction Stop
    if (Test-Path -LiteralPath $AppDir) { throw ('quarantine move did not free app directory: ' + $AppDir) }
    Log ("leftover candidate directory quarantined: " + $quarantine)
  }
  return $true
}
function Restore-PreviousAppDirectory([string]$AppDir, [string]$OldDir, [string]$SwapRoot, [string]$LaunchName) {
  if (-not $OldDir -or -not (Test-Path -LiteralPath $OldDir -PathType Container)) {
    return ('previous version directory is missing: ' + $OldDir)
  }
  if (Test-Path -LiteralPath $AppDir) {
    try {
      $null = Clear-AppDirectoryForRestore $AppDir $SwapRoot
    } catch {
      return ('could not free target app directory: ' + $_.Exception.Message)
    }
  }
  if (Test-Path -LiteralPath $AppDir) {
    return ('target app directory still exists after cleanup/quarantine: ' + $AppDir)
  }
  try {
    Move-Item -LiteralPath $OldDir -Destination $AppDir -ErrorAction Stop
  } catch {
    return ('move previous version to app directory failed: ' + $_.Exception.Message)
  }
  $recoveryLauncher = Join-Path $AppDir $LaunchName
  if (-not (Test-Path -LiteralPath $recoveryLauncher -PathType Leaf)) {
    return ('restored launcher missing: ' + $recoveryLauncher)
  }
  return $null
}
function Test-ProcessUsesAppDirectory($Process, [string]$AppDir) {
  if ($null -eq $Process -or [string]::IsNullOrWhiteSpace($AppDir)) { return $false }
  $prefix = [IO.Path]::GetFullPath($AppDir).TrimEnd('\')
  $candidates = New-Object System.Collections.Generic.List[string]
  if ($Process.ExecutablePath) { $candidates.Add([string]$Process.ExecutablePath) }
  if ($Process.CommandLine) {
    $commandLine = ([string]$Process.CommandLine).TrimStart()
    if ($commandLine.StartsWith('"')) {
      $quoteEnd = $commandLine.IndexOf('"', 1)
      if ($quoteEnd -gt 1) { $commandLine = $commandLine.Substring(1, $quoteEnd - 1) }
    } else {
      $separator = $commandLine.IndexOfAny([char[]]@(' ', [char]9))
      if ($separator -gt 0) { $commandLine = $commandLine.Substring(0, $separator) }
    }
    if (-not [string]::IsNullOrWhiteSpace($commandLine)) { $candidates.Add($commandLine) }
  }
  foreach ($rawPath in $candidates) {
    $normalized = $rawPath.TrimEnd('\')
    try { $normalized = [System.IO.Path]::GetFullPath($normalized).TrimEnd('\') } catch {}
    if ($normalized -ieq $prefix -or $normalized.StartsWith($prefix + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
      return $true
    }
  }
  return $false
}
function Get-ScriptAncestorProcessIds() {
  $ids = New-Object System.Collections.Generic.HashSet[int]
  $currentPid = $PID
  for ($depth = 0; $depth -lt 64; $depth++) {
    if (-not $ids.Add([int]$currentPid)) { break }
    $parent = $null
    try { $parent = Get-CimInstance Win32_Process -Filter ("ProcessId=" + $currentPid) -ErrorAction SilentlyContinue } catch {}
    if ($null -eq $parent -or [int]$parent.ParentProcessId -le 0) { break }
    $currentPid = [int]$parent.ParentProcessId
  }
  return $ids
}
function Get-AppDirectoryLockProcesses([string]$AppDir) {
  $excludedPids = Get-ScriptAncestorProcessIds
  $allProcesses = @()
  try { $allProcesses = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) } catch { $allProcesses = @() }
  foreach ($process in $allProcesses) {
    if ($null -eq $process -or $null -eq $process.ProcessId) { continue }
    $processId = [int]$process.ProcessId
    if ($excludedPids.Contains($processId)) { continue }
    if (Test-ProcessUsesAppDirectory $process $AppDir) { $process }
  }
}
function Stop-AppDirectoryLockProcesses([string]$AppDir) {
  $targets = @(Get-AppDirectoryLockProcesses $AppDir)
  if ($targets.Count -eq 0) { return 0 }
  $stopped = 0
  foreach ($process in $targets) {
    $processId = [int]$process.ProcessId
    $processPath = [string]$process.ExecutablePath
    if (-not $processPath) { $processPath = [string]$process.CommandLine }
    try {
      Log ("stopping residual process holding app directory: pid=" + $processId + " name=" + $process.Name + " path=" + $processPath)
      Stop-Process -Id $processId -Force -ErrorAction Stop
      $stopped++
    } catch {
      Log ("failed to stop residual app process pid=" + $processId + ": " + $_.Exception.Message)
    }
  }
  if ($stopped -gt 0) { Start-Sleep -Milliseconds 300 }
  return $stopped
}
function Move-AppDirectoryAsideWithRetry([string]$Source, [string]$Destination, [int]$MaxAttempts = 30, [int]$DelayMS = 500, [string]$LockDirectory = '') {
  if (-not $LockDirectory) { $LockDirectory = $Source }
  if (-not (Test-Path -LiteralPath $Source -PathType Container)) { return $null }
  $lastError = ''
  for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
    try {
      Move-Item -LiteralPath $Source -Destination $Destination -ErrorAction Stop
      if (-not (Test-Path -LiteralPath $Destination -PathType Container)) { throw 'destination directory is missing after move' }
      if (Test-Path -LiteralPath $Source -PathType Container) { throw 'source directory still exists after move' }
      return $null
    } catch {
      $lastError = $_.Exception.Message
      if ($attempt -lt $MaxAttempts) {
        Log ("move current application directory aside attempt " + $attempt + "/" + $MaxAttempts + " failed: " + $lastError)
        Start-Sleep -Milliseconds $DelayMS
      }
    }
  }
  Log ("initial application directory move retries exhausted; checking exact app-dir processes: " + $lastError)
  $stoppedCount = Stop-AppDirectoryLockProcesses $LockDirectory
  if ($stoppedCount -gt 0) {
    for ($attempt = 1; $attempt -le 10; $attempt++) {
      try {
        Move-Item -LiteralPath $Source -Destination $Destination -ErrorAction Stop
        if (-not (Test-Path -LiteralPath $Destination -PathType Container)) { throw 'destination directory is missing after move' }
        if (Test-Path -LiteralPath $Source -PathType Container) { throw 'source directory still exists after move' }
        return $null
      } catch {
        $lastError = $_.Exception.Message
        Log ("post-cleanup application directory move attempt " + $attempt + "/10 failed: " + $lastError)
        if ($attempt -lt 10) { Start-Sleep -Milliseconds $DelayMS }
      }
    }
  }
  return ("move current application directory aside failed after retries and exact process cleanup: " + $lastError)
}
if ($env:LEE_SANDBOX_PS_FUNCTIONS_ONLY -eq '1') { return }
$pidToWait = __OLDPID__
$appDir = __APPDIR__
$candidateDir = __CANDIDATEDIR__
$backupDir = __BACKUPDIR__
$launch = __LAUNCH__
$lockPath = __LOCKPATH__
$journalPath = __JOURNALPATH__
$readyFile = __READYFILE__
$readyToken = __READYTOKEN__
$dbPath = __DBPATH__
$dbBackup = __DBBACKUP__
$dbSnapshotDir = __DBMETA__
$switchBlockedPath = __SWITCHBLOCKED__
$dbSnapshotMeta = Find-DBSnapshotMeta $dbSnapshotDir
if (-not $dbBackup -and $dbSnapshotMeta) {
  try { $dbBackup = (Get-Content -LiteralPath $dbSnapshotMeta -Raw -Encoding UTF8 | ConvertFrom-Json).snapshot_path } catch {}
}
$dbRestorePolicy = __DBPOLICY__
$restoreDbOnFailure = __RESTOREDB__
$restoreDbBeforeSwitch = __RESTOREBEFORE__
$dbRestoreConfirmed = __DBRESTORECONFIRMED__
$dbConfirmToken = __DBTOKEN__
$dbMigrationVersion = __DBMIGRATIONVERSION__
$dbDataScope = __DBDATASCOPE__
$dbCurrentDataBackupDir = __DBCURRENTBACKUP__
$requireReady = __REQUIREREADY__
$allowLegacyReady = __LEGACYREADY__
$healthWaitMS = __HEALTHWAIT__
$script:journalRevision = 0
if (Test-Path -LiteralPath $journalPath) {
  try {
    $initialJournal = Get-Content -LiteralPath $journalPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -ne $initialJournal.revision) { $script:journalRevision = [int64]$initialJournal.revision }
  } catch { Log ("warning: initial journal revision unreadable: " + $_.Exception.Message) }
}
if ($dbCurrentDataBackupDir) {
  $currentDataBackupDir = $dbCurrentDataBackupDir
} else {
  $currentDataBackupDir = Join-Path (Split-Path $dbPath -Parent) ("post-migration-current-db-" + (Get-Date -Format 'yyyyMMddHHmmssfff'))
}
$readyTimeoutMS = __READYTIMEOUT__
$expectedVersion = __VERSION__
$expectedCommit = __COMMIT__
$sourceVersion = __SOURCEVERSION__
$sourceCommit = __SOURCECOMMIT__
$sourceRequireReady = __SOURCEREQUIRED__
$sourceAllowLegacyReady = __SOURCELEGACY__
$expectedOperationId = __EXPECTEDOPID__
$opId = __OPID__
$kind = __KIND__
$swapParent = __SWAPPARENT__
$osMutexName = __OSMUTEXNAME__
$expectedOwner = __EXPECTEDOWNER__
$expectedEpoch = __EXPECTEPOCH__
$candidateDbPath = __CANDIDATEDBPATH__
$dbGenerationId = __DBGENID__
$dbActivePointerPath = __DBPOINTERPATH__
$failureRestoreDb = __FAILURERESTORE__
$expectedMainSha256 = __MAINSHA256__
$expectedManifestSha256 = __MANIFESTSHA256__
$legacyMaterialize = __LEGACYMATERIALIZE__
$legacyCurrentDB = __LEGACYCURRENTDB__
$legacyDefaultDB = __LEGACYDEFAULTDB__
$legacyPointerPath = __LEGACYPOINTER__
$legacyBackupDir = __LEGACYBACKUPDIR__
$legacySnapshotDir = __LEGACYSNAPSHOTDIR__
$script:legacyDBMaterialized = $false
$script:legacyDBMaterializeAttempted = $false
$script:legacyDBJournal = ''
$script:legacyDBInverseConfirmed = $false
$script:legacyPointerArchived = $false
$dbIsolated = [bool]$candidateDbPath
$committed = $false
$durableCommitReceipt = $false
$commitUncertain = $false
$commitToken = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$legacyReadyDegraded = $false
$lockFs = $null
$proc = $null
$oldDir = ''
$swapRoot = ''
$oldDirMoved = $false
$preserveInstallerAssets = $false
$dbRestored = $false
$dbRestoreAttempted = $false
$dbRestoreAlreadyAttempted = $false
$lastDBRestore = $null
function Write-ScriptLock([int]$OwnerPid, [string]$PhaseName) {
  $meta = [pscustomobject]@{
    pid=$OwnerPid
    created_at=(Get-Date).ToUniversalTime().ToString('o')
    lease_id=$(if ($lockFenced -and $handoffJson.lease_id) { [string]$handoffJson.lease_id } else { 'ps-' + [guid]::NewGuid().ToString('N') })
    owner_identity=[string]$expectedOwner
    epoch=[int64]$expectedEpoch
    process_created_at=([DateTimeOffset](Get-Process -Id $OwnerPid -ErrorAction Stop).StartTime).ToUnixTimeSeconds()
    operation_id=$opId
    phase=$PhaseName
    wait_pid=$pidToWait
  }
  $tmp = $lockPath + '.tmp-' + [guid]::NewGuid().ToString('N')
  [System.IO.File]::WriteAllText($tmp, (($meta | ConvertTo-Json -Compress)), (New-Object System.Text.UTF8Encoding($false)))
  Move-Item -LiteralPath $tmp -Destination $lockPath -Force -ErrorAction Stop
}
Log "$kind start op=$opId target=$expectedVersion candidate=$candidateDir"
Set-Phase 'waiting_exit' '' $script:journalRevision
try {
  if (Test-Path -LiteralPath $lockPath) {
    $existingLock = $null
    try { $existingLock = Get-Content -LiteralPath $lockPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $existingLock = $null }
    if ($null -ne $existingLock -and [string]$existingLock.operation_id -and [string]$existingLock.operation_id -ne $opId) {
      $oldPid = [int]$existingLock.pid
      if ($oldPid -gt 0 -and (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) {
        Exit-UpdateAbort ("abort: another update/rollback is running (pid " + $oldPid + " op=" + $existingLock.operation_id + ")")
      }
    }
  }
  # Do not delete the lock before waiting: the old owner keeps the same
  # operation identity until it exits, and the script atomically takes over
  # the lock file after the wait.
  try { Wait-Process -Id $pidToWait -Timeout 120 -ErrorAction SilentlyContinue } catch {}
  Start-Sleep -Milliseconds 800
  if (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue) {
    Exit-UpdateAbort ("abort: old process still running after wait timeout (pid " + $pidToWait + ")")
  }
  if ($switchBlockedPath -and (Test-Path -LiteralPath $switchBlockedPath)) {
    $blocked = Get-Content -LiteralPath $switchBlockedPath -Raw -Encoding UTF8 | ConvertFrom-Json
    throw ("abort before file swap because old process could not prepare a verified switch DB snapshot: " + $blocked.error)
  }
  # A04: acquire the cross-process OS mutex BEFORE validating the handoff
  # fence or touching the database. The Go owner has already exited
  # (Wait-Process above); an abandoned mutex is also treated as acquired.
  if ($osMutexName) {
    try {
      $script:osMutex = New-Object System.Threading.Mutex($false, $osMutexName)
      $mutexGot = $false
      try { $mutexGot = $script:osMutex.WaitOne(10000) }
      catch [System.Threading.AbandonedMutexException] { $mutexGot = $true }
      if (-not $mutexGot) { throw "timed out waiting for update OS mutex" }
      Log "acquired update OS mutex $osMutexName"
    } catch {
      throw ("acquire update OS mutex failed: " + $_.Exception.Message)
    }
  }
  # A04: strict fenced handoff validation. For a trusted/fenced update
  # (expected epoch or owner supplied), a missing, empty, unparseable or
  # foreign lock is a hard abort BEFORE any DB materialization or file swap.
  # The first line of update.lock remains the bare PID; metadata is the first
  # JSON object line written by the Go owner. Legacy unfenced updates
  # (expectedEpoch=0 and no owner) keep the historical lenient path.
  $lockFenced = ([int64]$expectedEpoch -gt 0) -or (($expectedOwner) -and ("$expectedOwner" -ne ''))
  if ($lockFenced) {
    if (-not (Test-Path -LiteralPath $lockPath)) {
      throw "handoff lock missing for fenced update (refusing to swap)"
    }
    $lockRaw = Get-Content -LiteralPath $lockPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($lockRaw)) {
      throw "handoff lock is empty for fenced update (refusing to swap)"
    }
    $handoffJson = $null
    foreach ($line in ($lockRaw -split "\r?\n")) {
      if ($line.TrimStart().StartsWith('{')) {
        try { $handoffJson = ($line | ConvertFrom-Json) }
        catch { throw ("handoff lock JSON is corrupt: " + $_.Exception.Message) }
        break
      }
    }
    if ($null -eq $handoffJson) {
      throw "handoff lock has no valid JSON metadata for fenced update (refusing to swap)"
    }
    if ($expectedOperationId -and [string]$handoffJson.operation_id -ne "$expectedOperationId") {
      throw ("handoff operation mismatch: lock=" + $handoffJson.operation_id + " expected=" + $expectedOperationId)
    }
    if ([int64]$handoffJson.epoch -ne [int64]$expectedEpoch) {
      throw ("hando epoch mismatch: lock=" + $handoffJson.epoch + " expected=" + $expectedEpoch)
    }
    if ($expectedOwner -and "$expectedOwner" -ne '' -and [string]$handoffJson.owner_identity -ne $expectedOwner) {
      throw "handoff owner identity mismatch"
    }
    Log "fenced handoff lock verified op=$expectedOperationId epoch=$expectedEpoch"
  }
  # Legacy target (<0.2.30) does not understand active-db-pointer.json and
  # opens the default state.db. Materialize the current effective DB there
  # (preserving the original default trio and archiving the pointer) only
  # after the OS mutex and fenced lock checks pass. Any failure is reversed
  # by the journal and the outer catch restores the 0.2.30 generation.
  if ($legacyMaterialize) {
    $legacyMat = Invoke-LegacyCurrentDBMaterialization
    if (-not $legacyMat.ok) {
      throw ("legacy current-DB materialization failed: " + $legacyMat.error)
    }
  }
  Write-ScriptLock $PID 'swapping'
  Set-Phase 'swapping' '' $script:journalRevision

  $swapRoot = Join-Path $swapParent ('.lee-' + $kind + '-' + [guid]::NewGuid().ToString('N'))
  $stagingDir = Join-Path $swapRoot 'candidate'
  $oldDir = Join-Path $swapRoot 'old'
  New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null
  Copy-Item -Path (Join-Path $candidateDir '*') -Destination $stagingDir -Recurse -Force -ErrorAction Stop
  # NSIS upgrades: the update ZIP is application payload only and does not
  # contain the uninstaller. Preserve the installer-owned root artifacts from
  # the current installed tree only when the candidate did not ship its own
  # copy: a future package may carry a newer Uninstall.exe/dat, and copying
  # unconditionally would roll those candidate assets back. Only missing
  # files are copied into staging. A portable (non-NSIS) tree has no
  # Uninstall.exe and is therefore left untouched.
  if (Test-Path -LiteralPath (Join-Path $appDir 'Uninstall.exe')) {
    $preserveInstallerAssets = $true
    foreach ($assetName in @('Uninstall.exe','Uninstall.dat','Uninstall.log','LeeSandbox.install-id')) {
      $assetSrc = Join-Path $appDir $assetName
      $assetDst = Join-Path $stagingDir $assetName
      if ((Test-Path -LiteralPath $assetSrc) -and -not (Test-Path -LiteralPath $assetDst)) {
        Copy-Item -LiteralPath $assetSrc -Destination $assetDst -ErrorAction Stop
      }
    }
    Log 'preserved NSIS installer-owned root artifacts across application swap'
  }
  if (-not (Test-Path -LiteralPath (Join-Path $stagingDir $launch))) { throw 'candidate launcher missing after immutable copy' }
  $candidateBi = Join-Path $stagingDir 'build-info.json'
  if (Test-Path -LiteralPath $candidateBi) {
    $cj = Get-Content -LiteralPath $candidateBi -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($expectedVersion -and (Normalize-Version "$($cj.version)") -ne (Normalize-Version $expectedVersion)) {
      throw ("candidate build-info version mismatch: " + $cj.version + " != " + $expectedVersion)
    }
  }
  if (Test-Path -LiteralPath $appDir) {
    $moveAsideError = Move-AppDirectoryAsideWithRetry $appDir $oldDir 30 500 $appDir
    if ($moveAsideError) { throw $moveAsideError }
  }
  $oldDirMoved = $true
  try {
    Move-Item -LiteralPath $stagingDir -Destination $appDir -ErrorAction Stop
    if (-not (Test-Path -LiteralPath (Join-Path $appDir $launch))) { throw 'launcher missing after swap' }
    # F09: post-swap byte/identity re-verification of the installed tree. The
    # move is local, but a hash/build-info mismatch means the installed bytes
    # are not the envelope-pinned candidate; the catch below restores the
    # previous app directory before any DB switch/launch.
    if ($requireReady -and -not $allowLegacyReady -and $expectedMainSha256) {
      $installedExe = Join-Path $appDir $launch
      $actualMainSha = Get-FileSha256Hex $installedExe
      if ("$actualMainSha".ToLowerInvariant() -ne "$expectedMainSha256".ToLowerInvariant()) {
        throw ("post-swap main bytes mismatch: expected " + $expectedMainSha256 + " got " + $actualMainSha)
      }
      if ($expectedManifestSha256) {
        $installedManifest = Join-Path $appDir 'update-manifest.json'
        if (-not (Test-Path -LiteralPath $installedManifest)) {
          throw 'post-swap update-manifest.json missing'
        }
        $actualManifestSha = Get-FileSha256Hex $installedManifest
        if ("$actualManifestSha".ToLowerInvariant() -ne "$expectedManifestSha256".ToLowerInvariant()) {
          throw ("post-swap manifest bytes mismatch: expected " + $expectedManifestSha256 + " got " + $actualManifestSha)
        }
      }
      $installedBi = Join-Path $appDir 'build-info.json'
      if (Test-Path -LiteralPath $installedBi) {
        $cj2 = Get-Content -LiteralPath $installedBi -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($expectedVersion -and (Normalize-Version "$($cj2.version)") -ne (Normalize-Version $expectedVersion)) {
          throw ("post-swap build-info version mismatch: " + $cj2.version + " != " + $expectedVersion)
        }
        if ($expectedCommit -and "$($cj2.git_commit)".ToLowerInvariant() -ne "$expectedCommit".ToLowerInvariant()) {
          throw ("post-swap build-info commit mismatch: " + $cj2.git_commit + " != " + $expectedCommit)
        }
      }
      Log 'post-swap byte/manifest/build-info verification passed'
    }
  } catch {
    Log "swap failed: $_; restoring previous directory"
    if (Test-Path -LiteralPath $appDir) { Remove-Item -LiteralPath $appDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $oldDir) { Move-Item -LiteralPath $oldDir -Destination $appDir -ErrorAction Stop }
    throw
  }
  $dbRestoreExtra = $null
  if ($legacyDBMaterialized) {
    $dbRestoreExtra = [pscustomobject]@{
      db_restore_status = 'legacy_current_db_materialized'
      db_restore_policy = $dbRestorePolicy
      legacy_target = $expectedVersion
      legacy_current_db = $legacyCurrentDB
      legacy_default_db = $legacyDefaultDB
      legacy_pointer_archived = $script:legacyPointerArchived
      legacy_backup_dir = $legacyBackupDir
      legacy_materialization_journal = $legacyDBJournal
      materialized_at = (Get-Date).ToUniversalTime().ToString('o')
    }
  }
  if ($restoreDbBeforeSwitch -and $dbPath) {
    $dbRestoreAttempted = $true
    $dbRestoreAlreadyAttempted = $true
    $dbSnapshotMeta = Find-DBSnapshotMeta $dbSnapshotMeta
    if (-not $dbBackup -and $dbSnapshotMeta) {
      try { $dbBackup = (Get-Content -LiteralPath $dbSnapshotMeta -Raw -Encoding UTF8 | ConvertFrom-Json).snapshot_path } catch {}
    }
    $dbRestored = Restore-DatabaseSnapshot $dbPath $dbBackup 'pre-switch confirmed restore' $dbSnapshotMeta $currentDataBackupDir $dbDataScope $dbMigrationVersion
    if (-not $dbRestored) {
      throw 'confirmed pre-switch database restore failed; migration-after current database was preserved and old version was not started'
    }
    $dbRestoreExtra = [pscustomobject]@{
      db_restore_status = 'restored'
      db_restore_policy = $dbRestorePolicy
      db_snapshot_path = $dbBackup
      db_snapshot_meta_path = $dbSnapshotMeta
      db_migration_version = $dbMigrationVersion
      db_data_scope = $dbDataScope
      db_current_data_backup_dir = $lastDBRestore.current_data_backup_dir
      db_restore_manifest = $lastDBRestore.manifest
      db_restored_at = $lastDBRestore.restored_at
    }
    Log ("confirmed database restore complete; post-migration data backup=" + $lastDBRestore.current_data_backup_dir)
  }
  Set-Phase 'ready_check' '' $script:journalRevision $dbRestoreExtra
  Log "$kind swap complete; starting candidate with ready handshake"
  Remove-Item -LiteralPath $readyFile -Force -ErrorAction SilentlyContinue
  # F03: launch the candidate against its isolated copied DB. The original
  # state.db is never moved or migrated before the candidate is healthy.
  if ($dbIsolated) {
    if (-not (Test-Path -LiteralPath $candidateDbPath)) {
      throw ("isolated candidate database missing before launch: " + $candidateDbPath)
    }
    $env:LEE_SANDBOX_STATE_DB = $candidateDbPath
    $env:LEE_SANDBOX_CANDIDATE = '1'
    $env:LEE_SANDBOX_COMMIT_TOKEN = $commitToken
    if ($dbActivePointerPath) { $env:LEE_SANDBOX_ACTIVE_POINTER = $dbActivePointerPath }
    Log ("candidate launched on isolated DB generation=" + $dbGenerationId + " path=" + $candidateDbPath)
  }
  $argList = '--update-ready-file "' + $readyFile + '" --update-ready-token "' + $readyToken + '" --update-operation-id "' + $expectedOperationId + '"'
  $startErr = $null
  try { $proc = Start-Process -FilePath (Join-Path $appDir $launch) -WorkingDirectory $appDir -ArgumentList $argList -PassThru -ErrorAction Stop } catch { $startErr = $_ }
  $env:LEE_SANDBOX_COMMIT_TOKEN = $null
  if ($startErr -or -not $proc) { throw ("candidate start failed: " + $startErr) }

  $readyOK = $false
  $readyReason = ''
  $deadline = (Get-Date).AddMilliseconds($readyTimeoutMS)
  while ((Get-Date) -lt $deadline) {
    if ($proc.HasExited) {
      if ($kind -eq 'rollback') { $readyReason = 'rollback target exited early with code ' + $proc.ExitCode }
      else { $readyReason = 'candidate exited early with code ' + $proc.ExitCode }
      break
    }
    if (Test-Path -LiteralPath $readyFile) {
      try {
        $rf = Get-Content -LiteralPath $readyFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $rfPid = 0
        try { if ($rf.pid) { $rfPid = [int]$rf.pid } } catch { throw 'ready file PID is invalid' }
        if ($rfPid -ne $proc.Id) {
          if ($allowLegacyReady -and $rfPid -eq 0) {
            Log 'legacy degraded ready file: PID omitted by old release; validating authenticated core readiness'
          } else {
            throw 'ready file PID mismatch'
          }
        }
        if ($rf.token -and "$($rf.token)" -ne $readyToken) { throw 'ready file token mismatch' }
        $identityStrict = $requireReady -and -not $allowLegacyReady
        $fileIdentityErr = Test-ReadyFileIdentity $rf $proc.Id $expectedOperationId $null $identityStrict $allowLegacyReady
        if ($fileIdentityErr) { throw $fileIdentityErr }
        $url = Resolve-ReadyHttpUrl ([string]$rf.url) $allowLegacyReady
        $status = Test-ReadyHttp $url $readyToken
        if ($null -ne $status) {
          $statusError = Check-ReadyStatus $status $proc.Id $expectedVersion $expectedCommit $expectedOperationId ([string]$rf.nonce) $identityStrict $allowLegacyReady
          if ($statusError) { throw $statusError }
          if ($allowLegacyReady -and (-not $status.operation_id -or -not $status.nonce)) {
            $legacyReadyDegraded = $true
            Log 'legacy degraded ready handshake: authenticated core checks passed; operation/nonce identity unsupported by this release'
          }
          $readyOK = $true
          break
        }
      } catch {
        $readyReason = $_.Exception.Message
        if ($_.Exception.Message -match 'version mismatch|commit mismatch|database|assets|ready PID|ready file PID|token mismatch|operation mismatch|nonce mismatch|loopback|fixed endpoint|URL|authentication|unauthorized|forbidden') { throw }
      }
    }
    Start-Sleep -Milliseconds 100
  }
  if (-not $readyOK) {
    if ($proc.HasExited) { throw $readyReason }
    if ($requireReady) { throw ("ready handshake timed out or failed: " + $readyReason) }
    if (-not $allowLegacyReady) { throw ("ready handshake failed and legacy degraded mode is not allowed: " + $readyReason) }
    Start-Sleep -Milliseconds $healthWaitMS
    if ($proc.HasExited) { throw 'candidate exited early' }
    $identityErr = Test-CandidateIdentity $proc $appDir $expectedVersion
    if ($identityErr) { throw ("candidate identity check failed: " + $identityErr) }
    $legacyReadyDegraded = $true
    Log 'legacy degraded health check passed (process alive and build-info version matched; authenticated ready endpoint unavailable)'
  }
  # A01: a healthy ready self-check is not a commit. A strict update must obtain
  # a durable committed receipt before releasing the barrier, marking the
  # journal committed or deleting the old application. A terminal-failed job
  # can return required=false/committed=false: that is NOT permission to clean
  # up. Only legacy degraded responses keep the historical behavior.
  $commitReceiptConfirmed = $false
  if ($kind -eq 'update' -and $null -ne $status) {
    if ($status.commit_committed -eq $true -or $status.commit_required -eq $true) {
      $commitUncertain = $true
      Invoke-ExplicitCommit $url $commitToken $expectedOperationId | Out-Null
      $commitUncertain = $false
      $commitReceiptConfirmed = $true
    }
  }
  if ($commitReceiptConfirmed) { $durableCommitReceipt = $true }
  if ($kind -eq 'update' -and -not $commitReceiptConfirmed) {
    if ($allowLegacyReady -and ($legacyReadyDegraded -or $null -eq $status)) {
      Log 'legacy degraded ready handshake without commit decision; keeping historical cleanup behavior'
    } else {
      $commitPhase = if ($null -ne $status) { [string]$status.commit_phase } else { 'unknown' }
      throw ("strict update has no durable commit receipt (phase=" + $commitPhase + ", committed=false); old application retained")
    }
  }

  # The target is healthy and committed; release the cross-process write
  # barrier so the newly started version can persist writes immediately
  # rather than waiting for the marker TTL.
  Clear-UpdateMaintenanceMarker

  # Journal commit must be durably persisted before old files are deleted.
  Set-Phase 'committed' '' $script:journalRevision $dbRestoreExtra
  $committed = $true
  if ($preserveInstallerAssets -and $expectedVersion) {
    try {
      $uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\LeeSandbox'
      if (Test-Path -LiteralPath $uninstallKey) {
        Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayVersion -Value $expectedVersion -ErrorAction Stop
        Log ("updated NSIS uninstall DisplayVersion=" + $expectedVersion)
      }
    } catch {
      Log ("warning: update NSIS uninstall DisplayVersion failed: " + $_.Exception.Message)
    }
  }
  Log "$kind success op=$opId; ready/identity check passed legacy_degraded=$legacyReadyDegraded"
  if (Test-Path -LiteralPath $oldDir) { Remove-Item -LiteralPath $oldDir -Recurse -Force -ErrorAction SilentlyContinue }
  if (Test-Path -LiteralPath $swapRoot) { Remove-Item -LiteralPath $swapRoot -Recurse -Force -ErrorAction SilentlyContinue }
  Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
} catch {
  $failure = $_.Exception.Message
  Log ("$kind failed op=" + $opId + ": " + $failure)
  if ($commitUncertain) {
    Log ("COMMIT UNKNOWN: keeping both generations for reconciliation, refusing automatic rollback op=" + $opId)
    exit 3
  }
  if ($durableCommitReceipt) {
    Log ("CRITICAL: commit decision/receipt was already durable before the local error; refusing to roll back committed generation or stop the committed candidate: " + $failure)
    exit 2
  }
  try { Set-Phase 'failed' $failure $script:journalRevision $lastDBRestore } catch { Log ("CRITICAL: failed to persist failed journal phase: " + $_.Exception.Message) }
  if (-not $committed) {
    Stop-Candidate $proc
    $dbRestoreAttempted = $false
    $dbRestoreError = ''
    if ($legacyDBMaterializeAttempted) {
      # Legacy materialization ran (or failed midway). Reverse it before
      # restoring the 0.2.30 app so the active pointer and current candidate
      # DB are intact for recovery. The journal is idempotent.
      $dbRestoreAttempted = $true
      $legacyUndoOK = $false
      if ($legacyDBJournal) { $legacyUndoOK = Undo-LegacyDBMaterialization $legacyDBJournal }
      if ($legacyUndoOK) {
        $dbRestored = $true
        $script:legacyDBInverseConfirmed = $true
        $lastDBRestore = [pscustomobject]@{
          restored=$true; db_restore_status='legacy_materialization_reversed';
          default_db=$legacyDefaultDB; pointer=$legacyPointerPath;
          backup_dir=$legacyBackupDir; journal=$legacyDBJournal;
          reversed_at=(Get-Date).ToUniversalTime().ToString('o')
        }
        Log 'legacy DB materialization reversed: original default DB and active pointer restored'
      } else {
        $dbRestored = $false
        $dbRestoreError = 'legacy DB materialization inverse recovery is unconfirmed; original default DB/pointer may remain in backup dir=' + $legacyBackupDir + ' journal=' + $legacyDBJournal
        Log $dbRestoreError
        try { Set-Phase 'failed' ($failure + '; ' + $dbRestoreError) $script:journalRevision $lastDBRestore } catch {}
      }
    }
    if (-not $dbRestoreAttempted -and $dbIsolated) {
      # F03: isolated candidate DB. The pre-switch original state.db was
      # never moved or migrated; the failed candidate copy is discarded and
      # the old app starts against the intact original generation.
      Log ("isolated candidate failure: original DB untouched at " + $dbPath + "; candidate DB=" + $candidateDbPath)
      $dbRestored = $true
      $dbRestoreAttempted = $true
      $lastDBRestore = [pscustomobject]@{
        restored=$true; db_restore_status='original_untouched_isolated';
        db_path=$dbPath; candidate_db_path=$candidateDbPath; generation_id=$dbGenerationId
      }
    } elseif (-not $dbRestoreAttempted -and $oldDirMoved -and $restoreDbOnFailure -and $dbPath -and -not $dbRestored -and -not $dbRestoreAlreadyAttempted) {
      $dbRestoreAttempted = $true
      $dbSnapshotMeta = Find-DBSnapshotMeta $dbSnapshotMeta
      if (-not $dbBackup -and $dbSnapshotMeta) {
        try { $dbBackup = (Get-Content -LiteralPath $dbSnapshotMeta -Raw -Encoding UTF8 | ConvertFrom-Json).snapshot_path } catch {}
      }
      $dbRestored = Restore-DatabaseSnapshot $dbPath $dbBackup 'candidate ready failure' $dbSnapshotMeta $currentDataBackupDir $dbDataScope $dbMigrationVersion
      if (-not $dbRestored) {
        $dbRestoreError = 'database snapshot restore/verification failed; original DB files were reverse-restored or remain in the post-migration backup directory; snapshot=' + $dbBackup + ' metadata=' + $dbSnapshotMeta
        Log $dbRestoreError
        try { Set-Phase 'failed' ($failure + '; ' + $dbRestoreError) $script:journalRevision $lastDBRestore } catch {}
      }
    }
    if ($oldDir -and (Test-Path -LiteralPath $oldDir)) {
      $restoreDirError = Restore-PreviousAppDirectory $appDir $oldDir $swapRoot $launch
      if ($restoreDirError) {
        Log ("CRITICAL: restore previous application directory failed: " + $restoreDirError)
      } else {
        Log ("previous application directory restored to " + $appDir)
      }
    }
    if ($dbRestoreAttempted -and -not $dbRestored) {
      Log 'CRITICAL: database recovery is unconfirmed; automatic old-version start is suppressed to avoid masking data loss. Manual DB recovery is required.'
      exit 3
    }
    $recoveryPath = Join-Path $appDir $launch
    if (-not (Test-Path -LiteralPath $recoveryPath)) {
      Log ("CRITICAL: recovery launcher missing; backup remains at " + $backupDir)
    } else {
      if ($ReadyFile) { Remove-Item -LiteralPath $ReadyFile -Force -ErrorAction SilentlyContinue }
      $recoveryOperationId = if ($sourceAllowLegacyReady) { '' } else { $expectedOperationId }
      $recoveryProc = Start-RecoveryOnce $recoveryPath ($kind + ' failure') $ReadyFile $ReadyToken $recoveryOperationId (-not $sourceAllowLegacyReady)
      if ($recoveryProc) {
        $recoveryHealthErr = Wait-RecoveryHealth $recoveryProc $appDir $ReadyFile $ReadyToken $healthWaitMS $sourceVersion $sourceCommit $recoveryOperationId $sourceRequireReady $sourceAllowLegacyReady
        if ($recoveryHealthErr) {
          Log ("recovery health check failed: " + $recoveryHealthErr)
          try { Set-Phase 'failed' ($failure + '; recovery health: ' + $recoveryHealthErr) $script:journalRevision $lastDBRestore } catch {}
          exit 4
        }
        if ($script:recoveryLegacyDegraded) {
          Log 'recovery health check passed with legacy_degraded=true'
        } else {
          Log 'recovery health check passed'
        }
        # Recovery is confirmed and the previous version is healthy; remove
        # the drain marker so its state writes are not blocked for the TTL.
        Clear-UpdateMaintenanceMarker
      }
    }
  }
  exit 1
} finally {
  if ($script:osMutex) {
    try { $script:osMutex.ReleaseMutex() } catch {}
    try { $script:osMutex.Dispose() } catch {}
  }
  if ($lockFs) { try { $lockFs.Dispose() } catch {} }
  try {
    if (Test-Path -LiteralPath $lockPath) {
      try {
        $ownerMeta = Get-Content -LiteralPath $lockPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]$ownerMeta.operation_id -eq $opId -and [int]$ownerMeta.pid -eq $PID) {
          Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
        }
      } catch { Log 'corrupt update lock retained for manual inspection' }
    }
  } catch {}
}
`
	repl := strings.NewReplacer(
		"__LOG__", quotePS(p.LogPath),
		"__JOURNALPATH__", quotePS(p.JournalPath),
		"__OLDPID__", strconv.Itoa(p.OldPID),
		"__APPDIR__", quotePS(p.AppDir),
		"__CANDIDATEDIR__", quotePS(p.CandidateDir),
		"__BACKUPDIR__", quotePS(p.BackupDir),
		"__LAUNCH__", quotePS(p.LaunchName),
		"__LOCKPATH__", quotePS(p.LockPath),
		"__READYFILE__", quotePS(p.ReadyFile),
		"__READYTOKEN__", quotePS(p.ReadyToken),
		"__DBPATH__", quotePS(p.DBPath),
		"__DBBACKUP__", quotePS(p.DBBackup),
		"__DBMETA__", quotePS(p.DBSnapshotMeta),
		"__SWITCHBLOCKED__", quotePS(p.SwitchBlockedPath),
		"__DBPOLICY__", quotePS(p.DBRestorePolicy),
		"__RESTOREDB__", map[bool]string{true: "$true", false: "$false"}[p.RestoreDBOnFailure],
		"__RESTOREBEFORE__", map[bool]string{true: "$true", false: "$false"}[p.RestoreDBBeforeSwitch],
		"__DBRESTORECONFIRMED__", map[bool]string{true: "$true", false: "$false"}[p.DBRestoreConfirmed],
		"__DBTOKEN__", quotePS(p.DBConfirmToken),
		"__DBMIGRATIONVERSION__", quotePS(p.DBMigrationVersion),
		"__DBDATASCOPE__", quotePS(p.DBDataScope),
		"__DBCURRENTBACKUP__", quotePS(p.DBCurrentDataBackupDir),
		"__REQUIREREADY__", map[bool]string{true: "$true", false: "$false"}[p.RequireReady],
		"__LEGACYREADY__", map[bool]string{true: "$true", false: "$false"}[p.AllowLegacyReady],
		"__EXPECTEDOPID__", quotePS(p.ExpectedOperationID),
		"__HEALTHWAIT__", strconv.FormatInt(p.HealthWaitMS, 10),
		"__READYTIMEOUT__", strconv.FormatInt(p.ReadyTimeoutMS, 10),
		"__VERSION__", quotePS(p.TargetVersion),
		"__COMMIT__", quotePS(p.ExpectedCommit),
		"__SOURCEVERSION__", quotePS(p.SourceVersion),
		"__SOURCECOMMIT__", quotePS(p.SourceCommit),
		"__SOURCEREQUIRED__", map[bool]string{true: "$true", false: "$false"}[p.SourceRequireReady],
		"__SOURCELEGACY__", map[bool]string{true: "$true", false: "$false"}[p.SourceAllowLegacyReady],
		"__OPID__", quotePS(p.OpID),
		"__KIND__", quotePS(p.Kind),
		"__SWAPPARENT__", quotePS(p.SwapParent),
		"__OSMUTEXNAME__", quotePS(p.OSMutexName),
		"__EXPECTEDOWNER__", quotePS(p.ExpectedOwner),
		"__EXPECTEPOCH__", strconv.FormatInt(p.ExpectedEpoch, 10),
		"__CANDIDATEDBPATH__", quotePS(p.CandidateDBPath),
		"__DBGENID__", quotePS(p.DBGenerationID),
		"__DBPOINTERPATH__", quotePS(p.DBActivePointerPath),
		"__FAILURERESTORE__", map[bool]string{true: "$true", false: "$false"}[p.FailureRestoreDB],
		"__MAINSHA256__", quotePS(p.ExpectedMainSHA256),
		"__MANIFESTSHA256__", quotePS(p.ExpectedManifestSHA256),
		"__LEGACYMATERIALIZE__", map[bool]string{true: "$true", false: "$false"}[p.LegacyMaterialize],
		"__LEGACYCURRENTDB__", quotePS(p.LegacyCurrentDB),
		"__LEGACYDEFAULTDB__", quotePS(p.LegacyDefaultDB),
		"__LEGACYPOINTER__", quotePS(p.LegacyPointerPath),
		"__LEGACYBACKUPDIR__", quotePS(p.LegacyBackupDir),
		"__LEGACYSNAPSHOTDIR__", quotePS(p.LegacySnapshotDir),
	)
	return repl.Replace(template)
}

// Track the install mutex release for a confirmed launch failure or a
// simulated old-process exit. A successful updater keeps it until exit.
var updateOSMutexReleases sync.Map // roaming -> func() error

// releaseUpdateOSMutexForTest releases the in-process named mutex after a
// simulated old-process exit in integration tests. Production keeps it until
// the process exits.
func releaseUpdateOSMutexForTest(roaming string) {
	if v, ok := updateOSMutexReleases.Load(roaming); ok {
		if rel, ok := v.(func() error); ok {
			_ = rel()
		}
		updateOSMutexReleases.Delete(roaming)
	}
}

// LaunchUpdateScript starts the prepared apply script detached; callers should
// then quit the application so the script can replace files.
func (s *Service) LaunchUpdateScript() error {
	info := s.LoadUpdateInfo()
	scriptPath := filepath.Join(s.updateDir(info.LatestVersion), "apply-update.ps1")
	if _, err := os.Stat(scriptPath); err != nil {
		return fmt.Errorf("%w: 更新脚本尚未生成", ErrNotFound)
	}
	if runtime.GOOS != "windows" {
		return fmt.Errorf("当前平台不支持自动应用更新")
	}
	opID := firstNonEmpty(info.ApplyOpID, info.OperationID)
	var op *UpdateOperation
	if opID != "" {
		if loaded, err := s.loadUpdateOp(opID); err == nil && loaded != nil {
			// Unsigned legacy releases retain their original download journal.
			if loaded.ID != opID || (loaded.Kind != "apply" && loaded.Kind != "download") ||
				!sameVersionNormalized(loaded.TargetVersion, info.LatestVersion) {
				return fmt.Errorf("%w: 更新任务与准备好的版本不一致，请核实更新任务", ErrInvalid)
			}
			if updateLaunchActive(loaded.Phase) {
				return fmt.Errorf("%w: 更新脚本已在运行，未重复启动", ErrUpdateAlreadyRunning)
			}
			op = loaded
		}
	}
	if op == nil {
		return fmt.Errorf("%w: 未找到可启动的更新任务", ErrNotFound)
	}
	if err := s.launchUpdateAndConfirm(op, scriptPath, updateHandoffTimeout); err != nil {
		return err
	}
	info.State = "applying"
	info.Error = ""
	info.ApplyOpID = op.ID
	info.OperationID = op.ID
	if err := s.saveUpdateInfo(info); err != nil {
		return errors.New("已收到更新交接信号，但无法保存任务状态，请保持应用打开并检查更新任务")
	}
	return nil
}

// ListUpdateBackups lists backed-up previous app versions oldest first, ordered
// by directory mtime (metadata) so callers that take the last entry really get
// the newest complete backup rather than relying on lexical order.
func (s *Service) ListUpdateBackups() []string {
	root := filepath.Join(s.Paths.Roaming, "updates", "backups")
	entries, err := os.ReadDir(root)
	if err != nil {
		return []string{}
	}
	type item struct {
		path string
		mod  time.Time
	}
	items := []item{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(root, e.Name())
		// Migrate the legacy marker/layout once, then require external
		// metadata, build info and a launcher under app/.
		meta, merr := migrateBackupLayout(p)
		if merr != nil || meta == nil || strings.TrimSpace(meta.Version) == "" {
			continue
		}
		app := backupAppDir(p)
		if _, serr := os.Stat(filepath.Join(app, "build-info.json")); serr != nil {
			continue
		}
		hasExe := false
		for _, name := range []string{"LeeSandbox.exe", "sandbox.exe"} {
			if st, serr := os.Stat(filepath.Join(app, name)); serr == nil && st.Size() > 0 {
				hasExe = true
				break
			}
		}
		if !hasExe {
			continue
		}
		ti := time.Time{}
		if st, serr := os.Stat(p); serr == nil {
			ti = st.ModTime()
		}
		items = append(items, item{path: p, mod: ti})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].mod.Equal(items[j].mod) {
			return items[i].mod.Before(items[j].mod)
		}
		return items[i].path < items[j].path
	})
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.path)
	}
	return out
}

func backupVersion(dir string) string {
	if meta, err := migrateBackupLayout(dir); err == nil && meta != nil {
		return meta.Version
	}
	return backupVersionFromMetadata(dir)
}

// PrepareRollback writes a script that restores the newest backup after exit.
func (s *Service) PrepareRollback() (UpdateActionResult, error) {
	return s.PrepareRollbackWithOptions(UpdateRollbackOptions{})
}

func (s *Service) PrepareRollbackWithOptions(opts UpdateRollbackOptions) (UpdateActionResult, error) {
	return s.prepareRollback(opts)
}

// backupMatchesID reports whether a backup path corresponds to the requested
// explicit backup id. Accepted forms: absolute path, directory base name,
// target version, or a metadata backup_id recorded in the backup layout.
func backupMatchesID(backup, backupID string) bool {
	id := strings.TrimSpace(backupID)
	if id == "" {
		return false
	}
	if backup == id || filepath.Base(filepath.Clean(backup)) == id {
		return true
	}
	if v := backupVersion(backup); v != "" && sameVersionNormalized(v, id) {
		return true
	}
	if meta, err := readBackupMetadata(backup); err == nil && meta != nil {
		if meta.BackupID != "" && meta.BackupID == id {
			return true
		}
	}
	return false
}

// selectRollbackBackup resolves the explicit backup_id or falls back to the
// newest backup for the legacy automatic path.
func selectRollbackBackup(backups []string, backupID string) (string, error) {
	if len(backups) == 0 {
		return "", fmt.Errorf("%w: 没有可回滚的版本备份", ErrNotFound)
	}
	if strings.TrimSpace(backupID) == "" {
		return backups[len(backups)-1], nil
	}
	for _, b := range backups {
		if backupMatchesID(b, backupID) {
			return b, nil
		}
	}
	return "", fmt.Errorf("%w: 指定的 backup_id=%q 不存在", ErrNotFound, backupID)
}

// rollbackScriptDir returns the directory for the rollback script/log.
// An explicit backup_id (manual rollback) gets an independent per-operation
// directory so concurrent/repeated rollbacks keep separate evidence; the
// legacy automatic/latest-backup path keeps the shared updates/rollback
// location that existing recovery log parsing depends on.
func rollbackScriptDir(roaming, opID, backupID string) string {
	dir := filepath.Join(roaming, "updates", "rollback")
	if strings.TrimSpace(backupID) != "" && strings.TrimSpace(opID) != "" {
		dir = filepath.Join(roaming, "updates", opID, "rollback")
	}
	return dir
}

func (s *Service) prepareRollback(opts UpdateRollbackOptions) (UpdateActionResult, error) {
	backups := s.ListUpdateBackups()
	backup, err := selectRollbackBackup(backups, opts.BackupID)
	if err != nil {
		return UpdateActionResult{}, err
	}
	if _, err := migrateBackupLayout(backup); err != nil {
		return UpdateActionResult{}, fmt.Errorf("备份布局无法迁移: %w", err)
	}
	backupApp := backupAppDir(backup)
	targetVersion := backupVersion(backup)
	expectedCommit := backupCommitFromMetadata(backup)
	exe, err := currentExecutablePath()
	if err != nil {
		return UpdateActionResult{}, err
	}
	appDir, launchName := filepath.Dir(exe), filepath.Base(exe)
	if _, serr := os.Stat(filepath.Join(backupApp, launchName)); serr != nil {
		if _, serr2 := os.Stat(filepath.Join(backupApp, "LeeSandbox.exe")); serr2 != nil {
			return UpdateActionResult{}, fmt.Errorf("最近的版本备份 %s 不完整（缺少可执行文件），拒绝回滚", backup)
		}
		launchName = "LeeSandbox.exe"
	}
	info := s.LoadUpdateInfo()
	var op *UpdateOperation
	if info.RollbackOpID != "" {
		if existing, loadErr := s.loadUpdateOp(info.RollbackOpID); loadErr == nil && existing != nil && existing.Kind == "rollback" {
			if existing.ID != info.RollbackOpID {
				return UpdateActionResult{}, fmt.Errorf("%w: 回滚任务标识不匹配，请核实更新任务", ErrInvalid)
			}
			if updateLaunchActive(existing.Phase) {
				res := updateActionResultFromOp(existing, "回滚任务正在进行，未重复启动", true)
				res.NeedsRestart = res.NeedsRestart && info.State == "rolling_back"
				return res, nil
			}
			if existing.LeaseEpoch == 0 && (existing.Phase == "failed" || existing.Phase == "staged" || existing.Phase == "created") {
				op = existing
			}
		}
	}
	if op == nil {
		op = newUpdateOperation("rollback", targetVersion, BuildVersion, expectedCommit)
		if err := s.saveUpdateOp(op); err != nil {
			return UpdateActionResult{}, err
		}
	}
	op.GitCommit = expectedCommit
	if op.SourceVersion == "" {
		op.SourceVersion = BuildVersion
	}
	if op.SourceCommit == "" {
		op.SourceCommit = BuildCommit
	}
	op.WaitPID = updateWaitPID()
	op.TargetVersion = targetVersion
	op.BackupDir = backup
	op.BackupID = firstNonEmpty(strings.TrimSpace(opts.BackupID), filepath.Base(filepath.Clean(backup)))
	op.Phase = "validating"
	if err := s.saveUpdateOp(op); err != nil {
		return UpdateActionResult{}, err
	}
	if err := s.acquireUpdateLock(op); err != nil {
		_ = s.setUpdateOpPhase(op, "failed", err.Error())
		return UpdateActionResult{}, err
	}
	releaseOnError := true
	defer func() {
		if releaseOnError {
			s.releaseUpdateLock(op.ID)
		}
	}()

	// The backup is copied into an immutable operation candidate directory.
	// The running application directory is never overwritten until the script
	// has stopped the old process and moved the current directory aside.
	if taskErr := s.requireIdleTasks(""); taskErr != nil {
		_ = s.setUpdateOpPhase(op, "failed", taskErr.Error())
		return UpdateActionResult{}, taskErr
	}
	candidateDir := s.updateCandidateDir(op.ID)
	if err := os.RemoveAll(candidateDir); err != nil {
		return s.failRollbackPreparation(op, info, err, "清理回滚候选目录失败")
	}
	if err := copyTree(backupApp, candidateDir); err != nil {
		return s.failRollbackPreparation(op, info, err, "复制回滚版本失败")
	}
	strict := updateManifestRequired(targetVersion)
	if strict {
		if _, err := validateUpdateCandidate(candidateDir, targetVersion, expectedCommit, true); err != nil {
			return s.failRollbackPreparation(op, info, err, "回滚候选完整性校验失败")
		}
	}
	// R2 P1-1: rollback uses the same policy parser as apply. The default is
	// preserve_current; restore_pre_switch_snapshot additionally requires
	// explicit confirmation and a verified pre-switch snapshot.
	dbOpts := opts.DBRestore
	if dbOpts.ExpectedToken == "" {
		dbOpts.ExpectedToken = firstNonEmpty(info.DBConfirmToken, op.DBConfirmToken)
	}
	requestedDBPolicy := firstNonEmpty(strings.TrimSpace(dbOpts.Policy), strings.TrimSpace(op.DBRestorePolicy))
	dbPolicy, restoreDBOnFailure, dbPolicyWarning, dbPolicyErr := resolveDBRestorePolicy(requestedDBPolicy, dbOpts, strict)
	if dbPolicyErr != nil {
		return s.failRollbackPreparation(op, info, dbPolicyErr, dbPolicyErr.Error())
	}
	originalSnapshotPath := firstNonEmpty(op.DBBackupPath, info.DBBackupPath)
	originalMetaPath := firstNonEmpty(op.DBSnapshotMetaPath, info.DBSnapshotMetaPath)
	snapshotCreatedAt := firstNonEmpty(op.DBSnapshotCreatedAt, info.DBSnapshotCreatedAt)
	if dbPolicy == dbRestorePolicySnapshot {
		resolvedMeta, metaErr := resolveDBSnapshotMetadataPath(originalMetaPath)
		if metaErr != nil {
			return s.failRollbackPreparation(op, info, metaErr, metaErr.Error())
		}
		originalMetaPath = resolvedMeta
		if originalSnapshotPath == "" {
			if meta, readErr := readDBSnapshotMetadata(originalMetaPath); readErr == nil && meta != nil {
				originalSnapshotPath = meta.SnapshotPath
				snapshotCreatedAt = meta.CreatedAt
			}
		}
		if originalSnapshotPath == "" || !fileExists(originalSnapshotPath) {
			return s.failRollbackPreparation(op, info, fmt.Errorf("切换前数据库快照不存在"), "未找到可恢复的切换前数据库快照，拒绝恢复")
		}
		if verified, _, _, _, verifyErr := VerifyDBSnapshot(originalSnapshotPath); verifyErr != nil || !verified {
			return s.failRollbackPreparation(op, info, fmt.Errorf("切换前数据库快照校验失败: %v", verifyErr), "切换前数据库快照校验失败，拒绝恢复")
		}
		if meta, readErr := readDBSnapshotMetadata(originalMetaPath); readErr == nil && meta != nil {
			snapshotCreatedAt = meta.CreatedAt
		}
	} else {
		// Preserve mode does not activate the old snapshot, but retaining its
		// metadata in the rollback journal keeps the audit trail complete.
		if originalMetaPath != "" {
			if resolved, metaErr := resolveDBSnapshotMetadataPath(originalMetaPath); metaErr == nil {
				originalMetaPath = resolved
			}
		}
	}
	// 0.2.30 起，当前有效数据库可能位于隔离 candidate/generation 路径，
	// 并用 active-db-pointer.json 指引。回滚到不识别 pointer 的 legacy
	// 目标（<0.2.30）时，旧版只会打开 Roaming/state.db；若不把当前有效
	// 数据物化到默认路径，0.2.30 运行期间的写入会在回滚后“丢失”，且下一次
	// 0.2.30 重启可能沿旧 pointer 产生分叉。物化只改变数据所在位置：
	// preserve_current 取当前有效库；显式历史快照策略取已校验的切换前
	// 快照。原 default trio 与 pointer 先备份，失败按 journal 逆序恢复。
	legacyTarget := isLegacyDBPointerTarget(targetVersion)
	pointerPath := s.Paths.ActiveDBPointer()
	pointerExists := fileExists(pointerPath)
	defaultStateDB := filepath.Join(s.Paths.Roaming, "state.db")
	effectiveStateDB := s.Paths.StateDB()
	effectiveIsDefault := sameFilePath(effectiveStateDB, defaultStateDB)
	legacyExplicitSnapshot := dbPolicy == dbRestorePolicySnapshot && originalSnapshotPath != ""
	legacyMaterialize := legacyTarget && (pointerExists || !effectiveIsDefault || legacyExplicitSnapshot)
	legacyCurrentDB := ""
	if legacyMaterialize {
		switch {
		case fileExists(effectiveStateDB):
			legacyCurrentDB = effectiveStateDB
		case fileExists(defaultStateDB):
			legacyCurrentDB = defaultStateDB
		}
	}
	legacyBackupDir := ""
	legacySnapshotDir := ""
	if legacyMaterialize {
		legacySnapshotDir = s.updateDBSnapshotDir(op.ID)
		legacyBackupDir = filepath.Join(legacySnapshotDir, "legacy-default-db")
	}

	migrationVersion := firstNonEmpty(info.DBMigrationVersion, info.CurrentVersion, BuildVersion)
	op.CandidateDir = candidateDir
	op.DBBackupPath = originalSnapshotPath
	op.DBSnapshotMetaPath = originalMetaPath
	op.DBRestorePolicy = dbPolicy
	op.DBRestoreConfirmed = dbPolicy == dbRestorePolicySnapshot
	op.DBConfirmToken = dbOpts.ConfirmToken
	op.DBMigrationVersion = migrationVersion
	op.DBSnapshotCreatedAt = snapshotCreatedAt
	op.DBDataScope = dbDataScopePreSwitch
	op.DBRestoreBeforeSwitch = dbPolicy == dbRestorePolicySnapshot
	op.DBRestoreWarning = dbPolicyWarning
	op.DBRestoreStatus = ""
	if dbPolicyWarning != "" {
		info.DBRestoreWarning = dbPolicyWarning
	} else {
		info.DBRestoreWarning = ""
	}
	info.DBRestorePolicy = dbPolicy
	info.DBRestoreConfirmed = op.DBRestoreConfirmed
	info.DBConfirmToken = op.DBConfirmToken
	info.DBMigrationVersion = migrationVersion
	info.DBSnapshotCreatedAt = snapshotCreatedAt
	info.DBDataScope = dbDataScopePreSwitch
	op.Phase = "staged"
	if err := s.saveUpdateOp(op); err != nil {
		return UpdateActionResult{}, err
	}

	// A04: an explicitly selected manual rollback gets an independent
	// per-job script/log directory keyed by operation id, so concurrent or
	// repeated manual rollbacks never overwrite each other's evidence. The
	// legacy automatic/latest-backup path keeps the shared location for
	// backward-compatible recovery log parsing.
	dir := rollbackScriptDir(s.Paths.Roaming, op.ID, opts.BackupID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return UpdateActionResult{}, err
	}
	scriptPath := filepath.Join(dir, "rollback.ps1")
	logPath := filepath.Join(dir, "rollback.log")
	readyFile := filepath.Join(s.Paths.Local, "updates", op.ID, "ready.json")
	readyToken := randomHex(16)
	swapParent := filepath.Dir(appDir)
	if swapParent == "" || swapParent == "." {
		swapParent = appDir
	}
	params := updateScriptParams{
		OpID:                   op.ID,
		Kind:                   "rollback",
		TargetVersion:          targetVersion,
		ExpectedCommit:         expectedCommit,
		SourceVersion:          op.SourceVersion,
		SourceCommit:           op.SourceCommit,
		SourceRequireReady:     updateManifestRequired(op.SourceVersion),
		SourceAllowLegacyReady: legacyReadyDegraded(op.SourceVersion),
		AppDir:                 appDir,
		CandidateDir:           candidateDir,
		BackupDir:              backupApp,
		LaunchName:             launchName,
		LockPath:               s.updateLockPath(),
		JournalPath:            s.updateOpPath(op.ID),
		LogPath:                logPath,
		ReadyFile:              readyFile,
		ReadyToken:             readyToken,
		ExpectedOperationID:    op.ID,
		DBPath:                 effectiveStateDB,
		DBBackup:               originalSnapshotPath,
		DBSnapshotMeta:         originalMetaPath,
		SwitchBlockedPath:      s.switchBlockedPath(op.ID),
		DBRestorePolicy:        dbPolicy,
		RestoreDBOnFailure:     restoreDBOnFailure,
		RestoreDBBeforeSwitch:  dbPolicy == dbRestorePolicySnapshot && !legacyMaterialize,
		DBRestoreConfirmed:     op.DBRestoreConfirmed,
		DBConfirmToken:         dbOpts.ConfirmToken,
		DBMigrationVersion:     migrationVersion,
		DBDataScope:            dbDataScopePreSwitch,
		DBCurrentDataBackupDir: "",
		RequireReady:           strict,
		AllowLegacyReady:       legacyReadyDegraded(targetVersion),
		OldPID:                 updateWaitPID(),
		HealthWaitMS:           updateCandidateHealthWait.Milliseconds(),
		ReadyTimeoutMS:         updateReadyTimeout.Milliseconds(),
		SwapParent:             swapParent,
		LegacyMaterialize:      legacyMaterialize,
		LegacyCurrentDB:        legacyCurrentDB,
		LegacyDefaultDB:        defaultStateDB,
		LegacyPointerPath:      pointerPath,
		LegacyBackupDir:        legacyBackupDir,
		LegacySnapshotDir:      legacySnapshotDir,
	}
	// Only the current updater supports handing the full lease to the swap script.
	if isTrustedClientBuild(op.SourceVersion) && isInjectedBuildCommit(op.SourceCommit) {
		if err := s.bindRollbackJob(op, &params, scriptPath); err != nil {
			_ = s.setUpdateOpPhase(op, "failed", err.Error())
			s.advanceUpdateJobPhase(op.ID, jobPhaseFailed, err.Error())
			return UpdateActionResult{}, err
		}
		defer func() {
			if releaseOnError {
				s.advanceUpdateJobPhase(op.ID, jobPhaseFailed, "回滚准备未完成")
			}
		}()
	}
	if err := os.WriteFile(scriptPath, []byte("\ufeff"+renderUpdatePowerShell(params)), 0o700); err != nil {
		return UpdateActionResult{}, err
	}
	op.ScriptPath = scriptPath
	op.LogPath = logPath
	if err := s.saveUpdateOp(op); err != nil {
		return UpdateActionResult{}, err
	}
	info.RollbackOpID = op.ID
	info.RollbackTargetVersion = targetVersion
	info.RollbackStartedAt = now()
	info.State = "rollback_ready"
	info.Error = ""
	if err := s.saveUpdateInfo(info); err != nil {
		return UpdateActionResult{}, err
	}
	releaseOnError = false
	message := "回滚脚本已准备，目标版本 " + targetVersion + "，请等待脚本确认接管后再退出应用"
	if dbPolicy == dbRestorePolicySnapshot {
		message += "；将先完整备份迁移后当前数据库，再恢复已确认的切换前快照"
	} else {
		message += "；默认保留当前数据库数据"
	}
	if dbPolicyWarning != "" {
		message += "；" + dbPolicyWarning
	}
	return updateActionResultFromOp(op, message, false), nil
}

func (s *Service) failRollbackPreparation(op *UpdateOperation, info UpdateInfo, cause error, userMessage string) (UpdateActionResult, error) {
	if op != nil {
		op.Phase = "failed"
		op.Error = cause.Error()
		_ = s.saveUpdateOp(op)
		s.releaseUpdateLock(op.ID)
	}
	info.State = "error"
	info.Error = userMessage
	if op != nil {
		info.RollbackOpID = op.ID
	}
	s.saveUpdateInfo(info)
	return UpdateActionResult{}, fmt.Errorf("%w: %s: %v", ErrInvalid, userMessage, cause)
}

// RollbackNow prepares the rollback script and starts it immediately. The
// script waits for this process to exit, then swaps the whole app directory
// with rollback protection and logs to rollback.log.
func (s *Service) RollbackNow() (UpdateActionResult, error) {
	return s.RollbackNowWithOptions(UpdateRollbackOptions{})
}

func (s *Service) RollbackNowWithOptions(opts UpdateRollbackOptions) (UpdateActionResult, error) {
	res, err := s.prepareRollback(opts)
	if err != nil {
		return res, err
	}
	if res.AlreadyRunning {
		if !res.NeedsRestart {
			return res, ErrUpdateAlreadyRunning
		}
		return res, nil
	}
	if runtime.GOOS != "windows" {
		return res, fmt.Errorf("当前平台不支持自动回滚")
	}
	historyOpID := s.BeginOp("update-rollback", res.TargetVersion, "回滚到上一版本 "+res.TargetVersion)
	info := s.LoadUpdateInfo()
	opID := firstNonEmpty(res.OperationID, info.RollbackOpID)
	if opID == "" {
		// Compatibility fallback for scripts prepared before this path stored
		// the job id in update_info.
		if raw, err := os.ReadFile(res.ScriptPath); err == nil {
			if m := regexp.MustCompile(`rollback start op=([^\s]+)`).FindSubmatch(raw); len(m) == 2 {
				opID = string(m[1])
				info.RollbackOpID = opID
			}
		}
	}
	rollbackOp, err := s.loadUpdateOp(opID)
	if err != nil || rollbackOp == nil || rollbackOp.ID != opID || rollbackOp.Kind != "rollback" ||
		!sameVersionNormalized(rollbackOp.TargetVersion, res.TargetVersion) {
		err = fmt.Errorf("%w: 回滚任务不存在或已损坏，请核实更新任务", ErrInvalid)
		s.FinishOp(historyOpID, err, "")
		return res, err
	}
	if err := s.launchUpdateAndConfirm(rollbackOp, res.ScriptPath, updateHandoffTimeout); err != nil {
		s.FinishOp(historyOpID, err, "")
		return res, err
	}
	info.State = "rolling_back"
	info.Error = ""
	info.RollbackOpID = opID
	info.RollbackTargetVersion = res.TargetVersion
	info.RollbackStartedAt = now()
	if err := s.saveUpdateInfo(info); err != nil {
		err = errors.New("已收到回滚交接信号，但无法保存任务状态，请保持应用打开并检查更新任务")
		s.FinishOp(historyOpID, err, "")
		return res, err
	}
	s.FinishOp(historyOpID, nil, res.ScriptPath)
	res.NeedsRestart = true
	res.Message = "回滚脚本已启动（目标版本 " + res.TargetVersion + "）：请退出当前应用，退出后将自动恢复上一版本并重启（过程写入 rollback.log）"
	return res, nil
}

// lastRollbackLogFailure returns the failure reason of one rollback segment.
// When opID is non-empty only lines after the matching "rollback start op=..."
// marker are considered, so failures of older runs are never attributed to
// the current rollback. When opID is empty the newest segment is used.
func lastRollbackLogFailure(logPath, opID string) string {
	raw, err := os.ReadFile(logPath)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(raw), "\n")
	start := 0
	for i, line := range lines {
		if idx := strings.Index(line, "rollback start op="); idx >= 0 {
			if opID == "" || strings.Contains(line[idx:], "op="+opID) {
				start = i
			}
		}
	}
	reason := ""
	for _, line := range lines[start:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "rollback failed") || strings.Contains(lower, "rollback swap failed:") ||
			strings.Contains(lower, "abort:") || strings.Contains(lower, "critical:") ||
			strings.Contains(lower, "restore current failed:") {
			reason = line
		}
	}
	return reason
}

// reconcileUpdateState resolves states left behind by an interrupted apply or
// rollback, based on the version actually running now. A rolling_back state is
// never cleared unconditionally: it is only resolved as complete when the
// running version matches the recorded target, otherwise the failure reason is
// kept and the state becomes error.
func (s *Service) reconcileStalePreSwapOperation(op *UpdateOperation) bool {
	if op == nil || op.Committed || !isPreSwapStaleOperationPhase(op.Phase) {
		return false
	}
	sourceVersion := strings.TrimSpace(op.SourceVersion)
	if sourceVersion == "" || normalizeVersion(BuildVersion) != normalizeVersion(sourceVersion) {
		return false
	}
	lockPath := s.updateLockPath()
	if raw, err := os.ReadFile(lockPath); err == nil {
		meta, parseErr := parseUpdateLockFile(raw)
		if parseErr != nil {
			// Corrupt lock metadata may belong to a live process; do not
			// auto-fail the operation until it is manually inspected.
			return false
		}
		if lockOwnerAlive(meta) {
			return false
		}
	} else if !os.IsNotExist(err) {
		return false
	}

	reason := "更新脚本在切换文件前退出或进程中断，且未发现存活脚本/锁持有者；操作已标记失败，可重新发起"
	if strings.TrimSpace(op.Error) != "" {
		reason += "；历史错误：" + strings.TrimSpace(op.Error)
	}
	if err := s.setUpdateOpPhase(op, "failed", reason); err != nil {
		return false
	}
	return true
}

func isPreSwapStaleOperationPhase(phase string) bool {
	switch phase {
	case "created", "downloading", "validating", "staged", "launching", "waiting_exit":
		return true
	default:
		return false
	}
}

func (s *Service) reconcileUpdateState() {
	info := s.LoadUpdateInfo()
	op := s.latestUpdateOp()
	if err := s.finishRollbackJob(op); err != nil && op != nil {
		s.appendUpdateJobEvent(op.ID, "error", err.Error())
	}
	staleConverged := s.reconcileStalePreSwapOperation(op)
	if staleConverged {
		if reloaded, err := s.loadUpdateOp(op.ID); err == nil && reloaded != nil {
			op = reloaded
		}
		info.State = "error"
		info.Error = op.Error
		s.saveUpdateInfo(info)
	}
	opDetail := ""
	if op != nil && isActiveUpdatePhase(op.Phase) {
		opDetail = fmt.Sprintf("（操作 %s 阶段 %s", op.ID, op.Phase)
		if op.Error != "" {
			opDetail += "：" + op.Error
		}
		opDetail += "）"
	}
	// Journal + actual binary/DB health reconstruction. A committed journal
	// is not enough if the running binary and database are inconsistent.
	if op != nil && op.Committed && sameVersionNormalized(BuildVersion, op.TargetVersion) {
		if dbOK, migrationOK, _, dbErr := s.DatabaseReady(); dbErr != nil || !dbOK || !migrationOK {
			info.State = "error"
			if dbErr == nil {
				dbErr = errors.New("数据库或迁移未就绪")
			}
			info.Error = "更新已提交，但当前数据库 ready 校验失败：" + dbErr.Error()
			s.saveUpdateInfo(info)
			return
		}
		if op.DBSnapshotMetaPath != "" {
			if _, err := os.Stat(op.DBSnapshotMetaPath); err != nil {
				// Metadata may be cleaned after successful retention; only
				// fail reconciliation when the current DB itself is unhealthy.
				_ = err
			}
		}
		info.State = "idle"
		info.Error = ""
		s.saveUpdateInfo(info)
		return
	}
	switch info.State {
	case "applying":
		currentMatchesLatest := info.LatestVersion != "" && sameVersionNormalized(BuildVersion, info.LatestVersion)
		interruptedUncommitted := op != nil && !op.Committed && isActiveUpdatePhase(op.Phase)
		if currentMatchesLatest && !interruptedUncommitted {
			info.State, info.Error = "idle", ""
		} else if currentMatchesLatest {
			info.State, info.Error = "error", "更新文件已切换到当前版本，但提交确认未完成，上次更新可能中断；请检查更新日志或回滚"+opDetail
		} else {
			info.State, info.Error = "error", "上次更新未完成，当前仍运行 "+BuildVersion+"；请检查更新日志或回滚"+opDetail
		}
		s.saveUpdateInfo(info)
	case "rolling_back":
		target := strings.TrimSpace(info.RollbackTargetVersion)
		logPath := filepath.Join(s.Paths.Roaming, "updates", "rollback", "rollback.log")
		// A04: an explicit backup_id rollback writes its log under a per-job
		// directory; prefer the persisted operation log path when present.
		if info.RollbackOpID != "" {
			if rop, err := s.loadUpdateOp(info.RollbackOpID); err == nil && rop != nil && rop.LogPath != "" {
				logPath = rop.LogPath
			}
		}
		reason := lastRollbackLogFailure(logPath, info.RollbackOpID)
		if target != "" && sameVersionNormalized(BuildVersion, target) {
			info.State, info.Error = "idle", ""
			s.saveUpdateInfo(info)
			return
		}
		if reason == "" {
			reason = "未在回滚日志中找到完成记录"
		}
		if target == "" {
			target = "未知"
		}
		info.State = "error"
		info.Error = fmt.Sprintf("上次回滚未完成：当前运行 %s，目标版本 %s；原因：%s%s", BuildVersion, target, reason, opDetail)
		s.saveUpdateInfo(info)
	}
}

func isActiveUpdatePhase(phase string) bool {
	switch phase {
	case "created", "downloading", "validating", "staged", "launching", "waiting_exit", "swapping", "ready_check", "applying", "rolling_back":
		return true
	default:
		return false
	}
}
