package sbx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// A02: fail-closed active DB resolution.
//
// The historical Paths.StateDB() fell back to Roaming/state.db for *any*
// pointer failure (missing file, permission denied, corrupt JSON, moved
// generation). A committed generation whose DB was moved, a locked pointer
// file or a corrupted pointer could therefore silently open a fresh empty
// database while the API stayed healthy and the user's records appeared
// gone. ResolveStateDB distinguishes first-init / explicit legacy downgrade
// from real I/O, corruption, missing target and generation mismatch.

const (
	stateDBSourceEnv             = "env_override"
	stateDBSourcePointer         = "active_pointer"
	stateDBSourceDefaultFirstRun = "default_first_init"
	stateDBSourceDefaultLegacy   = "default_legacy_downgrade"

	stateDBReasonPointerCorrupt          = "pointer_corrupt"
	stateDBReasonPointerUnreadable       = "pointer_unreadable"
	stateDBReasonPointerPermission       = "pointer_permission_denied"
	stateDBReasonPointerTargetMissing    = "pointer_target_missing"
	stateDBReasonPointerTargetIO         = "pointer_target_io"
	stateDBReasonPointerTargetDir        = "pointer_target_is_directory"
	stateDBReasonDBIdentity              = "db_file_identity_invalid"
	stateDBReasonGenerationMismatch      = "generation_mismatch"
	stateDBReasonActiveDeploymentMissing = "active_deployment_pointer_missing"
	stateDBReasonEnvUnauthorized         = "env_override_unauthorized"
	stateDBReasonEnvInvalid              = "env_override_invalid"
)

var errExplicitStateDBInvalid = errors.New("显式状态数据库路径不可用")

// ErrStateDBRecoveryRequired is returned by store-dependent operations when
// the service started in fail-closed state-DB recovery mode (Store is nil).
var ErrStateDBRecoveryRequired = errors.New("状态数据库需要恢复，当前不能读取或修改业务数据")

// StateDBRecovery describes a fail-closed startup condition. The service
// must not create or overwrite a database until an explicit recovery action
// (backup + re-point / legacy downgrade) is performed.
type StateDBRecovery struct {
	Reason        string `json:"reason"`
	Detail        string `json:"detail,omitempty"`
	ExpectedPath  string `json:"expected_path,omitempty"`
	PointerPath   string `json:"pointer_path,omitempty"`
	GenerationID  string `json:"generation_id,omitempty"`
	PointerExists bool   `json:"pointer_exists"`
	DefaultPath   string `json:"default_path,omitempty"`
	// BackupDir is populated by CreateRecoveryBackup so a repair never runs
	// without first preserving every generation.
	BackupDir string `json:"backup_dir,omitempty"`
}

// StateDBResolution is the result of strict DB path resolution.
type StateDBResolution struct {
	Path         string
	Source       string
	GenerationID string
	Pointer      *ActiveDBPointer
	Recovery     *StateDBRecovery
}

// StateDBResolveError wraps a typed recovery condition. It never means "the
// default database is a safe answer" unless Source is a first-init/legacy
// fallback.
type StateDBResolveError struct {
	Recovery *StateDBRecovery
	Err      error
}

func (e *StateDBResolveError) Error() string {
	if e == nil || e.Recovery == nil {
		return "state database resolution failed"
	}
	if e.Err != nil {
		return fmt.Sprintf("state db recovery required (%s): %s: %v", e.Recovery.Reason, e.Recovery.Detail, e.Err)
	}
	return fmt.Sprintf("state db recovery required (%s): %s", e.Recovery.Reason, e.Recovery.Detail)
}

func (e *StateDBResolveError) Unwrap() error { return e.Err }

// IsStateDBRecovery reports whether err is a typed fail-closed DB resolution
// error.
func IsStateDBRecovery(err error) bool {
	var re *StateDBResolveError
	return errors.As(err, &re) && re.Recovery != nil
}

// IsExplicitStateDBInvalid reports that an operator-provided state DB path
// is a directory, has an invalid parent, or is not writable. This is a fatal
// configuration error: startup must not fall back to the default database.
func IsExplicitStateDBInvalid(err error) bool {
	var re *StateDBResolveError
	return errors.As(err, &re) && re.Recovery != nil &&
		re.Recovery.Reason == stateDBReasonEnvInvalid
}

// validateExplicitStateDBPath performs conservative filesystem checks for
// LEE_SANDBOX_STATE_DB/LEE_SANDBOX_DB_PATH. A missing database file is allowed
// because SQLite creates it on open, but its parent must exist and be
// writable. An existing path must be a writable regular file, not a directory.
func validateExplicitStateDBPath(path string) error {
	clean := filepath.Clean(path)
	abs, err := filepath.Abs(clean)
	if err != nil {
		return fmt.Errorf("%w: 无法解析绝对路径 %q: %v", errExplicitStateDBInvalid, clean, err)
	}
	st, statErr := os.Lstat(abs)
	if statErr == nil {
		if st.IsDir() {
			return fmt.Errorf("%w: %q 是目录", errExplicitStateDBInvalid, abs)
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("%w: %q 不是普通文件", errExplicitStateDBInvalid, abs)
		}
		f, openErr := os.OpenFile(abs, os.O_WRONLY, 0)
		if openErr != nil {
			return fmt.Errorf("%w: %q 不可写: %v", errExplicitStateDBInvalid, abs, openErr)
		}
		if closeErr := f.Close(); closeErr != nil {
			return fmt.Errorf("%w: 关闭写入探测句柄失败 %q: %v", errExplicitStateDBInvalid, abs, closeErr)
		}
		return nil
	}
	if !os.IsNotExist(statErr) {
		return fmt.Errorf("%w: 无法访问 %q: %v", errExplicitStateDBInvalid, abs, statErr)
	}

	parent := filepath.Dir(abs)
	parentInfo, parentErr := os.Stat(parent)
	if parentErr != nil {
		return fmt.Errorf("%w: 父目录不可访问 %q: %v", errExplicitStateDBInvalid, parent, parentErr)
	}
	if !parentInfo.IsDir() {
		return fmt.Errorf("%w: 父路径不是目录 %q", errExplicitStateDBInvalid, parent)
	}
	probe, probeErr := os.CreateTemp(parent, ".lee-state-db-write-*")
	if probeErr != nil {
		return fmt.Errorf("%w: 父目录不可写 %q: %v", errExplicitStateDBInvalid, parent, probeErr)
	}
	probeName := probe.Name()
	if closeErr := probe.Close(); closeErr != nil {
		_ = os.Remove(probeName)
		return fmt.Errorf("%w: 写入探测失败 %q: %v", errExplicitStateDBInvalid, parent, closeErr)
	}
	if removeErr := os.Remove(probeName); removeErr != nil && !os.IsNotExist(removeErr) {
		return fmt.Errorf("%w: 清理写入探测文件失败 %q: %v", errExplicitStateDBInvalid, probeName, removeErr)
	}
	return nil
}

// StateDBRecoveryInfo returns the recorded startup recovery condition, if
// any. The service stays in RecoveryRequired until an explicit repair.
func (s *Service) StateDBRecoveryInfo() *StateDBRecovery {
	if s == nil {
		return nil
	}
	return s.dbRecovery
}

// StateDBRecoveryRequired reports whether startup resolution entered the
// fail-closed recovery state.
func (s *Service) StateDBRecoveryRequired() bool {
	return s != nil && s.dbRecovery != nil
}

// dbEnvOverride returns the explicit state DB environment override. It is
// accepted for the isolated candidate process and for operator/legacy
// explicit configuration; the caller is responsible for authorization.
func dbEnvOverride() string {
	if v := strings.TrimSpace(os.Getenv("LEE_SANDBOX_STATE_DB")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("LEE_SANDBOX_DB_PATH")); v != "" {
		return v
	}
	return ""
}

// resolvePointerStrict reads the pointer and separates not-exist from I/O
// and corruption. A missing pointer is reported via exists=false with nil
// error; permission/IO and JSON parse failures are hard errors.
func resolvePointerStrict(roaming string) (p *ActiveDBPointer, exists bool, err error) {
	if strings.TrimSpace(roaming) == "" {
		return nil, false, nil
	}
	path := filepath.Join(roaming, activeDBPointerFile)
	st, statErr := os.Stat(path)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return nil, false, nil
		}
		return nil, false, statErr
	}
	if st.IsDir() {
		return nil, true, fmt.Errorf("pointer path is a directory: %s", path)
	}
	raw, readErr := readActivePointerFile(path)
	if readErr != nil {
		return nil, true, readErr
	}
	var ptr ActiveDBPointer
	if unmarshalErr := jsonUnmarshalStrict(raw, &ptr); unmarshalErr != nil {
		return nil, true, fmt.Errorf("%w: %v", errPointerCorrupt, unmarshalErr)
	}
	if strings.TrimSpace(ptr.DBPath) == "" {
		return nil, true, fmt.Errorf("%w: db_path is empty", errPointerCorrupt)
	}
	if !filepath.IsAbs(ptr.DBPath) {
		ptr.DBPath = filepath.Join(roaming, ptr.DBPath)
	}
	ptr.DBPath = filepath.Clean(ptr.DBPath)
	return &ptr, true, nil
}

var errPointerCorrupt = errors.New("active-db-pointer.json 损坏")

// verifyDBFileIdentity ensures a pointer target is a real non-empty SQLite
// database file rather than a directory, permission-denied path or a
// truncated/non-SQLite file. It does not migrate or open the database.
func verifyDBFileIdentity(dbPath string) error {
	st, err := os.Stat(dbPath)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("%w: %s", errDBTargetIsDir, dbPath)
	}
	if st.Size() == 0 {
		return fmt.Errorf("%w: %s (size 0)", errDBIdentity, dbPath)
	}
	f, err := os.Open(dbPath)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, 16)
	if _, err := f.Read(head); err != nil {
		return fmt.Errorf("%w: read header: %v", errDBIdentity, err)
	}
	if string(head[:15]) != "SQLite format 3" {
		return fmt.Errorf("%w: %s is not a SQLite database", errDBIdentity, dbPath)
	}
	return nil
}

var (
	errDBTargetMissing = errors.New("active generation DB file is missing")
	errDBTargetIsDir   = errors.New("active generation DB path is a directory")
	errDBIdentity      = errors.New("active generation DB identity invalid")
)

// ResolveStateDB is the strict, error-returning replacement for the
// no-error StateDB() fallback. It never silently invents a default database
// when an active pointer/control deployment says a generation must exist.
//
// Allowed default fallbacks:
//   - first run: neither pointer nor default state.db exists;
//   - explicit legacy downgrade: pointer absent AND no committed active
//     deployment/generation (the pointer was archived by a transactional
//     rollback); a default state.db may exist.
func (p Paths) ResolveStateDB() (*StateDBResolution, error) {
	defaultDB := filepath.Join(p.Roaming, "state.db")

	if env := dbEnvOverride(); env != "" {
		clean := filepath.Clean(env)
		if verifyErr := validateExplicitStateDBPath(clean); verifyErr != nil {
			rec := &StateDBRecovery{
				Reason:       stateDBReasonEnvInvalid,
				Detail:       verifyErr.Error(),
				ExpectedPath: clean,
				DefaultPath:  filepath.Join(p.Roaming, "state.db"),
			}
			return &StateDBResolution{Path: clean, Source: stateDBSourceEnv, Recovery: rec},
				&StateDBResolveError{Recovery: rec, Err: verifyErr}
		}
		return &StateDBResolution{Path: clean, Source: stateDBSourceEnv}, nil
	}

	ptr, exists, err := resolvePointerStrict(p.Roaming)
	if err != nil {
		reason := stateDBReasonPointerUnreadable
		switch {
		case errors.Is(err, errPointerCorrupt):
			reason = stateDBReasonPointerCorrupt
		case os.IsPermission(err):
			reason = stateDBReasonPointerPermission
		}
		rec := &StateDBRecovery{
			Reason:        reason,
			Detail:        err.Error(),
			PointerPath:   p.ActiveDBPointer(),
			PointerExists: true,
			DefaultPath:   defaultDB,
		}
		return &StateDBResolution{Path: defaultDB, Source: stateDBSourceDefaultLegacy, Recovery: rec},
			&StateDBResolveError{Recovery: rec, Err: err}
	}

	if exists && ptr != nil {
		targetErr := verifyDBFileIdentity(ptr.DBPath)
		if targetErr != nil {
			reason := stateDBReasonPointerTargetIO
			switch {
			case os.IsNotExist(targetErr) || errors.Is(targetErr, errDBTargetMissing):
				reason = stateDBReasonPointerTargetMissing
			case errors.Is(targetErr, errDBTargetIsDir):
				reason = stateDBReasonPointerTargetDir
			case errors.Is(targetErr, errDBIdentity):
				reason = stateDBReasonDBIdentity
			case os.IsPermission(targetErr):
				reason = stateDBReasonPointerTargetIO
			}
			rec := &StateDBRecovery{
				Reason:        reason,
				Detail:        targetErr.Error(),
				ExpectedPath:  ptr.DBPath,
				PointerPath:   p.ActiveDBPointer(),
				GenerationID:  ptr.GenerationID,
				PointerExists: true,
				DefaultPath:   defaultDB,
			}
			return &StateDBResolution{
				Path:         ptr.DBPath,
				Source:       stateDBSourcePointer,
				GenerationID: ptr.GenerationID,
				Pointer:      ptr,
				Recovery:     rec,
			}, &StateDBResolveError{Recovery: rec, Err: targetErr}
		}
		return &StateDBResolution{
			Path:         ptr.DBPath,
			Source:       stateDBSourcePointer,
			GenerationID: ptr.GenerationID,
			Pointer:      ptr,
		}, nil
	}

	// No pointer. A default DB is the legacy/first-init location. Whether a
	// committed deployment still requires a generation is checked by the
	// service layer against the control DB.
	if st, statErr := os.Stat(defaultDB); statErr == nil && !st.IsDir() {
		return &StateDBResolution{Path: defaultDB, Source: stateDBSourceDefaultLegacy}, nil
	}
	return &StateDBResolution{Path: defaultDB, Source: stateDBSourceDefaultFirstRun}, nil
}

// ResolveStateDBForService adds the durable control-plane cross-check: an
// active deployment row whose generation differs from the pointer (or whose
// pointer is absent) is a fail-closed generation mismatch even when the disk
// pointer file is simply missing.
func (s *Service) ResolveStateDBForService() (*StateDBResolution, error) {
	if s == nil {
		return nil, errors.New("service is nil")
	}
	res, resolveErr := s.Paths.ResolveStateDB()

	ctl, ctlErr := s.UpdateControl()
	controlFailure := func(cause error) (*StateDBResolution, error) {
		rec := &StateDBRecovery{Reason: "control_unavailable", Detail: cause.Error(), PointerPath: s.Paths.ActiveDBPointer(), ExpectedPath: res.Path}
		res.Recovery = rec
		s.setDBRecovery(rec)
		return res, &StateDBResolveError{Recovery: rec, Err: cause}
	}
	if ctlErr != nil {
		return controlFailure(ctlErr)
	}
	if ctl != nil {
		active, activeErr := ctl.GetActiveDeployment()
		if activeErr != nil {
			return controlFailure(activeErr)
		}
		if s.candidateBinding != nil && resolveErr == nil && res.Source == stateDBSourceEnv {
			b := s.candidateBinding
			gen, e := ctl.GetGeneration(b.TargetGenerationID)
			if e != nil || gen == nil || !sameFilePath(gen.CandidateDBPath, res.Path) || gen.JobID != b.OperationID {
				return controlFailure(errors.New("candidate generation changed"))
			}
			if (active == nil && b.ExpectedActiveRev != 0) || (active != nil && (active.Revision != b.ExpectedActiveRev || active.GenerationID == gen.GenerationID)) {
				return controlFailure(errors.New("candidate source generation changed"))
			}
			res.GenerationID = gen.GenerationID
			return res, nil
		}
		if activeErr == nil && active != nil && active.GenerationID != "" {
			// A committed active deployment exists. The pointer must match its
			// generation and DB path. Missing pointer, wrong generation or a
			// different DB file are all recovery conditions, never a silent
			// default-state.db open.
			mismatch := ""
			if res.Source != stateDBSourcePointer || res.Pointer == nil {
				mismatch = "active deployment generation " + active.GenerationID +
					" has no matching active-db-pointer.json"
			} else if res.GenerationID != active.GenerationID {
				mismatch = fmt.Sprintf("pointer generation %q != active deployment generation %q",
					res.GenerationID, active.GenerationID)
			} else if res.Pointer.DBPath != "" && !sameFilePath(res.Pointer.DBPath, activeDBPathForGen(s, active.GenerationID)) {
				// Path mismatch is only fatal when the expected generation dir
				// is known; a normalized relative form is already canonicalized.
				if !sameFilePath(res.Pointer.DBPath, filepath.Join(s.Paths.Roaming, dbGenerationsDir, active.GenerationID, candidateDBSubdir, "state.db")) {
					mismatch = fmt.Sprintf("pointer DB %q does not match committed generation %q",
						res.Pointer.DBPath, active.GenerationID)
				}
			}
			if mismatch != "" {
				rec := &StateDBRecovery{
					Reason:        stateDBReasonGenerationMismatch,
					Detail:        mismatch,
					ExpectedPath:  res.Path,
					PointerPath:   s.Paths.ActiveDBPointer(),
					GenerationID:  active.GenerationID,
					PointerExists: res.Pointer != nil,
					DefaultPath:   filepath.Join(s.Paths.Roaming, "state.db"),
				}
				res.Recovery = rec
				s.setDBRecovery(rec)
				return res, &StateDBResolveError{Recovery: rec, Err: errors.New(mismatch)}
			}
			// Control says committed and pointer is present; verify the target
			// file identity once more at the service boundary.
			if res.Pointer != nil {
				if idErr := verifyDBFileIdentity(res.Pointer.DBPath); idErr != nil {
					reason := stateDBReasonDBIdentity
					if os.IsNotExist(idErr) {
						reason = stateDBReasonPointerTargetMissing
					}
					rec := &StateDBRecovery{
						Reason:        reason,
						Detail:        idErr.Error(),
						ExpectedPath:  res.Pointer.DBPath,
						PointerPath:   s.Paths.ActiveDBPointer(),
						GenerationID:  active.GenerationID,
						PointerExists: true,
						DefaultPath:   filepath.Join(s.Paths.Roaming, "state.db"),
					}
					res.Recovery = rec
					s.setDBRecovery(rec)
					return res, &StateDBResolveError{Recovery: rec, Err: idErr}
				}
			}
		}
	}

	if resolveErr != nil {
		var re *StateDBResolveError
		if errors.As(resolveErr, &re) && re.Recovery != nil {
			s.setDBRecovery(re.Recovery)
		}
		return res, resolveErr
	}
	// A clean resolution clears a previous in-memory recovery flag only when
	// the on-disk condition is genuinely gone.
	if s.dbRecovery != nil && res.Source == stateDBSourcePointer {
		s.dbRecovery = nil
	}
	return res, nil
}

func activeDBPathForGen(s *Service, generationID string) string {
	if s == nil {
		return ""
	}
	return filepath.Join(s.Paths.Roaming, dbGenerationsDir, generationID, candidateDBSubdir, "state.db")
}

func (s *Service) setDBRecovery(rec *StateDBRecovery) {
	if s == nil || rec == nil {
		return
	}
	s.dbRecoveryMu.Lock()
	defer s.dbRecoveryMu.Unlock()
	s.dbRecovery = rec
}

// CreateRecoveryBackup preserves the active pointer and every DB generation
// directory before an explicit repair. It is the required first step of any
// manual recovery; it never modifies or deletes the original generations.
func (s *Service) CreateRecoveryBackup() (string, error) {
	if s == nil {
		return "", errors.New("service is nil")
	}
	stamp := nowCompact() + "-" + randomHex(6)
	dir := filepath.Join(s.Paths.Roaming, "recovery-backups", stamp)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	pointer := s.Paths.ActiveDBPointer()
	if raw, err := readActivePointerFile(pointer); err == nil {
		if err := os.WriteFile(filepath.Join(dir, activeDBPointerFile), raw, 0o600); err != nil {
			return dir, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return dir, err
	}
	genRoot := filepath.Join(s.Paths.Roaming, dbGenerationsDir)
	if entries, err := os.ReadDir(genRoot); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			src := filepath.Join(genRoot, e.Name())
			dst := filepath.Join(dir, dbGenerationsDir, e.Name())
			if err := copyDirTree(src, dst); err != nil {
				return dir, fmt.Errorf("备份代次 %s 失败: %w", e.Name(), err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return dir, err
	}
	if rec := s.StateDBRecoveryInfo(); rec != nil {
		rec.BackupDir = dir
		s.setDBRecovery(rec)
	}
	return dir, nil
}

// RepairActiveDBPointer explicitly re-points the active pointer at a verified
// existing generation DB. It requires a prior CreateRecoveryBackup and a
// matching generation id; it never deletes the old database.
func (s *Service) RepairActiveDBPointer(generationID, dbPath string) error {
	if s == nil {
		return errors.New("service is nil")
	}
	if strings.TrimSpace(generationID) == "" || strings.TrimSpace(dbPath) == "" {
		return errors.New("generation_id and db_path are required")
	}
	if err := verifyDBFileIdentity(dbPath); err != nil {
		return fmt.Errorf("拒绝修复到不可用的数据库: %w", err)
	}
	rec := s.StateDBRecoveryInfo()
	if rec == nil || rec.BackupDir == "" {
		return errors.New("修复前须备份当前恢复现场")
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return err
	}
	active, err := ctl.GetActiveDeployment()
	if err != nil {
		return err
	}
	if active != nil {
		if active.GenerationID != generationID {
			return errors.New("只能恢复控制库当前代次")
		}
		gen, e := ctl.GetGeneration(active.GenerationID)
		if e != nil || gen == nil || !sameFilePath(dbPath, gen.CandidateDBPath) {
			return errors.New("指定数据库与已提交代次不一致")
		}
		d, e := ctl.GetCommitDecision(gen.JobID)
		if e != nil || d == nil {
			return errors.New("缺少有效的提交决定")
		}
		if _, e = s.materializeCommitPointer(CommitRequest{OperationID: d.OpID, TargetGenerationID: generationID}, gen, d); e != nil {
			return e
		}
		_, e = s.ResolveStateDBForService()
		return e
	}
	if !pathWithin(s.Paths.Roaming, dbPath) || filepath.Base(filepath.Dir(dbPath)) != generationID {
		return errors.New("本地恢复路径与指定代次不符")
	}
	ptr := &ActiveDBPointer{
		GenerationID: generationID,
		DBPath:       dbPath,
		CommittedAt:  now(),
	}
	if err := s.writeActiveDBPointer(ptr); err != nil {
		return err
	}
	pointerCache.Delete(s.Paths.Roaming)
	s.dbRecoveryMu.Lock()
	s.dbRecovery = nil
	s.dbRecoveryMu.Unlock()
	return nil
}

func copyDirTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("无法安全备份链接 %s", e.Name())
		}
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		if e.IsDir() {
			if err := copyDirTree(sp, dp); err != nil {
				return err
			}
		} else if err := copyFileBytes(sp, dp); err != nil {
			return err
		}
	}
	return nil
}
