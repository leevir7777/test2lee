package claudeinject

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ExeSignatureInfo keeps publisher verification separate from the product
// version. A matching version alone can never authenticate the executable.
type ExeSignatureInfo struct {
	Valid          bool
	Status         string
	HashMismatch   bool
	Error          string
	ProductVersion string
}

// FileAudit describes one legacy or current file without modifying it.
type FileAudit struct {
	Path        string    `json:"path"`
	Exists      bool      `json:"exists"`
	Size        int64     `json:"size,omitempty"`
	ModTime     time.Time `json:"mod_time,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	Matches     *bool     `json:"matches,omitempty"`
	Signature   string    `json:"signature,omitempty"`
	SignatureOK bool      `json:"signature_ok,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// InstallAudit is a read-only snapshot of the original install and legacy
// injection artifacts.
type InstallAudit struct {
	GeneratedAt time.Time `json:"generated_at"`
	Installed   bool      `json:"installed"`
	LocateError string    `json:"locate_error,omitempty"`

	Exe              FileAudit `json:"exe"`
	ResourcesDir     string    `json:"resources_dir,omitempty"`
	Version          string    `json:"version,omitempty"`
	ExpectedASARHash string    `json:"expected_asar_sha256,omitempty"`

	ExeSignatureValid  bool   `json:"exe_signature_valid"`
	ExeSignatureStatus string `json:"exe_signature_status,omitempty"`
	ExeSignatureError  string `json:"exe_signature_error,omitempty"`
	ExeVersion         string `json:"exe_version,omitempty"`
	VersionMismatch    bool   `json:"version_mismatch,omitempty"`
	SignedOnly         bool   `json:"signed_only,omitempty"`
	OriginalTreeValid  bool   `json:"original_tree_valid,omitempty"`
	VerifiedFiles      int    `json:"verified_files,omitempty"`

	AppASAR           FileAudit `json:"app_asar"`
	ASAROriginal      bool      `json:"asar_original"`
	ASAROriginalKnown bool      `json:"asar_original_known"`
	ASARInjected      bool      `json:"asar_injected"`
	ASARInjectedKnown bool      `json:"asar_injected_known"`

	UpstreamASAR            FileAudit `json:"upstream_asar"`
	UpstreamMatchesContract bool      `json:"upstream_matches_contract"`
	CSCjs                   FileAudit `json:"cs_cjs"`
	CSCjsMatchesEmbedded    bool      `json:"cs_cjs_matches_embedded"`
	ExeOrig                 FileAudit `json:"exe_orig"`
	ExeOrigSignatureValid   bool      `json:"exe_orig_signature_valid"`
	ExeOrigSignatureStatus  string    `json:"exe_orig_signature_status,omitempty"`

	LegacyCSCjs        bool `json:"legacy_cs_cjs"`
	LegacyExeOrig      bool `json:"legacy_exe_orig"`
	LegacyAsarUpstream bool `json:"legacy_asar_upstream"`

	ASARRepairable bool `json:"asar_repairable"`
	ExeRepairable  bool `json:"exe_repairable"`
	CSCjsRemovable bool `json:"cs_cjs_removable"`

	Notes []string `json:"notes,omitempty"`
}

// AuditOptions controls optional audit inputs. The zero value uses the
// embedded platform contract.
type AuditOptions struct {
	ExpectedASARSHA256 string
}

// AuditInstall locates and read-only audits the original Claude Desktop.
func AuditInstall() (*InstallAudit, error) {
	install, err := Locate()
	if err != nil {
		return &InstallAudit{GeneratedAt: time.Now().UTC(), Installed: false, LocateError: err.Error()}, nil
	}
	return AuditInstallAt(install, AuditOptions{}), nil
}

// AuditInstallAt audits an already located install. It never writes to the
// install directory.
func AuditInstallAt(install *DesktopInstall, opts AuditOptions) *InstallAudit {
	audit := &InstallAudit{GeneratedAt: time.Now().UTC()}
	if install == nil {
		audit.LocateError = "install is nil"
		return audit
	}
	audit.Installed = true
	if install.SignedOnly() {
		audit.Version, audit.ResourcesDir = install.Version, install.ResourcesDir
		auditOfficial(install, audit)
		return audit
	}
	audit.Exe = auditFile(install.Exe)
	audit.ResourcesDir = install.ResourcesDir
	audit.Version = effectiveVersion(install)

	expected := opts.ExpectedASARSHA256
	if expected == "" {
		expected = expectedSourceASAR(audit.Version)
	}
	audit.ExpectedASARHash = expected

	if audit.Exe.Exists {
		info := exeSignatureInspector(install.Exe)
		audit.ExeSignatureValid = info.Valid
		audit.ExeSignatureStatus = info.Status
		audit.ExeSignatureError = info.Error
		audit.ExeVersion = info.ProductVersion
		if runtime.GOOS == "windows" && info.Valid {
			expectedVersion, valid := desktopVersionParts(audit.Version)
			actualVersion, read := desktopVersionParts(info.ProductVersion)
			audit.VersionMismatch = !valid || !read || expectedVersion != actualVersion
		}
		audit.Exe.Signature = info.Status
		audit.Exe.SignatureOK = info.Valid
	}

	asarPath := install.Asar.Asar
	if asarPath == "" {
		asarPath = filepath.Join(install.ResourcesDir, "app.asar")
	}
	audit.AppASAR = auditFile(asarPath)
	if audit.AppASAR.Exists {
		if expected != "" && audit.AppASAR.SHA256 != "" {
			audit.ASAROriginal = audit.AppASAR.SHA256 == expected
			audit.ASAROriginalKnown = true
		}
		injected, known := asarLooksInjected(asarPath)
		audit.ASARInjected = injected
		audit.ASARInjectedKnown = known
		if known && injected {
			audit.ASAROriginal = false
			audit.ASAROriginalKnown = true
		}
	}

	upstreamPath := install.Asar.Upstream
	if upstreamPath == "" {
		upstreamPath = filepath.Join(install.ResourcesDir, "app.asar.upstream")
	}
	audit.UpstreamASAR = auditFile(upstreamPath)
	if audit.UpstreamASAR.Exists && expected != "" {
		audit.UpstreamMatchesContract = audit.UpstreamASAR.SHA256 == expected
	}

	csPath := filepath.Join(install.ResourcesDir, "cs.cjs")
	audit.CSCjs = auditFile(csPath)
	if audit.CSCjs.Exists {
		embedded := embeddedCSCjsHash()
		audit.CSCjsMatchesEmbedded = embedded != "" && audit.CSCjs.SHA256 == embedded
		audit.CSCjs.Matches = boolPtr(audit.CSCjsMatchesEmbedded)
	}

	origExePath := filepath.Join(filepath.Dir(install.Exe), "claude.exe.orig")
	audit.ExeOrig = auditFile(origExePath)
	if audit.ExeOrig.Exists {
		info := exeSignatureInspector(origExePath)
		audit.ExeOrigSignatureValid = info.Valid
		audit.ExeOrigSignatureStatus = info.Status
		audit.ExeOrig.Signature = info.Status
		audit.ExeOrig.SignatureOK = info.Valid
	}

	audit.LegacyCSCjs = audit.CSCjs.Exists
	audit.LegacyExeOrig = audit.ExeOrig.Exists
	audit.LegacyAsarUpstream = audit.UpstreamASAR.Exists

	audit.ASARRepairable = canRepairASAR(audit, expected)
	audit.ExeRepairable = canRepairExe(audit, expected)
	audit.CSCjsRemovable = audit.CSCjs.Exists && audit.CSCjsMatchesEmbedded

	if !audit.ExeSignatureValid && audit.Exe.Exists {
		audit.Notes = append(audit.Notes, "原始 claude.exe 签名无效；启动已被拒绝。可在确认备份哈希匹配后手动运行 --repair-legacy。")
	}
	if audit.CSCjs.Exists && !audit.CSCjsMatchesEmbedded {
		audit.Notes = append(audit.Notes, "resources/cs.cjs 存在但内容与内嵌版本不一致，已跳过自动删除。")
	}
	if audit.VersionMismatch {
		audit.Notes = append(audit.Notes, "无法确认签名程序版本与安装目录一致，请完成官方客户端更新后重新检测。")
	}
	if expected == "" && runtime.GOOS == "windows" {
		audit.Notes = append(audit.Notes, "此版本暂无匹配的原始资源校验信息，请更新 Lee Sandbox 后重新检测。")
	} else if audit.UpstreamASAR.Exists && !audit.UpstreamMatchesContract {
		audit.Notes = append(audit.Notes, "app.asar.upstream 存在，但哈希不匹配合约 source hash，已跳过 ASAR 恢复。")
	}
	return audit
}

func auditFile(path string) FileAudit {
	fa := FileAudit{Path: path}
	info, err := os.Stat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fa.Error = err.Error()
		}
		return fa
	}
	fa.Exists = true
	fa.Size = info.Size()
	fa.ModTime = info.ModTime().UTC()
	hash, err := sha256File(path)
	if err != nil {
		fa.Error = err.Error()
		return fa
	}
	fa.SHA256 = hash
	return fa
}

func embeddedCSCjsHash() string {
	src, err := Script("cs.cjs")
	if err != nil {
		return ""
	}
	return sha256Bytes([]byte(src))
}

func asarLooksInjected(path string) (bool, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, false
	}
	return bytes.Contains(b, []byte(injectionStub)), true
}

func canRepairASAR(a *InstallAudit, expected string) bool {
	if expected == "" || !a.UpstreamASAR.Exists || !a.UpstreamMatchesContract {
		return false
	}
	if a.AppASAR.Exists && a.AppASAR.SHA256 == expected {
		return false
	}
	return !a.ExeSignatureValid || matchesASARHeader(a.Exe.Path, a.UpstreamASAR.Path)
}

func canRepairExe(a *InstallAudit, expected string) bool {
	if expected == "" || a.ExeSignatureValid || !a.Exe.Exists || !a.ExeOrig.Exists {
		return false
	}
	if !a.ExeOrigSignatureValid {
		return false
	}
	cleanASAR := ""
	if a.UpstreamASAR.Exists && a.UpstreamMatchesContract {
		cleanASAR = a.UpstreamASAR.Path
	} else if a.AppASAR.Exists && a.AppASAR.SHA256 == expected {
		cleanASAR = a.AppASAR.Path
	}
	if cleanASAR == "" {
		return false
	}
	return matchesASARHeader(a.ExeOrig.Path, cleanASAR)
}

func matchesASARHeader(exe, cleanASAR string) bool {
	origHeader, err := readExeAsarHash(exe)
	if err != nil || origHeader == "" {
		return false
	}
	asarBytes, err := os.ReadFile(cleanASAR)
	if err != nil {
		return false
	}
	expectedHeader, err := headerJSONSHA256(asarBytes)
	if err != nil || expectedHeader == "" {
		return false
	}
	return strings.EqualFold(origHeader, expectedHeader)
}

// RepairOptions controls an explicit legacy repair. Repair is never invoked
// automatically by launch or status.
type RepairOptions struct {
	BackupRoot string
	// ExpectedASARSHA256 overrides the contract hash. Empty uses the pinned
	// version contract.
	ExpectedASARSHA256 string
	DryRun             bool
	// ForceStop only applies to the exact installed image in the current session.
	ForceStop bool
}

// atomicCopyFileFn is the file-copy primitive used by the repair transaction.
// Tests replace it to simulate a mid-transaction write failure. Production
// uses atomicCopyFile.
var atomicCopyFileFn = atomicCopyFile
var stopInstalledProcessesFn = stopInstalledProcesses

// RepairAction is one auditable filesystem operation.
type RepairAction struct {
	Type         string `json:"type"`
	Path         string `json:"path"`
	BackupPath   string `json:"backup_path,omitempty"`
	Status       string `json:"status"` // backed_up, restored, deleted, skipped, failed
	Detail       string `json:"detail,omitempty"`
	BeforeSHA256 string `json:"before_sha256,omitempty"`
	AfterSHA256  string `json:"after_sha256,omitempty"`
}

// DesktopExitReport describes observed process outcomes. Closing a window
// is a request; neither delivery nor exit proves the app saved every edit.
type DesktopExitReport struct {
	CloseRequestedPIDs     []int `json:"close_requested_pids,omitempty"`
	ExitedWithoutForcePIDs []int `json:"exited_without_force_pids,omitempty"`
	ForcedPIDs             []int `json:"forced_pids,omitempty"`
}

// RepairReceipt is written into the backup root and returned to callers.
type RepairReceipt struct {
	DesktopExitReport
	StartedAt   time.Time      `json:"started_at"`
	FinishedAt  time.Time      `json:"finished_at"`
	BackupRoot  string         `json:"backup_root"`
	DryRun      bool           `json:"dry_run"`
	StoppedPIDs []int          `json:"stopped_pids,omitempty"`
	Changed     bool           `json:"changed"`
	Audit       *InstallAudit  `json:"audit"`
	Actions     []RepairAction `json:"actions"`
	Backups     []string       `json:"backups"`
	Error       string         `json:"error,omitempty"`
}

// RepairLegacyInstall locates the original install and explicitly repairs
// only verified legacy artifacts. It requires manual invocation.
func RepairLegacyInstall(backupRoot string) (*RepairReceipt, error) {
	install, err := Locate()
	if err != nil {
		return nil, err
	}
	return install.RepairLegacyInstall(backupRoot)
}

// RepairLegacyInstall audits and repairs the located original install.
func (i *DesktopInstall) RepairLegacyInstall(backupRoot string) (*RepairReceipt, error) {
	return i.RepairLegacyInstallWithOptions(RepairOptions{BackupRoot: backupRoot})
}

// RepairLegacyInstallWithOptions is the full explicit repair entry point.
func (i *DesktopInstall) RepairLegacyInstallWithOptions(opts RepairOptions) (*RepairReceipt, error) {
	started := time.Now().UTC()
	receipt := &RepairReceipt{StartedAt: started, DryRun: opts.DryRun}
	abort := func(err error) (*RepairReceipt, error) {
		receipt.Error = err.Error()
		receipt.FinishedAt = time.Now().UTC()
		if receipt.BackupRoot != "" && !opts.DryRun {
			if writeErr := writeRepairReceipt(receipt.BackupRoot, receipt); writeErr != nil {
				receipt.Error += "; write receipt: " + writeErr.Error()
			}
		}
		return receipt, err
	}
	if i == nil {
		return abort(errors.New("install is nil"))
	}
	if i.SignedOnly() {
		return abort(ErrOfficialReadOnly)
	}
	root := opts.BackupRoot
	if root == "" {
		root = DefaultLegacyBackupRoot()
	}
	if err := validateRepairPaths(i, root); err != nil {
		return abort(err)
	}

	// Serialise maintenance and validate the original before stopping anything.
	if !opts.DryRun {
		unlockRepair, lockErr := i.lockInstall(true)
		if lockErr != nil {
			return abort(fmt.Errorf("acquire repair lock: %w", lockErr))
		}
		defer unlockRepair()
	}

	audit := AuditInstallAt(i, AuditOptions{ExpectedASARSHA256: opts.ExpectedASARSHA256})
	receipt.Audit = audit
	plan := legacyRepairPlan(audit)
	if opts.DryRun {
		receipt.BackupRoot = root
		for _, step := range plan {
			receipt.Actions = append(receipt.Actions, step.action)
		}
		receipt.FinishedAt = time.Now().UTC()
		return receipt, nil
	}

	installDir := filepath.Dir(i.Exe)
	running, checkErr := checkClaudeProcessesRunning(installDir)
	if checkErr != nil && (!opts.ForceStop || !errors.Is(checkErr, ErrClaudeDesktopRunning) || len(running) == 0 || len(plan) == 0) {
		return abort(checkErr)
	}
	if !audit.ExeSignatureValid && !audit.ExeRepairable {
		return abort(errors.New("无法验证原始可执行文件或其备份，未修改安装"))
	}
	if !audit.ASARRepairable && (!audit.AppASAR.Exists || audit.AppASAR.Error != "" || (audit.ASAROriginalKnown && !audit.ASAROriginal)) {
		return abort(errors.New("没有与版本匹配的原始资源，未修改安装"))
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return abort(fmt.Errorf("create backup root: %w", err))
	}
	dir, err := os.MkdirTemp(root, started.Format("20060102-150405.000")+"-")
	if err != nil {
		return abort(fmt.Errorf("create repair transaction: %w", err))
	}
	receipt.BackupRoot = dir

	// Prepare and verify all backups before any forced stop or installation
	// write. A full backup volume must not leave a half-repaired application.
	if err := prepareRepair(plan, receipt); err != nil {
		return abort(err)
	}
	if len(running) > 0 {
		if !opts.ForceStop {
			return abort(ErrClaudeDesktopRunning)
		}
		receipt.StoppedPIDs, checkErr = stopInstalledProcessesFn(i.Exe, running, started, &receipt.DesktopExitReport)
		if checkErr != nil {
			return abort(checkErr)
		}
	}
	if len(plan) > 0 {
		if err := validateRepairPaths(i, dir); err != nil {
			return abort(err)
		}
		if _, err := checkClaudeProcessesRunning(installDir); err != nil {
			return abort(err)
		}
		applyRepair(plan, receipt)
	}

	receipt.FinishedAt = time.Now().UTC()
	if err := writeRepairReceipt(dir, receipt); err != nil {
		if receipt.Error != "" {
			receipt.Error += "; "
		}
		receipt.Error += "write receipt: " + err.Error()
	}
	return receipt, nil
}

func atomicCopyFile(src, dst string, perm os.FileMode, expected string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.repair-tmp-%s", dst, randomToken(8))
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, hash), in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if expected == "" || fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		_ = out.Close()
		_ = os.Remove(tmp)
		return errors.New("source changed after audit; copy rejected")
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeRepairReceipt(root string, receipt *RepairReceipt) error {
	b, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(root, "repair-receipt.json"), b, 0o644)
}

// DefaultLegacyBackupRoot is the user-level auditable backup location. It is
// outside the Claude install and is only used by explicit repair.
// repairLockRoot is a stable per-user state directory, independent of any
// caller-supplied backup root, used to serialize explicit legacy repairs of
// the same installation across processes.
func repairLockRoot() string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		if cache, err := os.UserCacheDir(); err == nil {
			local = cache
		} else {
			local = os.TempDir()
		}
	}
	return filepath.Join(local, "LeeSandbox", "locks")
}

func DefaultLegacyBackupRoot() string {
	if v := os.Getenv("LEE_SANDBOX_DESKTOP_BACKUP_ROOT"); v != "" {
		return v
	}
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		cache, err := os.UserCacheDir()
		if err == nil {
			local = cache
		} else {
			local = os.TempDir()
		}
	}
	return filepath.Join(local, "LeeSandbox", "claude-desktop-legacy-backups")
}

func boolPtr(v bool) *bool { return &v }
