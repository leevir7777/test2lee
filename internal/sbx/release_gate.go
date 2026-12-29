package sbx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// release_gate.go is a read-only UI capability projection for the update
// center. It deliberately lives outside the update transaction files so the
// pre-release update engine (updates.go, update_*.go, ready_protocol.go,
// job_release_identity.go) is not modified for presentation concerns.

// UpdateCapabilities is the server-derived action gate for the update center.
// The UI must not invent enablement from version strings; it renders buttons
// disabled with the server-provided reason. The transaction core remains
// authoritative and may still reject a request.
type UpdateCapabilities struct {
	CanCheck      bool   `json:"can_check"`
	CanDownload   bool   `json:"can_download"`
	CanApply      bool   `json:"can_apply"`
	CanLaunch     bool   `json:"can_launch"`
	CanRollback   bool   `json:"can_rollback"`
	ActiveJobID   string `json:"active_job_id,omitempty"`
	ActivePhase   string `json:"active_phase,omitempty"`
	BackupCount   int    `json:"backup_count"`
	HasRollbackOp bool   `json:"has_rollback_op"`
	Trusted       bool   `json:"trusted"`
	TrustedReason string `json:"trusted_reason,omitempty"`

	// SelectedBackupID is the backup the update center currently asks the
	// server to evaluate. It may be empty when no explicit selection exists.
	SelectedBackupID string `json:"selected_backup_id,omitempty"`
	// CompatibleDBGeneration is the candidate/current DB generation recorded
	// by the apply operation when the selected backup's snapshot metadata is
	// compatible. It is intentionally empty when DB restoration cannot be
	// safely projected.
	CompatibleDBGeneration string `json:"compatible_db_generation,omitempty"`
	DBRestoreAllowed       bool   `json:"db_restore_allowed"`
	DBRestoreReason        string `json:"db_restore_reason,omitempty"`

	Reasons map[string]string `json:"reasons,omitempty"`
}

// UpdateCapabilities projects current update state into per-action gates.
func (s *Service) UpdateCapabilities() UpdateCapabilities {
	return s.UpdateCapabilitiesForBackup("")
}

// UpdateCapabilitiesForBackup projects gates for an explicitly selected
// rollback backup. The backup ID may be a directory base name, metadata
// backup_id, version, or safe absolute path accepted by the rollback selector.
func (s *Service) UpdateCapabilitiesForBackup(selectedBackupID string) UpdateCapabilities {
	info := s.LoadUpdateInfo()
	active, activeErr := s.ListUpdateJobs(true, 500)
	caps := UpdateCapabilities{
		CanCheck:      true,
		CanDownload:   true,
		CanApply:      true,
		CanLaunch:     true,
		CanRollback:   true,
		BackupCount:   len(s.ListUpdateBackups()),
		HasRollbackOp: info.RollbackOpID != "" || info.RollbackTargetVersion != "",
		Trusted:       info.Trusted,
		Reasons:       map[string]string{},
	}
	caps.TrustedReason = updateTrustedReason(info)
	if !info.Trusted {
		caps.CanApply = false
		caps.Reasons["apply"] = caps.TrustedReason
	}

	backups := s.ListUpdateBackups()
	caps.SelectedBackupID = s.resolveSelectedBackupID(backups, info, selectedBackupID)
	compatibleGeneration, dbRestoreAllowed, dbRestoreReason :=
		s.evaluateSelectedBackupDBRestore(backups, info, selectedBackupID)
	caps.DBRestoreAllowed = dbRestoreAllowed
	caps.DBRestoreReason = dbRestoreReason
	if dbRestoreAllowed {
		caps.CompatibleDBGeneration = compatibleGeneration
	}

	if activeErr != nil {
		caps.CanCheck, caps.CanDownload, caps.CanApply, caps.CanLaunch, caps.CanRollback = false, false, false, false, false
		for _, act := range []string{"check", "download", "apply", "launch", "rollback"} {
			caps.Reasons[act] = "无法确认当前更新作业，暂不可操作"
		}
		return caps
	}
	if len(active) > 0 {
		j := active[0]
		caps.ActiveJobID = j.ID
		caps.ActivePhase = j.Phase
		busyReason := "更新作业进行中（" + j.Phase + "），请等待结束或在作业面板跟踪"
		caps.CanCheck = false
		caps.CanDownload = false
		caps.CanApply = false
		caps.CanLaunch = false
		caps.CanRollback = false
		caps.Reasons["check"] = busyReason
		caps.Reasons["download"] = busyReason
		caps.Reasons["apply"] = busyReason
		caps.Reasons["launch"] = busyReason
		caps.Reasons["rollback"] = busyReason
		if len(active) == 1 && j.Kind == "apply" && j.Phase == jobPhasePrepared && j.ID == info.ApplyOpID && info.State == "staged" && info.Trusted && j.TargetVersion == info.LatestVersion && j.TargetCommit == info.GitCommit && j.ReleaseSeq == info.ReleaseSeq {
			op, e := s.loadUpdateOp(j.ID)
			if e == nil && op != nil && op.Phase == "staged" && op.ID == j.ID {
				caps.CanLaunch = true
				delete(caps.Reasons, "launch")
			}
		}
		return caps
	}

	if info.State != "downloaded" && info.State != "staged" {
		caps.CanApply = false
		caps.Reasons["apply"] = "更新包尚未下载并通过校验（当前状态：" + updateStateLabel(info.State) + "）"
	}
	if info.State != "staged" || info.ApplyOpID == "" || !info.Trusted {
		caps.CanLaunch = false
		caps.Reasons["launch"] = "更新尚未应用到待替换目录（当前状态：" + updateStateLabel(info.State) + "）"
	}
	if caps.BackupCount == 0 && !caps.HasRollbackOp {
		caps.CanRollback = false
		caps.Reasons["rollback"] = "没有可用的更新前备份，也没有进行中的回滚记录"
	}
	return caps
}

func updateTrustedReason(info UpdateInfo) string {
	if info.Trusted && strings.TrimSpace(info.TrustReason) == "" {
		return ""
	}
	if reason := strings.TrimSpace(info.TrustReason); reason != "" {
		return reason
	}
	if status := strings.TrimSpace(info.TrustStatus); status != "" && !strings.EqualFold(status, "trusted") {
		return fmt.Sprintf("更新包发布身份未通过校验（%s）；应用与启动已被禁止，请重新检查下载来源。", status)
	}
	return "更新包发布身份未通过校验；应用与启动已被禁止，请重新检查下载来源。"
}

// resolveSelectedBackupID returns a stable display ID for the backup that the
// capability projection evaluated. It never invents a backup: an explicit
// invalid value is echoed so the UI can show the server-side rejection.
func (s *Service) resolveSelectedBackupID(backups []string, info UpdateInfo, requested string) string {
	requested = strings.TrimSpace(requested)
	if requested != "" {
		if backup, err := selectRollbackBackup(backups, requested); err == nil {
			return backupDisplayID(backup)
		}
		return requested
	}

	if info.RollbackOpID != "" {
		if op, err := s.loadUpdateOp(info.RollbackOpID); err == nil && op != nil {
			if id := strings.TrimSpace(op.BackupID); id != "" {
				return id
			}
			if op.BackupDir != "" {
				return backupDisplayID(op.BackupDir)
			}
		}
	}
	if info.BackupPath != "" {
		return backupDisplayID(info.BackupPath)
	}
	if len(backups) > 0 {
		return backupDisplayID(backups[len(backups)-1])
	}
	return ""
}

func backupDisplayID(backupDir string) string {
	if meta, err := readBackupMetadata(backupDir); err == nil && meta != nil && strings.TrimSpace(meta.BackupID) != "" {
		return meta.BackupID
	}
	return filepath.Base(filepath.Clean(backupDir))
}

// evaluateSelectedBackupDBRestore performs read-only compatibility checks for
// the dangerous "restore pre-switch snapshot" action. The backend rollback
// transaction remains authoritative; this projection only prevents the UI
// from presenting a destructive confirmation for an unverifiable snapshot.
func (s *Service) evaluateSelectedBackupDBRestore(backups []string, info UpdateInfo, requested string) (string, bool, string) {
	generation := strings.TrimSpace(info.DBGenerationID)
	requested = strings.TrimSpace(requested)

	var rollbackOp, applyOp *UpdateOperation
	if info.RollbackOpID != "" {
		if loaded, err := s.loadUpdateOp(info.RollbackOpID); err == nil {
			rollbackOp = loaded
		}
	}
	if info.ApplyOpID != "" {
		if loaded, err := s.loadUpdateOp(info.ApplyOpID); err == nil {
			applyOp = loaded
		}
	}
	if generation == "" && applyOp != nil {
		generation = strings.TrimSpace(applyOp.DBGenerationID)
	}
	if requested == "" && rollbackOp != nil {
		requested = strings.TrimSpace(rollbackOp.BackupID)
	}

	if requested == "" {
		return generation, false, "未选择回滚备份，也没有可核验的切换前数据库快照；仅可使用保留当前数据库的回滚策略。"
	}
	backup, err := selectRollbackBackup(backups, requested)
	if err != nil {
		return generation, false, err.Error()
	}
	backupMeta, err := readBackupMetadata(backup)
	if err != nil || backupMeta == nil {
		return generation, false, "所选备份缺少可读的外部元数据，无法核验来源更新操作与数据库快照。"
	}
	if strings.TrimSpace(backupMeta.OperationID) == "" {
		return generation, false, "所选备份元数据未记录来源更新操作，不能证明其数据库快照与当前代次兼容。"
	}

	metaPath := strings.TrimSpace(info.DBSnapshotMetaPath)
	snapshotPath := strings.TrimSpace(info.DBBackupPath)
	if applyOp != nil {
		if strings.TrimSpace(applyOp.DBSnapshotMetaPath) != "" {
			metaPath = applyOp.DBSnapshotMetaPath
		}
		if strings.TrimSpace(applyOp.DBBackupPath) != "" {
			snapshotPath = applyOp.DBBackupPath
		}
	}
	if rollbackOp != nil {
		if strings.TrimSpace(rollbackOp.DBSnapshotMetaPath) != "" {
			metaPath = rollbackOp.DBSnapshotMetaPath
		}
		if strings.TrimSpace(rollbackOp.DBBackupPath) != "" {
			snapshotPath = rollbackOp.DBBackupPath
		}
		if generation == "" {
			generation = strings.TrimSpace(rollbackOp.DBGenerationID)
		}
		if info.DBGenerationID != "" && rollbackOp.DBGenerationID != "" &&
			!strings.EqualFold(info.DBGenerationID, rollbackOp.DBGenerationID) {
			return generation, false, "更新信息与回滚作业记录的数据库代次不一致，拒绝恢复快照。"
		}
	}

	if metaPath == "" {
		return generation, false, "所选备份没有关联的切换前数据库快照元数据，不能安全执行数据库恢复。"
	}
	snapshotMeta, err := readDBSnapshotMetadata(metaPath)
	if err != nil || snapshotMeta == nil {
		detail := "元数据为空"
		if err != nil {
			detail = err.Error()
		}
		return generation, false, "数据库快照元数据无法读取或已损坏：" + detail
	}
	if strings.TrimSpace(snapshotMeta.OperationID) == "" ||
		!strings.EqualFold(strings.TrimSpace(snapshotMeta.OperationID), strings.TrimSpace(backupMeta.OperationID)) {
		return generation, false, fmt.Sprintf("数据库快照属于更新操作 %q，与所选备份的来源操作 %q 不一致。",
			snapshotMeta.OperationID, backupMeta.OperationID)
	}
	if snapshotPath == "" {
		snapshotPath = strings.TrimSpace(snapshotMeta.SnapshotPath)
	}
	if snapshotPath == "" {
		snapshotPath = filepath.Join(filepath.Dir(metaPath), "state.db")
	}
	if st, err := os.Stat(snapshotPath); err != nil || st.IsDir() {
		return generation, false, "数据库快照文件不存在或不是普通文件：" + snapshotPath
	}

	ok, schemaVersion, quickCheck, _, verifyErr := VerifyDBSnapshot(snapshotPath)
	if !ok || verifyErr != nil {
		detail := verifyErr.Error()
		if quickCheck != "" {
			detail = fmt.Sprintf("quick_check=%s: %s", quickCheck, detail)
		}
		return generation, false, fmt.Sprintf("数据库快照完整性校验失败（schema=%d）：%s", schemaVersion, detail)
	}
	return generation, true, ""
}

func updateStateLabel(state string) string {
	switch state {
	case "":
		return "未检查"
	case "idle":
		return "空闲"
	case "available":
		return "发现新版本"
	case "downloaded":
		return "已下载待应用"
	case "staged":
		return "文件已暂存"
	case "error":
		return "错误"
	default:
		return state
	}
}
