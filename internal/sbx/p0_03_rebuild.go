package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RebuildPhase names the explicit phases of the hardened rebuild. The old
// implementation stopped first and staged inside the build closure, so a bad
// backup digest could trigger unconditional compensation after Stop.
type RebuildPhase string

const (
	RebuildPrepare    RebuildPhase = "prepare"
	RebuildStop       RebuildPhase = "stop"
	RebuildDeleteOld  RebuildPhase = "delete-old"
	RebuildCreate     RebuildPhase = "create-candidate"
	RebuildRestore    RebuildPhase = "restore"
	RebuildHealth     RebuildPhase = "health"
	RebuildCommit     RebuildPhase = "commit"
	RebuildCompensate RebuildPhase = "compensate"
)

// RebuildReport records the ordered phase trail and the irreversible-loss
// classification so callers and tests can assert what happened.
type RebuildReport struct {
	Phase             RebuildPhase `json:"phase"`
	Steps             []string     `json:"steps"`
	SelectedBackupID  string       `json:"selected_backup_id,omitempty"`
	SafetyBackupID    string       `json:"safety_backup_id,omitempty"`
	SelectedStage     string       `json:"selected_stage,omitempty"`
	SafetyStage       string       `json:"safety_stage,omitempty"`
	OldEntityDeleted  bool         `json:"old_entity_deleted"`
	OldEntityGone     bool         `json:"old_entity_gone"`
	OriginalRestarted bool         `json:"original_restarted"`
	Compensated       bool         `json:"compensated"`
	Degraded          bool         `json:"degraded"`
	Completed         bool         `json:"completed"`
	PreservedDirs     []string     `json:"preserved_dirs,omitempty"`
	Diagnostics       string       `json:"diagnostics,omitempty"`
	StageKept         bool         `json:"stage_kept,omitempty"`
}

func (r *RebuildReport) step(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	r.Steps = append(r.Steps, msg)
}

// RebuildFailure categorizes a rebuild abort so the service can distinguish
// "original instance restarted", "compensated from safety snapshot" and
// "degraded: manual recovery required".
type RebuildFailure struct {
	Kind   string
	Report *RebuildReport
	Err    error
}

func (e *RebuildFailure) Error() string {
	if e == nil || e.Err == nil {
		return "rebuild failed"
	}
	return e.Err.Error()
}

func (e *RebuildFailure) Unwrap() error { return e.Err }

// rebuildRecoveryTimeout bounds one failure-recovery action. It is a package
// seam for deterministic fault tests; production uses five minutes.
var rebuildRecoveryTimeout = 5 * time.Minute

func newRebuildRecoveryContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), rebuildRecoveryTimeout)
}

// rebuildStageTarget is one archive that must be verified during prepare.
type rebuildStageTarget struct {
	Info    BackupInfo
	Archive string
}

// rebuildRequest is the fully resolved prepare input: the selected target
// archive (history or current snapshot) and the independent safety archive.
type rebuildRequest struct {
	SelectedInfo    BackupInfo
	SelectedArchive string
	SafetyInfo      BackupInfo
	SafetyArchive   string
	StageDir        string
	Ports           Ports
}

// moveRuntimeDirsAside renames the kept host directories to a sibling
// diagnostic name. Directories that cannot be renamed are left in place and
// reported unchanged.
func (s *Service) moveRuntimeDirsAside(sandboxID string, dirs []string) []string {
	ts := time.Now().UTC().Format("20060102-150405")
	moved := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		dst := dir + ".pre-rebuild-" + ts
		if err := os.Rename(dir, dst); err != nil {
			// A failed rename leaves the original directory in place. Never
			// report it as moved: callers treat the returned paths as safe
			// non-active archives eligible for deferred cleanup.
			continue
		}
		moved = append(moved, dst)
	}
	return moved
}

func diagSuffix(path string) string {
	if path == "" {
		return ""
	}
	return "；诊断文件：" + path
}

// rebuildDeps is the injectable boundary of the phase orchestrator. The
// production adapter binds every method to the real Service/Runtime; tests
// record call order and inject faults.
type rebuildDeps struct {
	// stage copies and verifies an archive into the private staging dir.
	stage func(info BackupInfo, archive, stageDir string) (string, func(), error)
	// stageReady re-checks the staged bytes immediately before deleting old.
	stageReady func(staged string, info BackupInfo) error
	// The WSL adapter rechecks its pinned import tar and the destination
	// after staging, then once more before unregistering the original.
	importReady func(context.Context) error
	stop        func(ctx context.Context) error
	// deleteOld unregisters and optionally keeps host dirs; returns the dirs.
	deleteOld func() (dirs []string, queryErr error, deleteErr error)
	// moveAside renames kept host dirs for diagnosis.
	moveAside        func(dirs []string) []string
	confirmGone      func() (bool, error)
	restartOriginal  func(ctx context.Context) error
	savePorts        func() error
	createCandidate  func(ctx context.Context) error
	restoreCandidate func(ctx context.Context, staged string) error
	startCandidate   func(ctx context.Context) error
	waitGuest        func(ctx context.Context) error
	cleanupCandidate func() error
	removePreserved  func(dirs []string)
	logf             func(string)
}

// runRebuild executes the ordered rebuild state machine. It never stops or
// deletes before prepare succeeds, and it only compensates from the safety
// archive after the old entity is confirmed gone (or explicitly corrupt).
func runRebuild(ctx context.Context, req rebuildRequest, d rebuildDeps) (*RebuildReport, error) {
	rep := &RebuildReport{
		SelectedBackupID: req.SelectedInfo.ID,
		SafetyBackupID:   req.SafetyInfo.ID,
	}
	log := d.logf
	if log == nil {
		log = func(string) {}
	}
	// Compensation context is created lazily only when a real failure recovery
	// starts. A long prepare must not consume the independent 5m recovery budget.
	rep.step("prepare: 校验目标归档与安全归档")

	// ---- phase 1: non-destructive prepare -------------------------------
	type prepared struct {
		info    BackupInfo
		archive string
		staged  string
		cleanup func()
	}
	var targets []prepared
	seen := map[string]bool{}
	addTarget := func(info BackupInfo, archive string) {
		if archive == "" || info.SHA256 == "" {
			return
		}
		if seen[archive] {
			return
		}
		seen[archive] = true
		targets = append(targets, prepared{info: info, archive: archive})
	}
	addTarget(req.SelectedInfo, req.SelectedArchive)
	addTarget(req.SafetyInfo, req.SafetyArchive)
	if req.SelectedArchive == "" || strings.TrimSpace(req.SelectedInfo.SHA256) == "" ||
		req.SafetyArchive != "" && strings.TrimSpace(req.SafetyInfo.SHA256) == "" {
		rep.Phase = RebuildPrepare
		return rep, &RebuildFailure{Kind: "prepare", Report: rep, Err: errors.New("重建目标或当前工作区安全快照缺少校验信息，未停止或删除原实例")}
	}

	cleanups := []func(){}
	keepStages := false
	defer func() {
		if keepStages {
			return
		}
		for _, c := range cleanups {
			c()
		}
	}()

	for i := range targets {
		t := &targets[i]
		staged, cleanup, err := d.stage(t.info, t.archive, req.StageDir)
		if err != nil {
			rep.Phase = RebuildPrepare
			rep.Diagnostics = fmt.Sprintf("归档 %s stage 失败：%v（未停止、未删除原实例）", t.info.ID, err)
			rep.step("prepare 失败：%v", err)
			return rep, &RebuildFailure{Kind: "prepare", Report: rep, Err: fmt.Errorf("备份 %s 校验/暂存失败，原沙箱未改动：%w", t.info.ID, err)}
		}
		t.staged = staged
		cleanups = append(cleanups, cleanup)
		rep.step("prepare: %s 已暂存校验 -> %s", t.info.ID, staged)
		if t.archive == req.SelectedArchive {
			rep.SelectedStage = staged
		}
		if t.archive == req.SafetyArchive {
			rep.SafetyStage = staged
		}
	}
	// When the default rebuild target IS the safety snapshot, the same staged
	// file serves both roles.
	if rep.SelectedStage == "" && rep.SafetyStage != "" {
		rep.SelectedStage = rep.SafetyStage
	}
	if rep.SafetyStage == "" && rep.SelectedStage != "" && req.SafetyArchive != "" && req.SafetyArchive == req.SelectedArchive {
		rep.SafetyStage = rep.SelectedStage
	}
	// Request cancellation during the non-destructive prepare phase must not
	// stop or delete the running original. Staged files are retained for a
	// later explicit retry.
	if err := ctx.Err(); err != nil {
		rep.Phase = RebuildPrepare
		rep.Diagnostics = "prepare 阶段请求已取消，未停止/删除原实例；已暂存归档保留"
		rep.step("prepare 取消：%v", err)
		keepStages = true
		rep.StageKept = true
		return rep, &RebuildFailure{Kind: "canceled", Report: rep, Err: fmt.Errorf("prepare 阶段取消，原实例保持运行：%w", err)}
	}

	verifyImport := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.importReady != nil {
			if err := d.importReady(ctx); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	if err := verifyImport(); err != nil {
		rep.Phase = RebuildPrepare
		rep.Diagnostics = fmt.Sprintf("停止前复核 WSL 导入条件失败：%v", err)
		rep.step("prepare 失败：%v", err)
		return rep, &RebuildFailure{Kind: "prepare", Report: rep, Err: fmt.Errorf("重建条件已变化，未停止或删除原实例：%w", err)}
	}

	// ---- phase 2: stop ----------------------------------------------------
	rep.Phase = RebuildStop
	rep.step("stop: 停止原实例")
	if err := d.stop(ctx); err != nil {
		return restartOriginalOrDegraded(ctx, d, rep, fmt.Errorf("停止原实例失败：%w", err), "stop")
	}

	// ---- phase 3: delete-old (only after stage re-confirmation) -----------
	rep.Phase = RebuildDeleteOld
	if rep.SelectedStage == "" {
		return restartOriginalOrDegraded(ctx, d, rep, errors.New("没有可用的已校验暂存归档，取消删除"), "delete-old")
	}
	if err := d.stageReady(rep.SelectedStage, req.SelectedInfo); err != nil {
		return restartOriginalOrDegraded(ctx, d, rep, fmt.Errorf("删除前复核暂存归档失败：%w", err), "delete-old")
	}
	// A historical restore target cannot attest to the current workspace.
	// Check both copies after stop, before removing the only live instance.
	if req.SafetyArchive != "" && req.SafetyArchive != req.SelectedArchive {
		if rep.SafetyStage == "" || rep.SafetyStage == rep.SelectedStage {
			return restartOriginalOrDegraded(ctx, d, rep, errors.New("当前工作区安全快照未独立暂存，取消删除"), "delete-old")
		}
		if err := d.stageReady(rep.SafetyStage, req.SafetyInfo); err != nil {
			return restartOriginalOrDegraded(ctx, d, rep, fmt.Errorf("删除前复核当前工作区安全快照失败：%w", err), "delete-old")
		}
	}
	if err := verifyImport(); err != nil {
		return restartOriginalOrDegraded(ctx, d, rep, fmt.Errorf("注销前复核 WSL 导入条件失败：%w", err), "delete-old")
	}
	rep.step("delete-old: stage 就绪，开始注销旧运行时")
	dirs, queryErr, delErr := d.deleteOld()
	if queryErr != nil {
		// WSL state unknown: we cannot prove the old entity is gone. Do not
		// compensate over a possibly-live original; report degraded.
		rep.Degraded = true
		rep.Phase = RebuildDeleteOld
		rep.Diagnostics = fmt.Sprintf("删除前/删除中 WSL 状态查询失败：%v；旧实体是否已注销无法确认，未执行归档补偿", queryErr)
		rep.step("delete-old: 状态未知，拒绝盲目补偿：%v", queryErr)
		keepStages = true
		rep.StageKept = true
		return rep, &RebuildFailure{Kind: "degraded", Report: rep,
			Err: fmt.Errorf("重建中止：无法确认 WSL 运行时状态（%v），原实例可能仍存在；请检查 WSL 后重试，已校验暂存文件保留在 %s", queryErr, req.StageDir)}
	}
	if delErr != nil {
		gone, gerr := d.confirmGone()
		if gerr != nil {
			rep.Degraded = true
			rep.Diagnostics = fmt.Sprintf("DeleteRuntime 失败且注销后状态查询失败：delete=%v query=%v", delErr, gerr)
			keepStages = true
			rep.StageKept = true
			return rep, &RebuildFailure{Kind: "degraded", Report: rep,
				Err: fmt.Errorf("重建中止：删除旧运行时失败且无法确认是否已注销（%v；%v），未覆盖原实例", delErr, gerr)}
		}
		if !gone {
			// Old entity still registered and the candidate was never created:
			// prefer restarting the original over archive compensation.
			return restartOriginalOrDegraded(ctx, d, rep,
				fmt.Errorf("删除旧运行时失败且旧实体仍存在：%w", delErr), "delete-old")
		}
		// Unregister succeeded but host directory cleanup failed: the entity
		// is gone, so compensation is allowed but the partial cleanup is noted.
		rep.OldEntityDeleted = true
		rep.OldEntityGone = true
		rep.Diagnostics = fmt.Sprintf("发行版已注销，但部分宿主目录清理失败：%v", delErr)
		rep.step("delete-old: 已注销（目录清理部分失败：%v）", delErr)
	} else {
		// DeleteRuntimeEx returned success, but still require a fresh
		// registration/process confirmation before host directories are moved
		// aside. A query error or a still-registered instance is fail-closed.
		gone, gerr := d.confirmGone()
		if gerr != nil {
			rep.Degraded = true
			rep.Phase = RebuildDeleteOld
			rep.Diagnostics = fmt.Sprintf("删除成功后 ConfirmRuntimeGone 查询失败：%v；未移动目录/释放端口/覆盖业务记录", gerr)
			keepStages = true
			rep.StageKept = true
			return rep, &RebuildFailure{Kind: "degraded", Report: rep,
				Err: fmt.Errorf("重建中止：无法确认旧运行时已注销（%v），未执行目录清理", gerr)}
		}
		if !gone {
			rep.Degraded = true
			rep.Phase = RebuildDeleteOld
			rep.Diagnostics = "删除返回成功但 ConfirmRuntimeGone 仍发现已注册或本实例进程；未移动目录/释放端口/覆盖业务记录"
			keepStages = true
			rep.StageKept = true
			return rep, &RebuildFailure{Kind: "degraded", Report: rep,
				Err: errors.New("重建中止：旧运行时仍注册或进程未退出，未执行目录清理")}
		}
		rep.OldEntityDeleted = true
		rep.OldEntityGone = true
		rep.step("delete-old: 旧运行时已注销且进程已退出")
		if len(dirs) > 0 {
			rep.PreservedDirs = d.moveAside(dirs)
			for _, p := range rep.PreservedDirs {
				rep.step("delete-old: 旧目录保留为 %s", p)
			}
		}
	}

	// ---- phase 4: create candidate / restore / health --------------------
	buildCandidate := func(runCtx context.Context, staged string) error {
		rep.Phase = RebuildCreate
		if err := d.savePorts(); err != nil {
			return fmt.Errorf("保存稳定端口记录失败：%w", err)
		}
		rep.step("create-candidate: 导入新运行时")
		if err := d.createCandidate(runCtx); err != nil {
			return fmt.Errorf("创建候选运行时失败：%w", err)
		}
		rep.Phase = RebuildRestore
		rep.step("restore: 从已校验暂存归档恢复工作区")
		if err := d.restoreCandidate(runCtx, staged); err != nil {
			return fmt.Errorf("恢复工作区失败：%w", err)
		}
		rep.Phase = RebuildHealth
		rep.step("health: 启动并等待 guest agent")
		if err := d.startCandidate(runCtx); err != nil {
			return fmt.Errorf("启动候选实例失败：%w", err)
		}
		if err := d.waitGuest(runCtx); err != nil {
			return fmt.Errorf("等待 guest agent 超时/失败：%w", err)
		}
		return nil
	}

	if err := buildCandidate(ctx, rep.SelectedStage); err != nil {
		rep.step("candidate 失败：%v", err)
		// Old entity is confirmed gone: compensation from the safety snapshot
		// is the only safe path.
		safetyStage := rep.SafetyStage
		if safetyStage == "" {
			safetyStage = rep.SelectedStage
		}
		if safetyStage == "" {
			rep.Degraded = true
			keepStages = true
			rep.StageKept = true
			return rep, &RebuildFailure{Kind: "degraded", Report: rep,
				Err: fmt.Errorf("候选重建失败且没有可恢复的安全归档：%w", err)}
		}
		// The independent recovery deadline starts at actual failure handling,
		// not before long prepare/delete work.
		recoveryCtx, cancelRecovery := newRebuildRecoveryContext(ctx)
		defer cancelRecovery()
		rep.Phase = RebuildCompensate
		rep.step("compensate: 清理失败候选并从安全归档恢复 %s", safetyStage)
		if cerr := d.cleanupCandidate(); cerr != nil {
			rep.step("compensate: 候选清理报错：%v", cerr)
			gone, gerr := d.confirmGone()
			if gerr != nil || !gone {
				rep.Degraded = true
				keepStages = true
				rep.StageKept = true
				rep.Phase = RebuildCompensate
				rep.Diagnostics = fmt.Sprintf("候选清理失败且未确认 Gone（cleanup=%v, gone_query=%v, gone=%v）；禁止同名 Create，安全 stage 保留在 %s", cerr, gerr, gone, safetyStage)
				return rep, &RebuildFailure{Kind: "degraded", Report: rep,
					Err: fmt.Errorf("候选清理后未确认 Gone，停止同名创建：cleanup=%v, query=%v, gone=%v；安全归档 %s 保留", cerr, gerr, gone, safetyStage)}
			}
			rep.Diagnostics = fmt.Sprintf("候选清理报错但已确认实体 Gone：%v", cerr)
			rep.step("compensate: 候选清理报错，但状态确认已 Gone：%v", cerr)
		}
		if cerr := buildCandidate(recoveryCtx, safetyStage); cerr != nil {
			rep.Degraded = true
			keepStages = true // never remove the only verified recovery copy
			rep.StageKept = true
			rep.Diagnostics = fmt.Sprintf("原始失败：%v；安全补偿失败：%v；安全归档源文件保留在 %s", err, cerr, req.SafetyArchive)
			return rep, &RebuildFailure{Kind: "compensation-failed", Report: rep,
				Err: fmt.Errorf("重建失败：%v；自动恢复也失败：%v（可恢复快照：%s；暂存：%s）", err, cerr, req.SafetyArchive, safetyStage)}
		}
		rep.Compensated = true
		rep.Phase = RebuildCommit
		rep.step("compensate: 安全归档恢复成功")
		if len(rep.PreservedDirs) > 0 {
			d.removePreserved(rep.PreservedDirs)
		}
		rep.Completed = true
		return rep, &RebuildFailure{Kind: "compensated", Report: rep,
			Err: fmt.Errorf("重建候选失败，已用重建前安全快照恢复：%w", err)}
	}

	// ---- phase 5: commit ---------------------------------------------------
	rep.Phase = RebuildCommit
	if len(rep.PreservedDirs) > 0 {
		d.removePreserved(rep.PreservedDirs)
	}
	rep.Completed = true
	rep.step("commit: 重建完成")
	return rep, nil
}

// restartOriginalOrDegraded handles failures after Stop but before the old
// entity was deleted: prefer restarting the original instance; if that also
// fails, enter degraded and keep every stage/snapshot.
func restartOriginalOrDegraded(parent context.Context, d rebuildDeps, rep *RebuildReport, cause error, phase string) (*RebuildReport, error) {
	rep.Phase = RebuildPhase(phase)
	// This is a real post-failure recovery action. Give it a fresh budget even
	// if the request context has already been canceled or a long prepare
	// consumed the original deadline.
	ctx, cancel := newRebuildRecoveryContext(parent)
	defer cancel()
	if rerr := d.restartOriginal(ctx); rerr == nil {
		rep.OriginalRestarted = true
		rep.step("原实例已重新启动，未进入归档补偿")
		return rep, &RebuildFailure{Kind: "original-restarted", Report: rep,
			Err: fmt.Errorf("%v；已重新启动原实例，未执行重建覆盖", cause)}
	} else {
		rep.Degraded = true
		rep.Diagnostics = fmt.Sprintf("%v；重新启动原实例也失败：%v", cause, rerr)
		rep.step("degraded: 原实例重启失败：%v", rerr)
		return rep, &RebuildFailure{Kind: "degraded", Report: rep,
			Err: fmt.Errorf("%v；且原实例重启失败：%v（工作区安全快照与暂存归档保留）", cause, rerr)}
	}
}

// verifyStagedDigest re-hashes the private staged file and compares it with
// the recorded SHA-256. The archive structure was already checked at stage.
func verifyStagedDigest(staged string, info BackupInfo) error {
	f, err := os.Open(staged)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if info.SHA256 == "" || !strings.EqualFold(strings.TrimSpace(sum), strings.TrimSpace(info.SHA256)) {
		return fmt.Errorf("暂存文件摘要与记录不一致（记录 %s，实际 %s）", info.SHA256, sum)
	}
	st, err := os.Stat(staged)
	if err != nil || st.Size() == 0 {
		return fmt.Errorf("暂存文件不存在或为空：%w", err)
	}
	return nil
}

// rebuildDiagnosticsPath writes a JSON failure record next to the backups so
// a degraded rebuild is diagnosable after process restart.
func writeRebuildDiagnostics(backupsDir, sandboxID string, rep *RebuildReport, cause error) string {
	if rep == nil || !rep.Degraded {
		return ""
	}
	path := filepath.Join(backupsDir, sandboxID, fmt.Sprintf("rebuild-failure-%s.json", time.Now().UTC().Format("20060102-150405")))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return ""
	}
	type diag struct {
		Time   string         `json:"time"`
		Cause  string         `json:"cause"`
		Report *RebuildReport `json:"report"`
		Advice string         `json:"advice"`
	}
	data, err := json.MarshalIndent(diag{
		Time:   time.Now().UTC().Format(time.RFC3339),
		Cause:  errString(cause),
		Report: rep,
		Advice: "原运行时可能已注销或处于半删除状态；安全工作区快照与暂存归档保留在 backups 目录，可从备份库手动恢复。",
	}, "", "  ")
	if err != nil {
		return ""
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return ""
	}
	return path
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
