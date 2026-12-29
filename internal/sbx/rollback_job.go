package sbx

import (
	"errors"
	"fmt"
	"strings"
)

// The rollback switches application files, but keeps the current database
// by default. Pin the source generation separately from the target binary.
func (s *Service) bindRollbackJob(op *UpdateOperation, p *updateScriptParams, script string) error {
	if op == nil || p == nil || op.Kind != "rollback" {
		return ErrInvalid
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return err
	}
	active, err := ctl.GetActiveDeployment()
	if err != nil {
		return err
	}
	rec := &UpdateJobRecord{ID: op.ID, IdempotencyKey: op.ID, Kind: "rollback",
		SourceVersion: op.SourceVersion, SourceCommit: op.SourceCommit, TargetVersion: op.TargetVersion, TargetCommit: op.GitCommit,
		BackupPath: op.BackupDir, ScriptPath: script, CandidatePath: p.CandidateDir, DBSnapshotPath: p.DBBackup,
		Phase: jobPhasePrepared, OwnerIdentity: currentOwnerIdentity()}
	if active != nil {
		rec.SourceAppID = active.AppID
		rec.SourceDBID = active.DBID
		rec.DBGenerationID = active.GenerationID
	}
	job, created, err := ctl.CreateOrGetJob(rec)
	if err != nil {
		return err
	}
	if !created || job == nil {
		return fmt.Errorf("%w: 回滚操作号已占用", ErrUpdateCASConflict)
	}
	_, epoch, owner, err := s.claimUpdateJobLease(op.ID, job.OwnerIdentity, job.LeaseEpoch)
	if err != nil {
		return err
	}
	if err = s.syncUpdateLockFence(op.ID, op.LeaseID, owner, epoch); err != nil {
		return err
	}
	op.OwnerIdentity, op.LeaseEpoch = owner, epoch
	p.ExpectedOwner, p.ExpectedEpoch, p.OSMutexName = owner, epoch, updateOSMutexName(s.Paths.Roaming)
	return s.saveUpdateOp(op)
}

// Mirror a final journal exactly once. Do not synthesize an update generation
// or change the accepted release sequence when only the program rolled back.
func (s *Service) finishRollbackJob(op *UpdateOperation) error {
	if op == nil || op.Kind != "rollback" || op.LeaseEpoch == 0 || op.OwnerIdentity == "" {
		return nil
	}
	if !(op.Committed && op.Phase == "committed") && op.Phase != "failed" {
		return nil
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return err
	}
	j, err := ctl.GetJob(op.ID)
	if err != nil {
		return err
	}
	if j == nil || j.Kind != "rollback" || j.LeaseEpoch != op.LeaseEpoch || j.OwnerIdentity != op.OwnerIdentity ||
		j.TargetVersion != op.TargetVersion || !strings.EqualFold(j.TargetCommit, op.GitCommit) ||
		j.SourceVersion != op.SourceVersion || j.SourceCommit != op.SourceCommit || !sameFilePath(j.BackupPath, op.BackupDir) {
		return ErrUpdateCASConflict
	}
	if isTerminalUpdatePhase(j.Phase) {
		if j.Phase == op.Phase {
			return nil
		}
		return ErrUpdateCASConflict
	}
	if op.Committed {
		if op.Phase != "committed" || !sameVersionNormalized(j.TargetVersion, BuildVersion) || !strings.EqualFold(j.TargetCommit, BuildCommit) {
			return errors.New("当前程序与回滚目标不一致")
		}
		if j.DBGenerationID != "" {
			a, e := ctl.GetActiveDeployment()
			if e != nil || a == nil || a.GenerationID != j.DBGenerationID || a.DBID != j.SourceDBID {
				return ErrUpdateCASConflict
			}
		}
	}
	res, err := ctl.db.Exec(`UPDATE app_update_jobs SET phase=?,revision=revision+1,error=?,updated_at=?
		WHERE job_id=? AND kind='rollback' AND phase=? AND revision=? AND owner_identity=? AND lease_epoch=?`,
		op.Phase, op.Error, now(), j.ID, j.Phase, j.Revision, j.OwnerIdentity, j.LeaseEpoch)
	if err != nil {
		return err
	}
	if n, e := res.RowsAffected(); e != nil || n != 1 {
		return ErrUpdateCASConflict
	}
	_, _ = ctl.RecordStep(j.ID, op.Phase, "rollback", op.TargetVersion, "reconciled")
	return nil
}

// A rollback can legitimately keep a newer active DB. Recovery is authorized
// only by a matching durable receipt for this exact generation and build.
func (s *Service) committedRollbackMatches(ctl *UpdateControlDB, a *ActiveDeploymentRow, source *UpdateJobRecord) bool {
	if a == nil || source == nil || ctl == nil || !isInjectedBuildCommit(BuildCommit) {
		return false
	}
	op := s.latestUpdateOp()
	if op == nil || op.Kind != "rollback" || !op.Committed || op.Phase != jobPhaseCommitted || op.OwnerIdentity == "" || op.LeaseEpoch < 2 {
		return false
	}
	if err := s.finishRollbackJob(op); err != nil {
		return false
	}
	r, err := ctl.GetJob(op.ID)
	return err == nil && r != nil && r.Kind == "rollback" && r.Phase == jobPhaseCommitted &&
		r.DBGenerationID == a.GenerationID && r.SourceDBID == a.DBID && r.SourceAppID == a.AppID &&
		r.SourceVersion == source.TargetVersion && strings.EqualFold(r.SourceCommit, source.TargetCommit) &&
		r.TargetVersion == BuildVersion && strings.EqualFold(r.TargetCommit, BuildCommit)
}
