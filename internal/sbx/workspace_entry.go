package sbx

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// EnterWorkspace uses the normal lifecycle and validated working directory.
func (s *Service) EnterWorkspace(ctx context.Context, id, cwd string, autoStart, claude bool, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	if cwd != "" {
		if err = validateGuestCwd(cwd); err != nil {
			return err
		}
	}
	if !autoStart && sb.Status == StatusStopped {
		return ErrDesktopRequired
	}
	if autoStart && sb.Status == StatusStopped {
		if _, err := s.workspacePlacement(ctx, sb); err != nil {
			return err
		}
		if err = s.Start(ctx, sb.ID, nil); err != nil {
			return err
		}
		sb, err = s.get(sb.ID)
		if err != nil {
			return err
		}
	}
	if cwd == "" {
		cwd = "/workspace"
		if claude {
			cwd = ClaudeWorkDir
		}
	}
	cmdArgs := []string{"-d", sb.DistroName(), "-u", WorkspaceUser, "--cd", cwd}
	if claude {
		line := "exec " + wsl2.ShellQuote(ClaudeBinary)
		for _, arg := range args {
			line += " " + wsl2.ShellQuote(arg)
		}
		cmdArgs = append(cmdArgs, "--", "bash", "-lc", line)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd, err := wsl2.StdioCommand(cmdArgs...)
	if err != nil {
		return err
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	// Both the shell and Claude aliases use this path. Serialize validation
	// and launch with Stop/Rebuild, without locking the whole terminal session.
	err = func() error {
		unlock, err := s.acquireSandboxOpLock(sb.ID, "enter-workspace", "")
		if err != nil {
			return err
		}
		defer unlock()
		sb, err := s.Store.GetSandbox(sb.ID)
		if err != nil {
			return err
		}
		owner, err := s.runningWorkspace(ctx, sb)
		if err != nil {
			return err
		}
		if err := s.requireWorkspaceDirectory(ctx, sb, cwd); err != nil {
			return err
		}
		if err := s.confirmWorkspace(ctx, sb, owner); err != nil {
			return err
		}
		return cmd.Start()
	}()
	if err != nil {
		return err
	}
	return cmd.Wait()
}

// RecoverCommittedDatabase offers no arbitrary path or generation override.
func (s *Service) RecoverCommittedDatabase() (string, error) {
	if !s.StateDBRecoveryRequired() || s.Store != nil || dbEnvOverride() != "" {
		return "", fmt.Errorf("只允许在独立恢复模式修复")
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return "", err
	}
	a, err := ctl.GetActiveDeployment()
	if err != nil || a == nil || !strings.HasPrefix(a.GenerationID, "gen-") || !safeSessionID(a.GenerationID) {
		return "", fmt.Errorf("未找到有效的当前代次，拒绝自动切换")
	}
	gen, err := ctl.GetGeneration(a.GenerationID)
	if err != nil || gen == nil || gen.Phase != "committed" {
		return "", fmt.Errorf("未找到当前已提交数据库")
	}
	db := filepath.Join(s.Paths.Roaming, dbGenerationsDir, a.GenerationID, candidateDBSubdir, "state.db")
	if !sameFilePath(gen.CandidateDBPath, db) {
		return "", fmt.Errorf("代次路径不一致")
	}
	job, err := ctl.GetJob(gen.JobID)
	if err != nil || job == nil || !isInjectedBuildCommit(BuildCommit) ||
		(!(sameVersionNormalized(job.TargetVersion, BuildVersion) && strings.EqualFold(job.TargetCommit, BuildCommit)) && !s.committedRollbackMatches(ctl, a, job)) {
		return "", fmt.Errorf("程序版本与目标代次不一致，请使用对应版本恢复")
	}
	backup, err := s.CreateRecoveryBackup()
	if err != nil {
		return backup, err
	}
	backupDB := filepath.Join(backup, dbGenerationsDir, a.GenerationID, candidateDBSubdir, "state.db")
	sum, n, e := hashFile(db)
	copySum, copyN, e2 := hashFile(backupDB)
	if e != nil || e2 != nil || sum != copySum || n != copyN {
		return backup, fmt.Errorf("备份核对失败，未修改指针")
	}
	return backup, s.RepairActiveDBPointer(a.GenerationID, db)
}
