package claudeinject

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// No redirected paths, staged images, or backups within the original tree.
func validateRepairPaths(i *DesktopInstall, backup string) error {
	dir := filepath.Dir(i.Exe)
	res := filepath.Join(dir, "resources")
	defaults := DefaultASAR(res)
	if i.Staged || !filepath.IsAbs(i.Exe) || !strings.EqualFold(filepath.Base(i.Exe), "claude.exe") ||
		!samePath(i.ResourcesDir, res) || (i.Asar.Asar != "" && !samePath(i.Asar.Asar, defaults.Asar)) ||
		(i.Asar.Upstream != "" && !samePath(i.Asar.Upstream, defaults.Upstream)) ||
		pathWithin(canonicalPathForBoundary(backup), canonicalPathForBoundary(dir)) {
		return errors.New("unsafe installation or backup path")
	}
	for _, path := range []string{dir, res} {
		if info, err := os.Lstat(path); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("missing or redirected installation directory")
		}
	}
	for _, path := range []string{i.Exe, filepath.Join(dir, "claude.exe.orig"), defaults.Asar, defaults.Upstream, filepath.Join(res, "cs.cjs")} {
		info, err := os.Lstat(path)
		if !os.IsNotExist(err) && (err != nil || !info.Mode().IsRegular()) {
			return fmt.Errorf("unsafe installation file: %s", filepath.Base(path))
		}
	}
	return nil
}

type repairStep struct {
	action   RepairAction
	src      FileAudit // empty for deletion
	perm     os.FileMode
	rel      string
	rollback string
}

func legacyRepairPlan(a *InstallAudit) []repairStep {
	var plan []repairStep
	add := func(kind, rollback, rel string, target, src FileAudit, perm os.FileMode) {
		status := "would_restore"
		if src.Path == "" {
			status = "would_remove"
		}
		action := RepairAction{Type: kind, Path: target.Path, BeforeSHA256: target.SHA256, Status: status}
		plan = append(plan, repairStep{action, src, perm, rel, rollback})
	}
	if a.ASARRepairable {
		add("restore_app_asar", "rollback_app_asar", "resources/app.asar", a.AppASAR, a.UpstreamASAR, 0644)
	}
	if a.ExeRepairable {
		add("restore_claude_exe", "rollback_claude_exe", "claude.exe", a.Exe, a.ExeOrig, 0755)
	}
	if a.CSCjsRemovable {
		add("remove_matching_cs_cjs", "rollback_cs_cjs", "resources/cs.cjs", a.CSCjs, FileAudit{}, 0644)
	}
	return plan
}

func verifyRepairFile(path, expected string) error {
	info, err := os.Lstat(path)
	if expected == "" && os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || expected == "" {
		return fmt.Errorf("unexpected file at %s", filepath.Base(path))
	}
	if digest, err := sha256File(path); err != nil {
		return err
	} else if digest != expected {
		return fmt.Errorf("hash mismatch: %s", filepath.Base(path))
	}
	return nil
}

func prepareRepair(plan []repairStep, receipt *RepairReceipt) error {
	for n := range plan {
		step := &plan[n]
		a := &step.action
		if step.src.Path != "" {
			if err := verifyRepairFile(step.src.Path, step.src.SHA256); err != nil {
				return err
			}
		}
		if a.BeforeSHA256 == "" {
			if err := verifyRepairFile(a.Path, ""); err != nil {
				return err
			}
			continue
		}
		dst := filepath.Join(receipt.BackupRoot, "files", filepath.FromSlash(step.rel))
		if err := atomicCopyFile(a.Path, dst, 0600, a.BeforeSHA256); err != nil {
			return fmt.Errorf("backup %s: %w", step.rel, err)
		}
		if err := verifyRepairFile(dst, a.BeforeSHA256); err != nil {
			return fmt.Errorf("verify backup: %w", err)
		}
		a.BackupPath = dst
		receipt.Backups = append(receipt.Backups, dst)
	}
	return nil
}

func (step repairStep) apply() error {
	a := step.action
	if step.src.Path == "" {
		return os.Remove(a.Path)
	}
	if err := atomicCopyFileFn(step.src.Path, a.Path, step.perm, step.src.SHA256); err != nil {
		return err
	}
	if err := verifyRepairFile(a.Path, step.src.SHA256); err != nil {
		return err
	}
	if a.Type == "restore_claude_exe" && !exeSignatureInspector(a.Path).Valid {
		return errors.New("restored executable failed signature verification")
	}
	return nil
}

func (step repairStep) undo() error {
	a := step.action
	if verifyRepairFile(a.Path, a.BeforeSHA256) == nil {
		return nil
	}
	if a.BackupPath == "" {
		// The original was absent. Only remove our own newly restored bytes.
		if err := verifyRepairFile(a.Path, step.src.SHA256); err != nil {
			return err
		}
		if err := os.Remove(a.Path); err != nil {
			return err
		}
	} else if err := atomicCopyFileFn(a.BackupPath, a.Path, step.perm, a.BeforeSHA256); err != nil {
		return err
	}
	return verifyRepairFile(a.Path, a.BeforeSHA256)
}

func applyRepair(plan []repairStep, receipt *RepairReceipt) {
	for n, step := range plan {
		a := step.action
		err := verifyRepairFile(a.Path, a.BeforeSHA256)
		lastTouched := n - 1
		if err == nil {
			lastTouched = n
			err = step.apply()
		}
		if err == nil {
			a.Status, a.AfterSHA256 = "restored", step.src.SHA256
			if step.src.Path == "" {
				a.Status = "deleted"
			}
			receipt.Actions = append(receipt.Actions, a)
			receipt.Changed = true
			continue
		}
		a.Status, a.Detail = "failed", err.Error()
		receipt.Actions = append(receipt.Actions, a)
		receipt.Error = a.Type + ": " + err.Error()
		receipt.Changed = false
		for j := lastTouched; j >= 0; j-- {
			prev := plan[j]
			rb := prev.action
			rb.Type, rb.Status = prev.rollback, "restored"
			rb.AfterSHA256 = rb.BeforeSHA256
			if rbErr := prev.undo(); rbErr != nil {
				rb.Status, rb.Detail, rb.AfterSHA256 = "failed", rbErr.Error(), ""
				receipt.Error += "; " + rb.Type + ": " + rb.Detail
				receipt.Changed = true
			}
			receipt.Actions = append(receipt.Actions, rb)
		}
		return
	}
}
