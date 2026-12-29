package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A04: lease claim fails closed on owner/epoch conflict; manual rollback
// selects an explicit backup_id and uses an independent per-job directory;
// Apply/Rollback results carry operation_id; the generated PS script acquires
// the OS mutex before strict fenced-lock validation.

func TestA04ClaimLeaseFailClosedOnConflict(t *testing.T) {
	s := newV030Service(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	opID := "op-claim"
	if _, _, err := ctl.CreateOrGetJob(&UpdateJobRecord{
		ID: opID, IdempotencyKey: opID, Kind: "apply", Phase: jobPhasePrepared,
		OwnerIdentity: "owner-original", LeaseEpoch: 3,
	}); err != nil {
		t.Fatal(err)
	}

	// Wrong owner: must return an error and no claimed job.
	job, _, _, err := s.claimUpdateJobLease(opID, "intruder", 3)
	if err == nil {
		t.Fatal("foreign owner claim must fail closed")
	}
	if job != nil {
		t.Fatalf("failed claim must not return a job, got %+v", job)
	}

	// Stale epoch with correct owner: also a conflict.
	job, _, _, err = s.claimUpdateJobLease(opID, "owner-original", 2)
	if err == nil {
		t.Fatal("stale epoch claim must fail closed")
	}
	if job != nil {
		t.Fatalf("failed epoch claim must not return a job, got %+v", job)
	}

	// Correct owner + current epoch: lease advances and is returned.
	job, epoch, owner, err := s.claimUpdateJobLease(opID, "owner-original", 3)
	if err != nil {
		t.Fatalf("valid claim: %v", err)
	}
	if job == nil || epoch != 4 || owner != "owner-original" {
		t.Fatalf("claim result wrong: job=%+v epoch=%d owner=%q", job, epoch, owner)
	}
}

func TestA04SelectRollbackBackupByIDAndMetadata(t *testing.T) {
	root := t.TempDir()
	b1 := filepath.Join(root, "20260101-000000-0.2.30")
	b2 := filepath.Join(root, "20260102-000000-0.2.31")
	b3 := filepath.Join(root, "manual-snapshot")
	for _, d := range []string{b1, b2, b3} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// b3 carries an explicit durable backup_id in metadata.
	if err := writeBackupMetadata(b3, &BackupMetadata{BackupID: "manual-id-xyz", Version: "0.2.29"}); err != nil {
		t.Fatal(err)
	}
	backups := []string{b1, b2, b3}

	// Default newest when no explicit id.
	got, err := selectRollbackBackup(backups, "")
	if err != nil || got != b3 {
		t.Fatalf("default newest = %q err=%v", got, err)
	}
	// Directory base name is a valid explicit id.
	got, err = selectRollbackBackup(backups, "20260102-000000-0.2.31")
	if err != nil || got != b2 {
		t.Fatalf("select by dir name = %q err=%v", got, err)
	}
	// Metadata backup_id selects a directory whose name differs.
	got, err = selectRollbackBackup(backups, "manual-id-xyz")
	if err != nil || got != b3 {
		t.Fatalf("select by metadata backup_id = %q err=%v", got, err)
	}
	// Unknown id is not silently mapped to newest.
	if _, err := selectRollbackBackup(backups, "does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown backup id must be NotFound, got %v", err)
	}
	// Empty backup list.
	if _, err := selectRollbackBackup(nil, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no backups must be NotFound, got %v", err)
	}
}

func TestA04RollbackScriptDirIndependentPerJob(t *testing.T) {
	roaming := filepath.Join(t.TempDir(), "Roaming")

	// Explicit backup_id -> per-operation directory.
	perOp := rollbackScriptDir(roaming, "op-rollback-1", "bid-1")
	if want := filepath.Join(roaming, "updates", "op-rollback-1", "rollback"); perOp != want {
		t.Fatalf("per-op dir = %q want %q", perOp, want)
	}
	// No backup id -> legacy shared location.
	shared := rollbackScriptDir(roaming, "op-rollback-2", "")
	if want := filepath.Join(roaming, "updates", "rollback"); shared != want {
		t.Fatalf("legacy dir = %q want %q", shared, want)
	}
	// Missing op id but explicit backup still falls back to shared (no per-op
	// path can be keyed), avoiding an empty directory segment.
	fallback := rollbackScriptDir(roaming, "", "bid-1")
	if want := filepath.Join(roaming, "updates", "rollback"); fallback != want {
		t.Fatalf("fallback dir = %q want %q", fallback, want)
	}
}

func TestA04ActionResultCarriesOperationID(t *testing.T) {
	op := &UpdateOperation{ID: "op-apply-42", TargetVersion: "0.2.32", ScriptPath: "/tmp/script.ps1"}
	res := updateActionResultFromOp(op, "started", false)
	if res.OperationID != "op-apply-42" {
		t.Fatalf("OperationID = %q want op-apply-42", res.OperationID)
	}
	if res.ScriptPath != "/tmp/script.ps1" {
		t.Fatalf("ScriptPath not carried: %q", res.ScriptPath)
	}
}

func TestA04GeneratedScriptAcquiresMutexBeforeFenceValidation(t *testing.T) {
	script := renderUpdatePowerShell(updateScriptParams{
		OpID: "op-order", Kind: "update", ExpectedEpoch: 7, ExpectedOwner: "owner-x",
	})
	idxMutex := strings.Index(script, "acquire the cross-process OS mutex")
	idxFence := strings.Index(script, "strict fenced handoff validation")
	if idxMutex < 0 || idxFence < 0 {
		t.Fatalf("script missing mutex/fence sections (mutex=%d fence=%d)", idxMutex, idxFence)
	}
	if idxMutex > idxFence {
		t.Fatal("OS mutex must be acquired before fenced lock validation")
	}
	for _, want := range []string{
		"handoff lock missing for fenced update",
		"handoff lock is empty for fenced update",
		"handoff lock JSON is corrupt",
		"handoff lock has no valid JSON metadata",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("strict PS validation missing: %q", want)
		}
	}
}
