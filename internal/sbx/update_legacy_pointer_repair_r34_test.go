package sbx

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// r34LegacyCommitted finalizes a 0.2.30 job once and returns the service and
// operation id. The durable decision is committed and the active pointer is
// materialized.
func r34LegacyCommitted(t *testing.T, opID string) (*Service, *UpdateControlDB) {
	t.Helper()
	s, ctl, _ := a01Setup(t, opID, 9)
	if _, err := ctl.db.Exec(`UPDATE app_update_jobs SET source_version='0.2.30' WHERE job_id=?`, opID); err != nil {
		t.Fatal(err)
	}
	committed, err := s.FinalizeLegacyUpdateCandidate(opID)
	if err != nil || !committed {
		t.Fatalf("initial legacy finalize: committed=%v err=%v", committed, err)
	}
	return s, ctl
}

// R34-02: durable committed decision but missing active pointer is repaired
// idempotently and Finalize returns true only after the pointer is valid.
func TestFinalizeCommittedPointerMissingIsRematerialized(t *testing.T) {
	opID := "op-r34-missing"
	s, ctl := r34LegacyCommitted(t, opID)

	pointerPath := s.Paths.ActiveDBPointer()
	if err := os.Remove(pointerPath); err != nil {
		t.Fatal(err)
	}

	committed, err := s.FinalizeLegacyUpdateCandidate(opID)
	if err != nil || !committed {
		t.Fatalf("idempotent repair should succeed: committed=%v err=%v", committed, err)
	}
	ptr, perr := loadActiveDBPointer(s.Paths.Roaming)
	if perr != nil || ptr == nil {
		t.Fatalf("pointer not rematerialized: %v", perr)
	}
	if ptr.GenerationID != "gen-"+opID {
		t.Fatalf("rematerialized pointer binds wrong generation: %+v", ptr)
	}
	dec, _ := ctl.GetCommitDecision(opID)
	if dec == nil || dec.Status != commitDecisionStatusCommitted {
		t.Fatalf("durable decision must remain committed: %+v", dec)
	}
}

// R34-02: when idempotent rematerialization fails, Finalize must return the
// error (ready file + HTTP 503), never a successful commit.
func TestFinalizeCommittedPointerRepairFailure(t *testing.T) {
	opID := "op-r34-repair-fail"
	s, _ := r34LegacyCommitted(t, opID)

	if err := os.Remove(s.Paths.ActiveDBPointer()); err != nil {
		t.Fatal(err)
	}
	s.SetCommitFaults(&commitFaultInjector{pointerWrite: errors.New("disk full")})

	committed, err := s.FinalizeLegacyUpdateCandidate(opID)
	if err == nil {
		t.Fatal("repair failure must propagate as an error")
	}
	if committed {
		t.Fatal("Finalize must not report committed=true when pointer repair failed")
	}
	a01CommitErr(t, err, "pointer_write_failed", commitPhasePointerWrite)
}

// R34-02: a corrupt pointer is invalid and is repaired; when the repair
// readback itself fails, Finalize errors rather than publishing OK.
func TestFinalizeCorruptPointerRepair(t *testing.T) {
	opID := "op-r34-corrupt"
	s, _ := r34LegacyCommitted(t, opID)

	if err := os.WriteFile(s.Paths.ActiveDBPointer(), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Successful self-heal when no fault is injected.
	committed, err := s.FinalizeLegacyUpdateCandidate(opID)
	if err != nil || !committed {
		t.Fatalf("corrupt pointer should be healed: committed=%v err=%v", committed, err)
	}
	if _, err := loadActiveDBPointer(s.Paths.Roaming); err != nil {
		t.Fatalf("healed pointer unreadable: %v", err)
	}

	// Corrupt again; this time the readback fault makes repair fail closed.
	if err := os.WriteFile(s.Paths.ActiveDBPointer(), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.SetCommitFaults(&commitFaultInjector{pointerReadback: errors.New("readback io error")})
	committed, err = s.FinalizeLegacyUpdateCandidate(opID)
	if err == nil || committed {
		t.Fatalf("failed repair must error and not commit: committed=%v err=%v", committed, err)
	}
	a01CommitErr(t, err, "pointer_readback_failed", commitPhasePointerRead)
}

// R34-02: a valid pointer on a committed decision must take the fast path
// without rewriting the pointer.
func TestFinalizeCommittedValidPointerNoRewrite(t *testing.T) {
	opID := "op-r34-valid"
	s, _ := r34LegacyCommitted(t, opID)

	var writes atomic.Int32
	s.SetCommitFaults(&commitFaultInjector{
		pointerAfterWrite: func(string) error {
			writes.Add(1)
			return nil
		},
	})
	committed, err := s.FinalizeLegacyUpdateCandidate(opID)
	if err != nil || !committed {
		t.Fatalf("valid pointer finalize: committed=%v err=%v", committed, err)
	}
	if writes.Load() != 0 {
		t.Fatalf("valid pointer must not be rewritten, writes=%d", writes.Load())
	}
}

// R34-02: a pointer bound to a different generation is treated as missing
// and triggers repair.
func TestFinalizeCommittedPointerWrongGenerationRepaired(t *testing.T) {
	opID := "op-r34-wronggen"
	s, _ := r34LegacyCommitted(t, opID)

	wrong := &ActiveDBPointer{
		Version: 1, GenerationID: "gen-some-other-op",
		DBPath: filepath.Join(s.Paths.Roaming, "other.db"),
	}
	raw, err := json.Marshal(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Paths.ActiveDBPointer(), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	committed, err := s.FinalizeLegacyUpdateCandidate(opID)
	if err != nil || !committed {
		t.Fatalf("wrong-generation pointer should be repaired: committed=%v err=%v", committed, err)
	}
	ptr, err := loadActiveDBPointer(s.Paths.Roaming)
	if err != nil || ptr == nil || ptr.GenerationID != "gen-"+opID {
		t.Fatalf("pointer not rebound to current generation: %+v err=%v", ptr, err)
	}
}
