package sbx

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// r33PointerSetup builds a real migrated SQLite candidate DB whose path is
// also the live state DB, so the post-open hash rebind path can be exercised
// with a matching schema fingerprint.
func r33PointerSetup(t *testing.T) (*Service, *UpdateControlDB, string, *DeploymentGeneration) {
	t.Helper()
	root := t.TempDir()
	dbPath := filepath.Join(root, "state.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Paths: Paths{Local: root, Roaming: root}, Store: store}
	if err := s.EnsureDatabaseSchema(); err != nil {
		t.Fatal(err)
	}

	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ctl.Close()
		_ = store.Close()
	})
	t.Setenv("LEE_SANDBOX_STATE_DB", dbPath)

	fingerprint, err := s.DatabaseFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint == "" {
		t.Fatal("empty schema fingerprint")
	}

	gen := &DeploymentGeneration{
		GenerationID:    "gen-r33",
		JobID:           "op-r33",
		CandidateDBPath: dbPath,
		DBPath:          dbPath,
		SchemaVersion:   ExpectedDatabaseSchemaVersion,
		SchemaDigest:    fingerprint,
		// Deliberately stale pre-open hash/size to force the rebind branch.
		DBSHA256: strings.Repeat("0", 64),
		DBSize:   12345,
		Phase:    "candidate_ready",
	}
	if err := ctl.CreateDeploymentGeneration(gen); err != nil {
		t.Fatal(err)
	}
	// The materializer now requires the matching durable decision and active CAS.
	if _, err := ctl.CommitActiveDeployment(gen.AppID, gen.DBID, gen.GenerationID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.db.Exec(`INSERT INTO update_commit_decisions(decision_id,op_id,generation_id,active_revision,status,created_at,updated_at) VALUES ('dec-op-r33','op-r33','gen-r33',1,'pointer_pending',?,?)`, now(), now()); err != nil {
		t.Fatal(err)
	}
	return s, ctl, dbPath, gen
}

func r33CommitRequest() CommitRequest {
	return CommitRequest{OperationID: "op-r33", TargetGenerationID: "gen-r33"}
}

func r33Decision() *CommitDecisionRow {
	return &CommitDecisionRow{
		DecisionID: "dec-op-r33", OpID: "op-r33", GenerationID: "gen-r33",
		ActiveRevision: 1, Status: commitDecisionStatusPointerPending,
	}
}

// R33-03: post-open hash mismatch with a matching schema fingerprint rebinds
// the generation and rewrites the active pointer; the readback must carry the
// reconciled hash.
func TestMaterializePointerRebindsHashAfterOpen(t *testing.T) {
	s, ctl, dbPath, gen := r33PointerSetup(t)

	actualHash, actualSize, err := hashFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if actualHash == strings.Repeat("0", 64) {
		t.Fatal("expected a real non-zero file hash")
	}

	receipt, err := s.materializeCommitPointer(r33CommitRequest(), gen, r33Decision())
	if err != nil {
		t.Fatalf("rebind should succeed with matching schema: %v", err)
	}
	if receipt.PointerSHA256 != actualHash {
		t.Fatalf("receipt hash=%q want %q", receipt.PointerSHA256, actualHash)
	}
	if gen.DBSHA256 != actualHash || gen.DBSize != actualSize {
		t.Fatalf("in-memory generation not rebound: hash=%q size=%d", gen.DBSHA256, gen.DBSize)
	}

	raw, err := os.ReadFile(s.Paths.ActiveDBPointer())
	if err != nil {
		t.Fatal(err)
	}
	var ptr ActiveDBPointer
	if err := json.Unmarshal(raw, &ptr); err != nil {
		t.Fatal(err)
	}
	if ptr.GenerationID != gen.GenerationID || !sameFilePath(ptr.DBPath, dbPath) {
		t.Fatalf("pointer identity wrong: %+v", ptr)
	}
	if ptr.DBSHA256 != actualHash || ptr.DBSize != actualSize {
		t.Fatalf("pointer hash not rewritten after rebind: %q/%d want %q/%d",
			ptr.DBSHA256, ptr.DBSize, actualHash, actualSize)
	}

	// The durable generation row should carry the rebound hash too.
	stored, err := ctl.GetGeneration(gen.GenerationID)
	if err != nil || stored == nil {
		t.Fatalf("reload generation: %v", err)
	}
	if stored.DBSHA256 != actualHash || stored.DBSize != actualSize {
		t.Fatalf("durable generation hash mismatch: %q/%d", stored.DBSHA256, stored.DBSize)
	}
}

// R33-03: pointer write failure stays a typed pointer error.
func TestMaterializePointerWriteFailure(t *testing.T) {
	s, _, _, gen := r33PointerSetup(t)
	s.SetCommitFaults(&commitFaultInjector{pointerWrite: errors.New("disk full")})
	_, err := s.materializeCommitPointer(r33CommitRequest(), gen, r33Decision())
	a01CommitErr(t, err, "pointer_write_failed", commitPhasePointerWrite)
	if !errors.Is(err, ErrCommitPointerPending) {
		t.Fatalf("write failure must wrap ErrCommitPointerPending: %v", err)
	}
}

// R33-03: a corrupt pointer file after the write is reported as corrupt.
func TestMaterializePointerReadbackCorrupt(t *testing.T) {
	s, _, _, gen := r33PointerSetup(t)
	var first onceBool
	s.SetCommitFaults(&commitFaultInjector{
		pointerAfterWrite: func(path string) error {
			if !first.first() {
				return nil
			}
			return os.WriteFile(path, []byte("{not-json"), 0o600)
		},
	})
	_, err := s.materializeCommitPointer(r33CommitRequest(), gen, r33Decision())
	a01CommitErr(t, err, "pointer_readback_corrupt", commitPhasePointerRead)
}

// R33-03: a pointer whose readback generation/path does not match is a
// readback mismatch.
func TestMaterializePointerReadbackMismatch(t *testing.T) {
	s, _, _, gen := r33PointerSetup(t)
	var first onceBool
	s.SetCommitFaults(&commitFaultInjector{
		pointerAfterWrite: func(path string) error {
			if !first.first() {
				return nil
			}
			bad := &ActiveDBPointer{
				Version: 1, GenerationID: "gen-foreign", DBPath: "C:\\foreign\\state.db",
			}
			raw, _ := json.Marshal(bad)
			return os.WriteFile(path, raw, 0o600)
		},
	})
	_, err := s.materializeCommitPointer(r33CommitRequest(), gen, r33Decision())
	a01CommitErr(t, err, "pointer_readback_mismatch", commitPhasePointerRead)
}

// R33-03: schema fingerprint mismatch must fail closed even when the DB path
// is the live state DB.
func TestMaterializePointerSchemaFingerprintMismatch(t *testing.T) {
	s, _, _, gen := r33PointerSetup(t)
	gen.SchemaDigest = strings.Repeat("f", 64)
	_, err := s.materializeCommitPointer(r33CommitRequest(), gen, r33Decision())
	a01CommitErr(t, err, "pointer_db_hash_mismatch", commitPhasePointerRead)
	if !errors.Is(err, ErrCommitPointerPending) {
		t.Fatalf("schema mismatch must wrap ErrCommitPointerPending: %v", err)
	}
}

// R33-03: a candidate DB path that is not the live state DB is a non-candidate
// identity and must not be rebound, regardless of a matching schema.
func TestMaterializePointerPathMismatch(t *testing.T) {
	s, _, dbPath, gen := r33PointerSetup(t)
	other := filepath.Join(filepath.Dir(dbPath), "other-candidate.db")
	if err := os.WriteFile(other, append([]byte("SQLite format 3\x00"), make([]byte, 64)...), 0o600); err != nil {
		t.Fatal(err)
	}
	gen.CandidateDBPath = other
	// Keep the schema digest of the live DB; path identity still fails.
	_, err := s.materializeCommitPointer(r33CommitRequest(), gen, r33Decision())
	a01CommitErr(t, err, "pointer_db_hash_mismatch", commitPhasePointerRead)
}

// Stable sampling returns the same hash for an unchanged file and never
// sleeps on the settled path.
func TestHashCandidateDBStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, []byte("stable-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	h1, s1, err := hashCandidateDBStable(path)
	if err != nil {
		t.Fatal(err)
	}
	h2, s2, err := hashCandidateDBStable(path)
	if err != nil || h1 != h2 || s1 != s2 {
		t.Fatalf("stable hash differs: %q/%d vs %q/%d err=%v", h1, s1, h2, s2, err)
	}
}

// onceBool flips on the first call and reports whether this is the first.
type onceBool struct{ v atomic.Int32 }

func (a *onceBool) first() bool { return a.v.CompareAndSwap(0, 1) }
