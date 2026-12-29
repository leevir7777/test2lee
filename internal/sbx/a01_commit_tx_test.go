package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A01: ready self-check is read-only; the controlled commit records one
// durable decision and advances job/active/seq in a single transaction, then
// materializes and reads back the recoverable pointer.

func a01Setup(t *testing.T, opID string, seq int64) (*Service, *UpdateControlDB, string) {
	t.Helper()
	s := newV030Service(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	cand := filepath.Join(s.Paths.Roaming, "gens", "gen-"+opID, "candidate", "state.db")
	if err := os.MkdirAll(filepath.Dir(cand), 0o700); err != nil {
		t.Fatal(err)
	}
	// Minimal SQLite header so any identity readback succeeds.
	if err := os.WriteFile(cand, append([]byte("SQLite format 3\x00"), make([]byte, 64)...), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := &DeploymentGeneration{
		GenerationID:    "gen-" + opID,
		JobID:           opID,
		AppID:           "app-" + opID,
		DBID:            "db-" + opID,
		CandidateDBPath: cand,
		DBPath:          cand,
		Phase:           "candidate_ready",
	}
	if err := ctl.CreateDeploymentGeneration(gen); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ctl.CreateOrGetJob(&UpdateJobRecord{
		ID: opID, IdempotencyKey: opID, Kind: "apply",
		TargetVersion: "0.2.31", TargetCommit: "target-commit-aaaa",
		CandidateDBPath: cand, Phase: jobPhaseCandidateReady,
		OwnerIdentity: "owner-" + opID, OwnerPID: os.Getpid(), LeaseEpoch: 7,
	}); err != nil {
		t.Fatal(err)
	}
	id := &ReleaseIdentity{
		KeyID: "k1", Version: "0.2.31", GitCommit: "target-commit-aaaa",
		ReleaseSeq: seq, ZIPURL: "https://example.test/a.zip",
		ZIPSHA256: strings.Repeat("a", 64), ManifestSHA256: strings.Repeat("b", 64),
		ZIPSize: 1234, EnvelopeBytes: []byte(`{"version":"0.2.31"}`),
		Signature: make([]byte, 64),
	}
	if _, err := ctl.BindJobReleaseIdentity(opID, id); err != nil {
		t.Fatal(err)
	}
	oldVer, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.31"
	BuildCommit = "target-commit-aaaa"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVer, oldCommit })
	t.Setenv("LEE_SANDBOX_CANDIDATE", "1")
	t.Setenv("LEE_SANDBOX_STATE_DB", cand)
	return s, ctl, cand
}

func a01CommitErr(t *testing.T, err error, wantCode, wantPhase string) *CommitPhaseError {
	t.Helper()
	var ce *CommitPhaseError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *CommitPhaseError code=%s phase=%s, got %T: %v", wantCode, wantPhase, err, err)
	}
	if ce.Code != wantCode {
		t.Fatalf("code mismatch: got %q want %q (err=%v)", ce.Code, wantCode, err)
	}
	if ce.Phase != wantPhase {
		t.Fatalf("phase mismatch: got %q want %q", ce.Phase, wantPhase)
	}
	return ce
}

func TestA01ControlledCommitSuccessAndIdempotentReplay(t *testing.T) {
	s, ctl, _ := a01Setup(t, "op-success", 5)

	receipt, err := s.CommitCandidateFromReady(CommitRequest{OperationID: "op-success"})
	if err != nil {
		t.Fatalf("controlled commit: %v", err)
	}
	if receipt.Status != commitDecisionStatusCommitted || !receipt.PointerMaterialized {
		t.Fatalf("bad receipt: %+v", receipt)
	}
	if receipt.AcceptedSeq != 5 {
		t.Fatalf("accepted seq = %d, want 5", receipt.AcceptedSeq)
	}
	if receipt.GenerationID != "gen-op-success" {
		t.Fatalf("generation = %q", receipt.GenerationID)
	}

	decision, err := ctl.GetCommitDecision("op-success")
	if err != nil || decision == nil {
		t.Fatalf("decision missing: %v", err)
	}
	if decision.Status != commitDecisionStatusCommitted {
		t.Fatalf("decision status = %q", decision.Status)
	}
	job, err := ctl.GetJob("op-success")
	if err != nil {
		t.Fatal(err)
	}
	if job.Phase != jobPhaseCommitted {
		t.Fatalf("job phase = %q want committed", job.Phase)
	}
	if job.Revision < 2 {
		t.Fatalf("job revision should advance via CAS, got %d", job.Revision)
	}
	active, err := ctl.GetActiveDeployment()
	if err != nil || active == nil || active.GenerationID != "gen-op-success" {
		t.Fatalf("active deployment wrong: %+v err=%v", active, err)
	}
	seq, err := ctl.AcceptedReleaseSeq(BuildChannel)
	if err != nil || seq != 5 {
		t.Fatalf("accepted seq persisted = %d err=%v", seq, err)
	}
	ptrRaw, err := os.ReadFile(s.Paths.ActiveDBPointer())
	if err != nil {
		t.Fatalf("pointer not materialized: %v", err)
	}
	if !strings.Contains(string(ptrRaw), "gen-op-success") {
		t.Fatalf("pointer content does not bind generation: %s", ptrRaw)
	}

	// Idempotent replay must not re-run job/active/seq CAS.
	revBefore := job.Revision
	activeBefore := active.Revision
	receipt2, err := s.CommitCandidateFromReady(CommitRequest{OperationID: "op-success"})
	if err != nil {
		t.Fatalf("idempotent replay: %v", err)
	}
	if !receipt2.IdempotentReplay {
		t.Fatal("expected idempotent replay receipt")
	}
	job2, _ := ctl.GetJob("op-success")
	active2, _ := ctl.GetActiveDeployment()
	if job2.Revision != revBefore || active2.Revision != activeBefore {
		t.Fatalf("replay advanced CAS: job %d->%d active %d->%d",
			revBefore, job2.Revision, activeBefore, active2.Revision)
	}
}

func TestA01CommitFailsBeforeDecisionLeavesJobReady(t *testing.T) {
	cases := []struct {
		name         string
		faults       *commitFaultInjector
		wantCode     string
		wantPhase    string
		wantDecision bool
	}{
		{"decision insert", &commitFaultInjector{decisionInsert: errors.New("disk full")},
			"decision_insert", commitPhaseDecisionTx, false},
		{"job cas", &commitFaultInjector{jobCAS: errors.New("cas conflict")},
			"job_cas", commitPhaseJobCAS, false},
		{"active cas", &commitFaultInjector{activeCAS: errors.New("active conflict")},
			"active_cas", commitPhaseDeploymentCAS, false},
		{"seq cas", &commitFaultInjector{seqCAS: errors.New("seq conflict")},
			"seq_cas", commitPhaseSeqCAS, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, ctl, _ := a01Setup(t, "op-fault-"+strings.ReplaceAll(tc.name, " ", ""), 3)
			s.SetCommitFaults(tc.faults)
			_, err := s.CommitCandidateFromReady(CommitRequest{OperationID: "op-fault-" + strings.ReplaceAll(tc.name, " ", "")})
			a01CommitErr(t, err, tc.wantCode, tc.wantPhase)
			decision, _ := ctl.GetCommitDecision("op-fault-" + strings.ReplaceAll(tc.name, " ", ""))
			if tc.wantDecision && decision == nil {
				t.Fatal("expected durable decision")
			}
			if !tc.wantDecision && decision != nil {
				t.Fatalf("tx must roll back decision, got %+v", decision)
			}
			job, _ := ctl.GetJob("op-fault-" + strings.ReplaceAll(tc.name, " ", ""))
			if job.Phase != jobPhaseCandidateReady {
				t.Fatalf("job must remain candidate_ready after rolled-back tx, got %q", job.Phase)
			}
		})
	}
}

func TestA01PointerFailureIsDurableAndRecoveredOnStartup(t *testing.T) {
	s, ctl, _ := a01Setup(t, "op-ptr", 4)
	s.SetCommitFaults(&commitFaultInjector{pointerWrite: errors.New("pointer disk error")})
	_, err := s.CommitCandidateFromReady(CommitRequest{OperationID: "op-ptr"})
	var ce *CommitPhaseError
	if !errors.As(err, &ce) || ce.Code != "pointer_write_failed" {
		t.Fatalf("expected pointer_write_failed, got %v", err)
	}
	if !errors.Is(err, ErrCommitPointerPending) {
		t.Fatalf("pointer failure must wrap ErrCommitPointerPending, got %v", err)
	}
	decision, _ := ctl.GetCommitDecision("op-ptr")
	if decision == nil || decision.Status != commitDecisionStatusPointerPending {
		t.Fatalf("decision must stay durable pointer_pending, got %+v", decision)
	}
	if _, statErr := os.Stat(s.Paths.ActiveDBPointer()); !os.IsNotExist(statErr) {
		t.Fatalf("failed pointer write must not leave a valid pointer, stat=%v", statErr)
	}

	// Clear the fault and simulate startup reconciliation: pointer materialized.
	s.SetCommitFaults(nil)
	s.reconcileCommitDecisions()
	decision2, _ := ctl.GetCommitDecision("op-ptr")
	if decision2 == nil || decision2.Status != commitDecisionStatusCommitted {
		t.Fatalf("startup repair must commit pointer decision, got %+v", decision2)
	}
	if _, err := os.ReadFile(s.Paths.ActiveDBPointer()); err != nil {
		t.Fatalf("pointer not repaired: %v", err)
	}
}

func TestA01PointerReadbackFailureIsPending(t *testing.T) {
	s, ctl, _ := a01Setup(t, "op-readback", 4)
	s.SetCommitFaults(&commitFaultInjector{pointerReadback: errors.New("readback mismatch")})
	_, err := s.CommitCandidateFromReady(CommitRequest{OperationID: "op-readback"})
	a01CommitErr(t, err, "pointer_readback_failed", commitPhasePointerRead)
	decision, _ := ctl.GetCommitDecision("op-readback")
	if decision == nil || decision.Status != commitDecisionStatusPointerPending {
		t.Fatalf("expected pointer_pending durable decision, got %+v", decision)
	}
}

func TestA01CommitFenceMismatches(t *testing.T) {
	// Explicit wrong fences are preserved by FromReady (only empty fields are
	// filled) and must be rejected before the transaction mutates state.
	cases := []struct {
		name      string
		mutate    func(req *CommitRequest)
		wantCode  string
		wantPhase string
	}{
		{"owner", func(r *CommitRequest) { r.OwnerIdentity = "intruder" }, "owner_mismatch", commitPhaseOwnership},
		{"epoch", func(r *CommitRequest) { r.LeaseEpoch = 999 }, "epoch_mismatch", commitPhaseOwnership},
		{"revision", func(r *CommitRequest) { r.JobRevision = 999 }, "revision_mismatch", commitPhaseJobCAS},
		{"identity", func(r *CommitRequest) { r.ReleaseIdentityHash = "deadbeef" }, "release_identity_mismatch", commitPhaseIdentity},
		{"seq", func(r *CommitRequest) { r.ExpectedReleaseSeq = 99 }, "release_seq_mismatch", commitPhaseIdentity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := a01Setup(t, "op-fence-"+tc.name, 2)
			req := CommitRequest{OperationID: "op-fence-" + tc.name}
			tc.mutate(&req)
			_, err := s.CommitCandidateFromReady(req)
			a01CommitErr(t, err, tc.wantCode, tc.wantPhase)
		})
	}
}

func TestA01ReadyEvaluationIsReadOnly(t *testing.T) {
	s, ctl, _ := a01Setup(t, "op-ready", 1)

	// Healthy candidate, no decision: required but no durable mutation.
	did, phase, committed, required := s.evaluateReadyCommit("op-ready", true)
	if !required || committed {
		t.Fatalf("fresh healthy candidate must require commit: did=%q phase=%q committed=%v required=%v", did, phase, committed, required)
	}
	if decision, _ := ctl.GetCommitDecision("op-ready"); decision != nil {
		t.Fatal("ready evaluation must not insert a commit decision")
	}
	job, _ := ctl.GetJob("op-ready")
	if job.Phase != jobPhaseCandidateReady {
		t.Fatalf("ready must not advance job phase, got %q", job.Phase)
	}

	// An unhealthy ready self-check is not presented as committable.
	if _, _, _, unhealthyRequired := s.evaluateReadyCommit("op-ready", false); unhealthyRequired {
		t.Fatal("unhealthy ready must not require commit")
	}

	// After a real commit the ready response reports committed and no longer
	// requires an explicit call.
	if _, err := s.CommitCandidateFromReady(CommitRequest{OperationID: "op-ready"}); err != nil {
		t.Fatal(err)
	}
	_, _, committed, required = s.evaluateReadyCommit("op-ready", true)
	if !committed || required {
		t.Fatalf("committed decision should clear required flag: committed=%v required=%v", committed, required)
	}
}
