package sbx

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// bindCandidate runs before OpenStore. Freeze fences at launch, never at POST time.
func (s *Service) bindCandidate(op string) error {
	if op == "" || filepath.Base(op) != op || strings.ContainsAny(op, "/\\:") {
		return errors.New("invalid candidate operation")
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return err
	}
	job, err := ctl.GetJob(op)
	if err != nil || job == nil || (job.Phase != jobPhaseSnapshotVerified && job.Phase != jobPhaseCandidateReady) {
		return errors.New("candidate job is not ready")
	}
	// Older clients reused their download job ID without updating its kind.
	source := normalizeVersion(job.SourceVersion)
	legacyKind := job.Kind == "download" && (source == "0.2.30" || source == "0.2.31" || source == "0.2.32") && job.CandidateDBPath != ""
	if job.Kind != "apply" && !legacyKind {
		return errors.New("unexpected candidate job type")
	}
	// Some released scripts rendered "apply" but only requested a receipt
	// for "update". Do not advertise ready to a sender that will skip POST.
	if (source == "0.2.31" || source == "0.2.32") && job.ScriptPath != "" {
		script, readErr := os.ReadFile(job.ScriptPath)
		if readErr != nil || !strings.Contains(string(script), "$kind = 'update'") || !strings.Contains(string(script), "Invoke-ExplicitCommit") {
			return errors.New("当前更新脚本不支持显式提交，请先通过安装包升级更新器")
		}
	}
	if err = checkCandidateLease(job); err != nil {
		return err
	}
	raw, err := os.ReadFile(s.updateLockPath())
	if err != nil {
		return err
	}
	lock, err := parseUpdateLockFile(raw)
	if err != nil || lock.OperationID != op || lock.OwnerIdentity != job.OwnerIdentity || lock.Epoch != job.LeaseEpoch {
		return errors.New("candidate handoff ownership mismatch")
	}
	gen, err := ctl.GetGeneration("gen-" + op)
	if err != nil || gen == nil || gen.JobID != op || gen.Phase != "candidate_ready" {
		return errors.New("candidate generation not prepared")
	}
	expected := filepath.Join(s.Paths.Roaming, dbGenerationsDir, gen.GenerationID, candidateDBSubdir, "state.db")
	if !sameFilePath(gen.CandidateDBPath, expected) || !sameFilePath(dbEnvOverride(), expected) {
		return errors.New("candidate path is not the prepared database")
	}
	if err = authorizeCandidateCommit(s, op, gen); err != nil {
		return err
	}
	if !isInjectedBuildCommit(BuildCommit) || job.TargetCommit == "" || !strings.EqualFold(job.TargetCommit, BuildCommit) || job.TargetVersion == "" {
		return errors.New("candidate build identity mismatch")
	}
	bound, err := ctl.GetJobReleaseIdentity(op)
	// 0.2.30 predates per-job identities. Reverify its signed envelope and
	// match every signed artifact against the job before binding it once.
	if err == nil && bound == nil && source == "0.2.30" {
		id, e := s.LoadReleaseIdentity()
		if e != nil || id == nil || id.Version != job.TargetVersion || id.GitCommit != job.TargetCommit || id.KeyID != job.KeyID || id.ReleaseSeq != job.ReleaseSeq || id.ZIPSHA256 != job.ZIPSHA256 || id.ZIPSize != job.ZIPSize || id.ManifestSHA256 != job.ManifestSHA256 {
			return errors.New("legacy job has no matching verified identity")
		}
		bound, err = ctl.BindJobReleaseIdentity(op, id)
	}
	if err != nil || bound == nil || bound.IdentityHash == "" || !sameVersionNormalized(bound.Version, BuildVersion) || !strings.EqualFold(bound.GitCommit, BuildCommit) || bound.ReleaseSeq <= 0 || bound.ReleaseSeq != job.ReleaseSeq {
		return errors.New("candidate release identity mismatch")
	}
	if err = verifyDBFileIdentity(expected); err != nil {
		return err
	}
	if gen.DBSHA256 != "" {
		sum, size, e := hashFile(expected)
		if e != nil || size != gen.DBSize || !strings.EqualFold(sum, gen.DBSHA256) {
			return errors.New("candidate snapshot changed before launch")
		}
	}
	active, err := ctl.GetActiveDeployment()
	if err != nil {
		return err
	}
	var rev int64
	if active != nil {
		rev = active.Revision
	}
	s.candidateBinding = &CommitRequest{OperationID: op, TargetGenerationID: gen.GenerationID, ExpectedAppID: gen.AppID, ExpectedDBID: gen.DBID, ExpectedVersion: job.TargetVersion, ExpectedCommit: job.TargetCommit, ReleaseIdentityHash: bound.IdentityHash, ExpectedReleaseSeq: bound.ReleaseSeq, OwnerIdentity: job.OwnerIdentity, LeaseEpoch: job.LeaseEpoch, JobRevision: job.Revision, ExpectedActiveRev: rev}
	switch normalizeVersion(job.SourceVersion) {
	case "0.2.31", "0.2.32":
		s.candidateLegacyHTTP = true
	}
	return nil
}

func checkCandidateLease(j *UpdateJobRecord) error {
	until, e := time.Parse(time.RFC3339Nano, j.LeaseUntil)
	if j.OwnerIdentity == "" || j.LeaseEpoch < 1 || e != nil || !time.Now().Before(until) {
		return fmt.Errorf("candidate lease unavailable or expired")
	}
	return nil
}

// Only 0.2.31/32 used the ready credential for POST. The source version
// comes from the durable job. New updaters pass a separate process secret.
func (s *Server) SetCandidateCommitToken(token string) {
	svc, ok := s.backend.(*Service)
	if !ok || svc == nil || svc.candidateBinding == nil {
		return
	}
	s.commitToken = token
	if token == "" && svc.candidateLegacyHTTP {
		s.commitToken = s.readyToken
	}
}

func (s *Server) commitAuthorized(r *http.Request) bool {
	got := s.requestToken(r)
	return r.Method == http.MethodPost && r.Header.Get("Origin") == "" && got != "" && got != s.token && s.commitToken != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.commitToken)) == 1
}
