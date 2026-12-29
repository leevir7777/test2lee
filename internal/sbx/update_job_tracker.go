package sbx

import (
	"errors"
	"fmt"
	"time"
)

// updateJobLeaseTTL is the durable control-job lease duration. The OS mutex is
// the real cross-process switch fence; this TTL only bounds stale job rows.
const updateJobLeaseTTL = 24 * time.Hour

// advanceUpdateJobPhase best-effort advances the durable control job through
// the legal state machine using its current revision/owner/epoch. It is called
// from the real download/apply/snapshot/commit chain. The legacy JSON-op +
// PowerShell handoff remains authoritative for the actual file switch, so a
// control-DB error or an illegal transition is recorded as an event and never
// aborts an in-flight update; the durable row is an audit/fencing record and
// the generation commit gate enforces the hard identity checks.
func (s *Service) advanceUpdateJobPhase(opID, target, errText string) {
	if s == nil || opID == "" || target == "" {
		return
	}
	ctl, err := s.UpdateControl()
	if err != nil || ctl == nil {
		return
	}
	job, err := ctl.GetJob(opID)
	if err != nil || job == nil {
		// No durable job (legacy/unsigned path or control DB unavailable).
		return
	}
	if job.Phase == target {
		return
	}
	if !CanTransition(job.Phase, target) {
		_ = ctl.AppendEvent(opID, "warn",
			fmt.Sprintf("skip illegal job phase transition %s -> %s", job.Phase, target))
		return
	}
	updated, casErr := ctl.CASPhase(opID, job.Revision, job.OwnerIdentity, job.LeaseEpoch, target, errText)
	if casErr != nil {
		_ = ctl.AppendEvent(opID, "warn",
			fmt.Sprintf("CAS phase %s->%s failed: %v", job.Phase, target, casErr))
		return
	}
	if updated != nil {
		_, _ = ctl.RecordStep(opID, target, "", errText, "advanced")
	}
}

// claimUpdateJobLease bumps the fenced lease epoch for the current owner and
// persists the returned owner/epoch back onto the operation. A legacy job with
// no control row returns (nil, epoch, owner, nil) so the unsigned path still
// works. A real claim CAS/control error is returned (A04): the trusted apply
// caller must fail closed rather than proceeding with an un-fenced epoch.
func (s *Service) claimUpdateJobLease(opID, owner string, epoch int64) (*UpdateJobRecord, int64, string, error) {
	if s == nil || opID == "" {
		return nil, epoch, owner, nil
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return nil, epoch, owner, err
	}
	if ctl == nil {
		return nil, epoch, owner, errors.New("update control unavailable")
	}
	leaseUntil := time.Now().UTC().Add(updateJobLeaseTTL).Format(time.RFC3339)
	job, err := ctl.ClaimLease(opID, owner, epoch, leaseUntil)
	if err != nil || job == nil {
		if err == nil {
			err = errors.New("claim lease returned no job")
		}
		_ = ctl.AppendEvent(opID, "error", "claim lease failed (fail-closed): "+err.Error())
		return nil, epoch, owner, err
	}
	return job, job.LeaseEpoch, job.OwnerIdentity, nil
}

// recordUpdateJobStep appends an audit step/intent receipt to the durable job.
func (s *Service) recordUpdateJobStep(opID, phase, intent, result, state string) {
	if s == nil || opID == "" {
		return
	}
	ctl, err := s.UpdateControl()
	if err != nil || ctl == nil {
		return
	}
	_, _ = ctl.RecordStep(opID, phase, intent, result, state)
}

// appendUpdateJobEvent appends a timeline event.
func (s *Service) appendUpdateJobEvent(opID, level, message string) {
	if s == nil || opID == "" {
		return
	}
	ctl, err := s.UpdateControl()
	if err != nil || ctl == nil {
		return
	}
	_ = ctl.AppendEvent(opID, level, message)
}
