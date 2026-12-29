package sbx

import "errors"

// UpdateJobStatus is the read-only polling projection for an update job:
// durable phase, per-phase checkpoints and the append-only event timeline.
type UpdateJobStatus struct {
	Job      *UpdateJobRecord  `json:"job"`
	Steps    []*UpdateJobStep  `json:"steps"`
	Events   []*UpdateJobEvent `json:"events"`
	Terminal bool              `json:"terminal"`
}

func isTerminalUpdatePhase(phase string) bool {
	switch phase {
	case jobPhaseCommitted, jobPhaseRecovered, jobPhaseFailed, jobPhaseDegraded:
		return true
	}
	return false
}

// A verified download is complete. Applying it creates a different job.
func terminalUpdateJob(j *UpdateJobRecord) bool {
	return j != nil && (isTerminalUpdatePhase(j.Phase) || (j.Kind == "download" && j.Phase == jobPhaseVerified))
}

// UpdateJobStatus loads one update operation/job for the frontend poller.
func (s *Service) UpdateJobStatus(jobID string) (*UpdateJobStatus, error) {
	if jobID == "" {
		return nil, ErrInvalid
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		return nil, err
	}
	job, err := ctl.GetJob(jobID)
	if errors.Is(err, ErrUpdateJobNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if job == nil {
		return nil, ErrNotFound
	}
	if job.Kind == "rollback" && !terminalUpdateJob(job) {
		if op, e := s.loadUpdateOp(job.ID); e == nil && op != nil && (op.Committed || op.Phase == "failed") {
			if e = s.finishRollbackJob(op); e != nil {
				return nil, e
			}
			job, err = ctl.GetJob(job.ID)
			if err != nil {
				return nil, err
			}
		}
	}
	steps, _ := ctl.ListSteps(jobID)
	events, _ := ctl.ListEvents(jobID)
	return &UpdateJobStatus{
		Job:      job,
		Steps:    steps,
		Events:   events,
		Terminal: terminalUpdateJob(job),
	}, nil
}

// ListUpdateJobs returns recent update jobs; activeOnly filters to
// non-terminal phases so the UI can resume polling after a restart.
func (s *Service) ListUpdateJobs(activeOnly bool, limit int) ([]*UpdateJobRecord, error) {
	ctl, err := s.UpdateControl()
	if err != nil {
		return nil, err
	}
	jobs, err := ctl.ListJobs("", limit)
	if err != nil {
		return nil, err
	}
	for i, j := range jobs {
		if j.Kind == "rollback" && !terminalUpdateJob(j) {
			if st, e := s.UpdateJobStatus(j.ID); e == nil {
				jobs[i] = st.Job
			}
		}
	}
	if !activeOnly {
		return jobs, nil
	}
	out := make([]*UpdateJobRecord, 0, len(jobs))
	for _, j := range jobs {
		if !terminalUpdateJob(j) {
			out = append(out, j)
		}
	}
	return out, nil
}
