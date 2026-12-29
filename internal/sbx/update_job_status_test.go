package sbx

import "testing"

func TestUpdateJobStatusProjection(t *testing.T) {
	s := newFeatureService(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	j := &UpdateJobRecord{Kind: "update", Phase: jobPhaseDownloading, TargetVersion: "0.2.31"}
	created, _, err := ctl.CreateOrGetJob(j)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.RecordStep(created.ID, jobPhaseDownloading, `{"url":"x"}`, `{"ok":true}`, "done"); err != nil {
		t.Fatal(err)
	}
	if err := ctl.AppendEvent(created.ID, "info", "开始下载"); err != nil {
		t.Fatal(err)
	}
	st, err := s.UpdateJobStatus(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.Job == nil || st.Job.ID != created.ID || st.Terminal {
		t.Fatalf("active job projection wrong: %+v", st)
	}
	if len(st.Steps) != 1 || st.Steps[0].Phase != jobPhaseDownloading {
		t.Fatalf("steps mismatch: %+v", st.Steps)
	}
	if len(st.Events) != 1 || st.Events[0].Message != "开始下载" {
		t.Fatalf("events mismatch: %+v", st.Events)
	}
	active, err := s.ListUpdateJobs(true, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range active {
		if x.ID == created.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("active job should appear in active list")
	}
}

func TestUpdateJobStatusErrors(t *testing.T) {
	s := newFeatureService(t)
	if _, err := s.UpdateJobStatus(""); err != ErrInvalid {
		t.Fatalf("empty id should be ErrInvalid, got %v", err)
	}
	if _, err := s.UpdateJobStatus("does-not-exist"); err != ErrNotFound {
		t.Fatalf("missing job should be ErrNotFound, got %v", err)
	}
	if !isTerminalUpdatePhase(jobPhaseCommitted) || isTerminalUpdatePhase(jobPhaseDownloading) {
		t.Fatal("terminal phase classification wrong")
	}
}
