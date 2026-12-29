package sbx

import "testing"

func TestTaskEventJournalOrderAndSeq(t *testing.T) {
	svc := newFeatureService(t)
	id := "task_journal"
	for i, typ := range []string{"created", "started", "finished"} {
		if err := svc.appendTaskEvent(id, typ, typ, ""); err != nil {
			t.Fatal(err)
		}
		_ = i
	}
	evs, err := svc.TaskEvents(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 {
		t.Fatalf("want 3 events, got %d", len(evs))
	}
	for i, ev := range evs {
		if ev.Seq != i+1 {
			t.Fatalf("seq mismatch at %d: %d", i, ev.Seq)
		}
	}
	if evs[0].Type != "created" || evs[2].Type != "finished" {
		t.Fatalf("order wrong: %+v", evs)
	}
}

func TestReconcileTasksMarksInterruptedAndPreservesOutput(t *testing.T) {
	svc := newFeatureService(t)
	tasks := []AITask{
		{ID: "run1", SandboxID: "sbx_test0001", Status: "running", Output: "last output line", OutputBytes: 16, StartedAt: "2026-12-25T00:00:00Z", CreatedAt: "2026-12-25T00:00:00Z"},
		{ID: "done1", SandboxID: "sbx_test0001", Status: "done", Output: "ok", StartedAt: "2026-12-25T00:00:00Z"},
	}
	if err := svc.saveTasksLocked(tasks); err != nil {
		t.Fatal(err)
	}
	if n := svc.ReconcileTasks(); n != 1 {
		t.Fatalf("reconciled %d, want 1", n)
	}
	got := svc.ListTasks("", false)
	byID := map[string]AITask{}
	for _, x := range got {
		byID[x.ID] = x
	}
	if byID["run1"].Status != "interrupted" {
		t.Fatalf("running task should become interrupted, got %q", byID["run1"].Status)
	}
	if byID["run1"].Output != "last output line" {
		t.Fatalf("output must be preserved, got %q", byID["run1"].Output)
	}
	if byID["done1"].Status != "done" {
		t.Fatalf("finished task must not change, got %q", byID["done1"].Status)
	}
	evs, _ := svc.TaskEvents("run1")
	if len(evs) == 0 || evs[len(evs)-1].Type != "interrupted" {
		t.Fatalf("interrupt event missing: %+v", evs)
	}
	// Second reconcile is idempotent (no longer running).
	if n := svc.ReconcileTasks(); n != 0 {
		t.Fatalf("second reconcile should be 0, got %d", n)
	}
}

func TestCancelOutcomeClassification(t *testing.T) {
	cases := map[string]string{
		"NO_PID":                "no_pid",
		"IDENTITY_MISMATCH:123": "mismatch",
		"ALIVE:456":             "alive",
		"KILLED:456":            "killed",
		"GONE":                  "killed",
		"some unexpected error": "unknown",
	}
	for in, want := range cases {
		if got := cancelOutcome(in); got != want {
			t.Fatalf("cancelOutcome(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCancelWithoutIdentityTokenRefusesBarePID(t *testing.T) {
	svc := newFeatureService(t)
	newFeatureSandbox(t, svc, "egr_1")
	task := AITask{
		ID: "task_old", SandboxID: "sbx_test0001", Status: "running",
		StartedAt: "2026-12-25T00:00:00Z", CreatedAt: "2026-12-25T00:00:00Z",
		// CancelToken intentionally empty (old persisted task).
	}
	if err := svc.saveTasksLocked([]AITask{task}); err != nil {
		t.Fatal(err)
	}
	err := svc.CancelTask(t.Context(), "task_old")
	if err == nil {
		t.Fatal("expected refusal when identity token is missing")
	}
	if got := svc.ListTasks("", false); len(got) != 1 || got[0].Status != "running" {
		t.Fatalf("task must remain running after refused cancel: %+v", got)
	}
}
