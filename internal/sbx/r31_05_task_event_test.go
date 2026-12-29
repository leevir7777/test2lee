package sbx

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestR3105TaskEventWriteFailureMarksProjection(t *testing.T) {
	svc := newFeatureService(t)
	// task-events is a file, so MkdirAll fails and every appendTaskEvent fails.
	if err := os.WriteFile(svc.taskEventsDir(), []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	task := AITask{ID: "task-event-fail", SandboxID: "sbx_test0001", Status: "running"}
	if err := svc.updateTask(task); err != nil {
		t.Fatal(err)
	}

	recorded := svc.recordTaskEvent(&task, "started", "running", "should not be durable")
	if recorded == nil {
		t.Fatal("recordTaskEvent should return the journal error")
	}
	if !task.EventsIncomplete || task.EventError == "" {
		t.Fatalf("in-memory task should be marked incomplete: %+v", task)
	}

	stored, err := svc.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.EventsIncomplete || stored.EventError == "" {
		t.Fatalf("persisted task should be marked incomplete: %+v", stored)
	}
}

func TestR3105CancelKillFailureIsRecorded(t *testing.T) {
	svc, sb, _ := taskGuestFixture51(t)

	task := AITask{
		ID:          "task-kill-fail",
		SandboxID:   sb.ID,
		Status:      "running",
		CancelToken: "test-token",
		CreatedAt:   now(),
		StartedAt:   now(),
	}
	if err := svc.updateTask(task); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	close(done)
	svc.registerTaskRuntime(task.ID, &taskRuntime{
		done:   done,
		cancel: cancel,
		killFn: func() error { return errors.New("access denied") },
	})

	if err := svc.CancelTask(ctx, task.ID); err != nil {
		t.Fatalf("cancel after process already exited should not fail: %v", err)
	}
	stored, err := svc.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.KillError == "" {
		t.Fatalf("kill error was not persisted: %+v", stored)
	}
	events, err := svc.TaskEvents(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Type == "kill_failed" && ev.Status == "failed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("kill_failed event missing: %+v", events)
	}
}

func TestR3105GuestCancelFailureRecordsKillError(t *testing.T) {
	svc, sb, _ := taskGuestFixture51(t)
	svc.runtime.guestContextFn = func(context.Context, *Sandbox, string, string) (string, error) {
		return "permission denied", errors.New("exit status 1")
	}
	task := AITask{ID: "task-guest-kill-fail", SandboxID: sb.ID, Status: "running", CancelToken: "token"}
	if err := svc.updateTask(task); err != nil {
		t.Fatal(err)
	}

	err := svc.CancelTask(context.Background(), task.ID)
	if err == nil {
		t.Fatal("expected guest cancel failure")
	}
	stored, getErr := svc.GetTask(task.ID)
	if getErr != nil {
		t.Fatal(getErr)
	}
	if stored.KillError == "" {
		t.Fatalf("guest kill error not persisted: %+v", stored)
	}
}
