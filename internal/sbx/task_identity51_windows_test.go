//go:build windows

package sbx

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A refused operation must never enter a guest or leave the task in the
// cancelling state.
func TestTask51BoundGuest(t *testing.T) {
	s, sb, rows := taskGuestFixture51(t)
	r := s.runtime
	up := true
	var observation error
	r.runningFn = func(string) (bool, error) { return up, observation }
	r.scriptFn = func(*Sandbox, string) (string, error) { t.Fatal("directory checked in wrong guest"); return "", nil }
	r.rootExecFn = func(*Sandbox, string) (string, error) { t.Fatal("cancel signalled wrong guest"); return "", nil }
	p, err := r.registeredPlacement(sb)
	r34must(t, err)
	ctx := t.Context()
	id, err := r.taskGuestIdentity(ctx, sb, "")
	r34must(t, err)
	if id == "" {
		t.Fatal("legacy guest identity not captured")
	}
	r34must(t, r.saveWSLPlacement(sb.ID, p))
	if current, err := r.taskGuestIdentity(ctx, sb, id); err != nil || current != id {
		t.Fatal("binding changed the verified guest identity")
	}
	task := AITask{ID: "task_51", SandboxID: sb.ID, Status: "running", CancelToken: "fixture-only", GuestRuntimeID: id}
	r34must(t, s.updateTask(task))
	if public := task.Public(); public.CancelToken != "" || public.GuestRuntimeID != "" {
		t.Fatal("internal task metadata exposed")
	}
	check := func(name string) {
		t.Helper()
		if _, e := s.StartTask(ctx, sb.ID, StartTaskRequest{Kind: "shell", Command: "pwd", Cwd: "/workspace"}); e == nil {
			t.Fatalf("%s guest accepted", name)
		}
		if e := s.CancelTask(ctx, task.ID); e == nil {
			t.Fatalf("%s guest signalled", name)
		}
		if got, e := s.GetTask(task.ID); e != nil || got.Status != "running" || got.KillError != "" {
			t.Fatal("failed preflight changed task state")
		}
	}
	up = false
	check("stopped")
	up = true
	observation = errors.New("fixture")
	check("unknown")
	observation = nil
	(*rows)[0].RegistrationID = "second"
	check("stale")
	p.RegistrationID = "second"
	r34must(t, r.saveWSLPlacement(sb.ID, p))
	if next, e := r.taskGuestIdentity(ctx, sb, ""); e != nil || next == id {
		t.Fatal("replacement was not distinguished")
	}
	if err := s.CancelTask(ctx, task.ID); err == nil {
		t.Fatal("old task followed replacement registration")
	}
	other := p
	other.DirectoryID = "changed"
	r34must(t, r.saveWSLPlacement(sb.ID, other))
	check("changed directory")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := r.taskGuestIdentity(cancelled, sb, ""); !errors.Is(e, context.Canceled) {
		t.Fatal("ignored preflight cancellation")
	}
}

func TestTask51LaunchResult(t *testing.T) {
	s, sb, _ := taskGuestFixture51(t)
	task := AITask{ID: "task_51launch", SandboxID: sb.ID, Status: "queued", OwnerInstance: "test-worker", CancelToken: "private", GuestRuntimeID: "internal"}
	r34must(t, s.updateTask(task))
	cause := errors.New("private worker detail")
	if !errors.Is(s.failUnclaimedTask(task, cause), cause) {
		t.Fatal("preflight failure lost")
	}
	cur, err := s.GetTask(task.ID)
	r34must(t, err)
	result, err := taskLaunchResult(cur)
	if err == nil || !strings.Contains(err.Error(), task.ID) || strings.Contains(err.Error(), "private") {
		t.Fatal("preflight rejection must report a generic launch failure with task ID")
	}
	if result.Status != "failed" || result.StartedAt != "" || result.CancelToken != "" || result.GuestRuntimeID != "" {
		t.Fatal("incorrect public preflight failure")
	}
	for _, status := range []string{"running", "done", "failed"} {
		cur.StartedAt, cur.Status = now(), status
		got, err := taskLaunchResult(cur)
		if err != nil || got.Status != status || got.CancelToken != "" || got.GuestRuntimeID != "" {
			t.Fatalf("launched task status %q misreported", status)
		}
	}
}

func TestTask51CancelDeadline(t *testing.T) {
	s, sb, _ := taskGuestFixture51(t)
	task := AITask{ID: "task_51deadline", SandboxID: sb.ID, Status: "running", CancelToken: "fixture-only"}
	r34must(t, s.updateTask(task))
	s.runtime.guestContextFn = func(check context.Context, guest *Sandbox, user, script string) (string, error) {
		if _, ok := check.Deadline(); !ok || guest.ID != sb.ID || user != "root" || script == "" {
			t.Fatal("missing guest deadline or unexpected execution target")
		}
		return "", context.DeadlineExceeded
	}
	if err := s.CancelTask(context.Background(), task.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("lost cancellation timeout")
	}
	if got, err := s.GetTask(task.ID); err != nil || got.Status != "running" || got.KillError == "" {
		t.Fatal("timeout must record the failure and undo the cancellation claim")
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "check-released", "")
	r34must(t, err)
	r34must(t, unlock())
}
