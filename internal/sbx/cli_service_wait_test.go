package sbx

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCLIServiceWaitAuthorizedOnly(t *testing.T) {
	unexpected := func() *cliCheck { t.Fatal("started a launch-time check"); return nil }
	quiet := func() { t.Fatal("reported waiting for a finished or absent check") }
	for _, state := range []string{"absent", "unavailable", "stale", "other", ""} {
		if err := cliWaitForService(t.Context(), cliServiceStatus{Supported: true, State: state}, unexpected, quiet); err != nil {
			t.Fatal(state, err)
		}
	}
	ready := cliServiceStatus{Supported: true, State: "ready"}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if err := cliWaitForService(ctx, ready, unexpected, quiet); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled before scheduling", err)
	}
	c := &cliCheck{done: make(chan struct{})}
	close(c.done)
	for _, check := range []*cliCheck{nil, c} {
		calls := 0
		err := cliWaitForService(t.Context(), ready, func() *cliCheck { calls++; return check }, quiet)
		if err != nil || calls != 1 {
			t.Fatal("invalid schedule count", calls, err)
		}
	}
}

func TestCLIServiceWaitLifecycleLock(t *testing.T) {
	// A real operation lock in a temporary sandbox. No WSL, service,
	// network or firewall calls are made.
	s, sb, _ := restartFixture52(t, StatusRunning)
	c := &cliCheck{done: make(chan struct{})}
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	start := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		defer close(c.done)
		select {
		case <-ctx.Done():
			finished <- ctx.Err()
			return
		case <-start:
		}
		release, err := s.acquireSandboxOpLock(sb.ID, "cli-firewall", "")
		if err == nil {
			err = release()
		}
		finished <- err
	}()
	ready := cliServiceStatus{Supported: true, State: "ready"}
	err := cliWaitForService(ctx, ready, func() *cliCheck { return c }, func() { close(start) })
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.done:
		restartMust52(t, <-finished)
	default:
		t.Fatal("launch raced the repair")
	}
	release, err := s.acquireSandboxOpLock(sb.ID, "open-claude-code", "")
	restartMust52(t, err)
	defer release()
	held := context.WithValue(ctx, cliLaunchLockHeld{}, true)
	if joined, err := cliWaitJoin(held, c); err != nil || !joined {
		t.Fatal("completed check could not be revalidated", err)
	}
	key, err := s.cliKey(ctx, sb)
	restartMust52(t, err)
	pin := &claudeGuestPin{process: trafficInstance{PID: 17, StartedMS: 55}}
	refresh := &cliCheck{key: key, done: make(chan struct{})}
	refresh.route.Proxy.Process = pin.process
	s.cliChecks.Store(sb.ID, refresh)
	defer s.cliChecks.Delete(sb.ID)
	if _, joined := s.joinCLI(held, sb, pin); joined || held.Err() != nil {
		t.Fatal("waited for a replacement check with the lock held", held.Err())
	}
}

func TestCLIServiceWaitCancellation(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	c := &cliCheck{done: make(chan struct{}), cancel: func() { t.Fatal("cancelled shared startup check") }}
	err := cliWaitForService(ctx, cliServiceStatus{Supported: true, State: "ready"}, func() *cliCheck { return c }, stop)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("launch cancellation lost", err)
	}
	select {
	case <-c.done:
		t.Fatal("waiter closed the shared check")
	default:
	}
}
