package sbx

import (
	"errors"
	"testing"
)

func TestObservedStatusTransitionsR9(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("observed")
	sb.Status = StatusRunning
	r34must(t, s.Store.CreateSandbox(sb))
	var calls int
	var states []int
	s.runtime = &Runtime{Paths: s.Paths, runningFn: func(name string) (bool, error) {
		if name != sb.DistroName() || calls >= len(states) {
			t.Fatal("unexpected observation")
		}
		v := states[calls]
		calls++
		if v < 0 {
			return false, errors.New("WSL inquiry failed")
		}
		return v == 1, nil
	}}
	check := func(expected, stored Status, observations ...int) {
		t.Helper()
		calls = 0
		states = observations
		all, e := s.List()
		r34must(t, e)
		row, e := s.Store.GetSandbox(sb.ID)
		r34must(t, e)
		if len(all) != 1 || all[0].Status != expected || row.Status != stored || calls != len(states) {
			t.Fatalf("reported=%v saved=%v calls=%d", all[0].Status, row.Status, calls)
		}
	}
	check(StatusUnknown, StatusRunning, -1)
	check(StatusUnknown, StatusRunning, 0, -1)
	check(StatusUnknown, StatusRunning, 0, 1)
	check(StatusRunning, StatusRunning, 1)
	unlock, e := s.acquireSandboxOpLock(sb.ID, "start", "busy")
	r34must(t, e)
	check(StatusRunning, StatusRunning, 0)
	r34must(t, unlock())
	check(StatusStopped, StatusStopped, 0, 0)
	check(StatusStopped, StatusStopped)
}
func TestStaleStatusCannotOverwriteNewSettingsR9(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("old")
	sb.Status = StatusRunning
	r34must(t, s.Store.CreateSandbox(sb))
	old := *sb
	sb.Name = "new"
	r34must(t, s.Store.SaveSandbox(sb))
	old.UpdatedAt = "older"
	s.runtime = &Runtime{Paths: s.Paths, runningFn: func(string) (bool, error) { return false, nil }}
	s.reconcileObservedStatus(&old, false)
	got, e := s.Store.GetSandbox(sb.ID)
	r34must(t, e)
	if old.Status != StatusUnknown || got.Status != StatusRunning || got.Name != "new" {
		t.Fatal("stale observation overwrote new settings")
	}
}
