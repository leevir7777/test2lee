package sbx

import (
	"context"
	"sync"
	"time"
)

// Only the first appearance of an OS prompt during a verified, windowless
// launch can lengthen the wait. This is never evidence of client readiness.
type armLaunchWait struct {
	eligible bool
	extended bool
}

func (w *armLaunchWait) extend(pending bool, window int, accepted int64) bool {
	if !w.eligible || w.extended || !pending || window&1 != 0 || accepted != 0 {
		return false
	}
	w.extended = true
	return true
}

// Apple Silicon only. Keep these session checks independent of AppKit so
// disappearing windows and asynchronous exits can be tested deterministically.
func (s *Service) restoreArmSession(id string, ev desktopRouteEvidence, owns func(*DesktopSession) bool, activate func(int) bool) bool {
	var original *DesktopSession
	current := func() bool {
		s.desktopMu.Lock()
		defer s.desktopMu.Unlock()
		sess := s.desktops[id]
		if sess == nil || sess.SandboxID != id || original != nil && original != sess ||
			!sess.relaySampleCurrent(ev.MainPID, ev.MainStarted) || !owns(sess) {
			return false
		}
		original = sess
		return true
	}
	// Do not hold desktopMu while AppKit activates or waits for a window.
	// A close, cancellation or replacement during that wait invalidates it.
	return current() && activate(ev.MainPID) && current()
}

// AppKit activation is asynchronous. A successful request alone does not
// mean this particular instance has regained an on-screen foreground window.
func confirmMacDesktopRestore(birth func() int64, request func(int) int, sleep func(time.Duration)) int {
	started := birth()
	if started <= 0 || request(1) != 1 {
		return 0
	}
	// An unhide and a switch between two instances may span separate
	// animations. Request activation once, then only observe for 3.2 s.
	for attempt := 0; attempt <= 18; attempt++ {
		if attempt > 0 {
			if attempt <= 4 {
				sleep(100 * time.Millisecond)
			} else {
				sleep(200 * time.Millisecond)
			}
		}
		if birth() != started {
			return 0
		}
		if request(0) == 1 && birth() == started {
			return 1
		}
	}
	return 0
}

// Route withdrawal, startup failure and an explicit close can happen at
// once. Share only the in-flight request for this exact session. A future
// retry must ask separately for any permission to force quit.
type armDesktopClose struct {
	done chan struct{}
	err  error
}

var armDesktopClosing sync.Map // *DesktopSession -> *armDesktopClose

// Caller holds desktopMu when beginning and finishing the operation.
func beginArmDesktopClose(sess *DesktopSession) (*armDesktopClose, bool) {
	v, joining := armDesktopClosing.LoadOrStore(sess, &armDesktopClose{done: make(chan struct{})})
	return v.(*armDesktopClose), !joining
}

func (op *armDesktopClose) wait(ctx context.Context) error {
	select {
	case <-op.done:
		return op.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (op *armDesktopClose) finish(sess *DesktopSession, previous string, result error) {
	if sess.State == DesktopStateStopping {
		if previous == DesktopStateRunning && sess.relay != nil && sess.relay.ctx != nil && sess.relay.ctx.Err() == nil {
			sess.State = DesktopStateRunning
		} else if result != nil {
			// A still-live process without a route remains owned and closable.
			// Never turn an interrupted startup into a successful launch.
			sess.LastError = result.Error()
		}
	} else if sess.State == DesktopStateStopped {
		sess.LastError = ""
	}
	op.err = result
	armDesktopClosing.CompareAndDelete(sess, op)
	close(op.done)
}
