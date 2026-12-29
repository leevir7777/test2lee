package sbx

import (
	"context"
	"sync"
	"time"
)

type mountMonitor struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	closed bool
}

// The workbench owns one cancellable loop. A distribution with no mappings
// incurs no WSL call. Never use a probe as a way to start a stopped guest.
func (s *Service) StartMountMonitor(parent context.Context) {
	if s == nil || s.launchDisabled || s.Store == nil || s.runtime == nil {
		return
	}
	m := &s.mountMonitor
	m.mu.Lock()
	if m.closed || m.done != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	m.cancel, m.done = cancel, done
	m.mu.Unlock()
	defer close(done)
	defer cancel()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		s.mountMonitorTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Service) stopMountMonitor() {
	m := &s.mountMonitor
	m.mu.Lock()
	m.closed = true
	cancel, done := m.cancel, m.done
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (s *Service) mountMonitorTick(ctx context.Context) {
	rows, err := s.Store.ListSandboxes()
	if err != nil {
		return
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return
		}
		if row.Status != StatusRunning || len(s.loadMounts(row.ID)) == 0 {
			continue
		}
		s.checkRunningMounts(ctx, row.ID)
	}
}

func (s *Service) checkRunningMounts(ctx context.Context, id string) {
	// Serialize the observation and repair with Stop, Delete and edits. Re-read
	// desired state after locking, so an old scan cannot restore a deleted row.
	unlock, err := s.acquireSandboxOpLock(id, "monitor-mounts", "")
	if err != nil {
		return
	}
	defer unlock()
	sb, err := s.Store.GetSandbox(id)
	if err != nil || sb.Status != StatusRunning {
		return
	}
	mounts := s.loadMounts(id)
	if usesLima && checkLimaMountSet(mounts) != nil {
		return
	}
	for i := range mounts {
		if up, err := s.runtime.preflightRunning(ctx, sb); err != nil || !up || ctx.Err() != nil {
			return
		}
		s.applyMountsContext(ctx, sb, mounts[i:i+1])
	}
}
