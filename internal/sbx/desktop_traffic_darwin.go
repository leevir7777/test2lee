package sbx

import (
	"context"
	"time"
)

func (s *Service) observeDesktopRoute(sb *Sandbox) desktopRouteEvidence {
	return s.watchDesktopRoute(context.Background(), sb, "", 0)
}

// Only count downstream bytes that this exact app's verified peer received
// through the selected tunnel during the observation. An IP checker, an
// idle socket or an earlier launch cannot satisfy a fresh traffic check.
func (s *Service) watchDesktopRoute(ctx context.Context, sb *Sandbox, profile string, span time.Duration) (ev desktopRouteEvidence) {
	return s.watchMacDesktopRoute(ctx, sb, profile, span, nil)
}

// Manual observations start at call time. A launch observation alone can
// include traffic from before the window became visible, on its own relay.
func (s *Service) watchMacDesktopRoute(ctx context.Context, sb *Sandbox, profile string, span time.Duration, initial *desktopRelayBaseline) (ev desktopRouteEvidence) {
	if sb == nil || ctx.Err() != nil {
		ev.Unavailable = true
		return
	}
	s.desktopMu.Lock()
	sess := s.desktops[sb.ID]
	if sess == nil || !desktopStateActive(sess.State) {
		s.desktopMu.Unlock()
		if _, e := s.desktopForExit(ctx, sb); e != nil {
			ev.Unavailable = true
		}
		return
	}
	if sess.State != DesktopStateRunning || sess.launchSettings == nil || sess.relay == nil || !s.desktopProcessOwnsLocked(sess) || profile != "" && sess.Profile != profile {
		s.desktopMu.Unlock()
		ev.Unavailable = true
		return
	}
	ev.Running, ev.MainPID, ev.MainStarted = true, sess.PID, sess.StartedMS
	ev.observedExe = sess.image
	t, launch := sess.relay, sess.launchSettings
	owner := macDesktopIdentity{pid: sess.PID, started: sess.StartedMS, profile: sess.Profile, image: sess.image}
	s.desktopMu.Unlock()
	start, ok := initial.begin(t)
	if !ok || limaARMGuest && t.listener == nil {
		ev.Unavailable = true
		return
	}
	if limaARMGuest {
		owner.endpoint = t.endpoint()
		if !owner.owns() {
			ev.Conflict = true
			return
		}
	}
	ev.Locale = launch.lang
	ev.LocaleState = "unknown"
	ev.WindowState = desktopWindowState(ev.MainPID, ev.MainStarted)
	ev.Processes, ev.Samples = 1, 1
	ev.Kernel = s.kernel(sb)
	p, e := s.Paths.LookupPorts(sb.ID)
	if e != nil || p.BrowserSocks != launch.socks || t.ctx.Err() != nil {
		ev.Conflict = true
		return
	}
	ev.observedPorts = p
	ev.observedRoute = launch.routeKey
	s.applyDesktopStart(sb, p, &ev)
	if ev.Unavailable || ev.Conflict {
		return
	}
	if launch.routeKey == "" || ev.recordedRoute != launch.routeKey || s.confirmDesktopRoute(ctx, sb, p, launch.routeKey) != nil {
		ev.Conflict = true
		return
	}
	if span <= 0 {
		return
	}
	select {
	case <-t.ctx.Done():
		ev.Unavailable = true
		return
	case <-ctx.Done():
		ev.Unavailable = true
		return
	case <-time.After(span):
	}
	s.desktopMu.Lock()
	owned := s.desktops[sb.ID] == sess && sess.State == DesktopStateRunning && sess.relay == t && s.desktopProcessOwnsLocked(sess)
	s.desktopMu.Unlock()
	if !owned || ctx.Err() != nil || t.ctx.Err() != nil || limaARMGuest && !owner.owns() {
		ev.Unavailable = true
		return
	}
	if s.confirmDesktopRoute(ctx, sb, p, launch.routeKey) != nil || t.ctx.Err() != nil {
		ev.Conflict = true
		return
	}
	ev.Samples++
	ev.Expected = int(t.accepted.Load())
	ev.Vendor = int(t.vendor.Load())
	ev.Received = t.observedBytes() - start
	if limaARMGuest {
		ev.Vendor = int(t.applicationStreams.Load())
	}
	if ev.Received < 0 {
		ev.Unavailable = true
		return
	}
	ev.DeltaOnly = true
	if ev.Vendor > 0 && ev.Received > 0 && desktopLaunchCheck(ev, sb) == nil {
		ev.Matches = 1 // lower bound. No HTTP bodies or domain history are stored.
		ev.Verified = true
	}
	return
}
