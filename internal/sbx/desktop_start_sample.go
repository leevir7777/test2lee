package sbx

import (
	"context"
	"time"
)

// DesktopLaunchSample is evidence from the first seconds of this process.
// It is distinct from the latest exit check and cannot make that check pass.
type DesktopLaunchSample struct {
	CheckedAt string `json:"checked_at"`
	Matches   int    `json:"matches"`
	Bytes     int64  `json:"vendor_bytes"`
	Samples   int    `json:"samples"`
	epoch     string
}

func desktopLaunchProof(sb *Sandbox, pid int, started int64, route string, ev desktopRouteEvidence) *DesktopLaunchSample {
	epoch := desktopSampleEpoch(route, pid, started)
	if epoch == "" || ev.MainPID != pid || ev.MainStarted != started || !ev.Running ||
		ev.observedRoute != route || ev.recordedRoute != route || ev.StartTimezone != sb.Timezone ||
		!ev.Verified || !ev.DeltaOnly || ev.Received <= 0 || ev.Matches <= 0 || ev.Matches > ev.Vendor ||
		ev.Samples <= 0 || ev.NonLocal != 0 || ev.OtherLoopback != 0 || desktopLaunchCheck(ev, sb) != nil {
		return nil
	}
	return &DesktopLaunchSample{CheckedAt: now(), Matches: ev.Matches, Bytes: ev.Received, Samples: ev.Samples, epoch: epoch}
}

// Start before the startup grace period. Waiting until the window is
// visible misses the initial requests on a fast connection. The sampling
// context lives with this session, not the short launch HTTP request.
func (s *Service) beginDesktopLaunchSample(sb Sandbox, session *DesktopSession) {
	s.sampleDesktopLaunch(sb, session, func(ctx context.Context) desktopRouteEvidence {
		return s.watchDesktopRoute(ctx, &sb, "", 8*time.Second)
	})
}

func (s *Service) sampleDesktopLaunch(sb Sandbox, session *DesktopSession, observe func(context.Context) desktopRouteEvidence) {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	if s.samplingClosed || s.desktops[sb.ID] != session || session.State != DesktopStateRunning ||
		session.launchSettings == nil || session.stopSampling != nil || session.StartedMS <= 0 {
		return
	}
	pid, started, route := session.PID, session.StartedMS, session.launchSettings.routeKey
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	session.stopSampling = cancel
	s.desktopSampling.Add(1)
	go func() {
		defer s.desktopSampling.Done()
		defer cancel()
		ev := observe(ctx)
		if ctx.Err() != nil || ev.observedRoute == "" {
			return
		}
		// The launch receipt is written after the immediate-exit check.
		s.applyDesktopStart(&sb, ev.observedPorts, &ev)
		proof := desktopLaunchProof(&sb, pid, started, route, ev)
		if proof == nil {
			return
		}
		s.desktopMu.Lock()
		defer s.desktopMu.Unlock()
		if ctx.Err() == nil && s.desktops[sb.ID] == session && session.State == DesktopStateRunning &&
			session.PID == pid && session.StartedMS == started {
			session.launchSample = proof
		}
	}()
}

func (s *Service) closeDesktopSampling() {
	s.desktopMu.Lock()
	s.samplingClosed = true
	for _, sess := range s.desktops {
		if sess != nil && sess.stopSampling != nil {
			sess.stopSampling()
		}
	}
	s.desktopMu.Unlock()
	s.desktopSampling.Wait()
}

// Only decorate the response after its independent probes and aggregate
// status have been resolved. No outbound test or controller request on GET.
func (s *Service) attachDesktopLaunchSamples(report *ExitMonitorReport) {
	if s == nil || s.Store == nil {
		return
	}
	s.desktopMu.Lock()
	var candidates []*DesktopSession
	for _, session := range s.desktops {
		if session != nil && session.State == DesktopStateRunning && session.launchSample != nil {
			candidates = append(candidates, session)
		}
	}
	s.desktopMu.Unlock()
	for _, session := range candidates {
		id := session.SandboxID
		sb, err := s.Store.GetSandbox(id)
		if err != nil || sb.Status != StatusRunning {
			continue
		}
		ports, err := s.Paths.LookupPorts(id)
		if err != nil {
			continue
		}
		route, ok := s.desktopRouteKey(context.Background(), sb, ports)
		if !ok {
			continue
		}
		s.desktopMu.Lock()
		if s.desktops[id] != session || session.State != DesktopStateRunning || session.launchSample == nil ||
			limaARMGuest && !session.relaySampleCurrent(session.PID, session.StartedMS) ||
			session.launchSample.epoch != desktopSampleEpoch(route, session.PID, session.StartedMS) {
			s.desktopMu.Unlock()
			continue
		}
		proof, pid, started := *session.launchSample, session.PID, session.StartedMS
		s.desktopMu.Unlock()
		window := desktopWindowState(pid, started)
		if window == "exited" || window == "unknown" {
			continue
		}
		item, found := report.BySandbox[id]
		// A settings change may leave a deliberately empty, invalidated
		// row until the next full check. Never revive the old surfaces.
		if !found || len(item.Surfaces) == 0 {
			item = ExitSandboxReport{SandboxID: id, Name: sb.Name, Status: rc7StatusNotVerified,
				CheckedLocale: sb.Locale, CheckedTimezone: sb.Timezone, EgressID: sb.CustomEgressID,
				EgressLabel: sb.EgressLabel, RouteRevision: s.Store.lineRevisionCounter(id),
				Surfaces: map[string]ExitSurfaceStatus{}}
		}
		surface := item.Surfaces[rc7SurfaceClaudeDesktop]
		if surface.ID == "" {
			surface = ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, Label: surfaceLabel(rc7SurfaceClaudeDesktop),
				Status: rc7StatusNotVerified, ClientPID: pid, ClientStartedMS: started, ClientRoute: &ClientRouteStats{WindowState: window}}
		}
		if surface.ClientPID != pid || surface.ClientStartedMS != started || surface.Degraded ||
			(surface.ClientRoute != nil && surface.ClientRoute.RouteEpoch != "" && surface.ClientRoute.RouteEpoch != proof.epoch) {
			continue
		}
		surface.LaunchSample = &proof
		item.Surfaces[rc7SurfaceClaudeDesktop] = surface
		report.BySandbox[id] = item
	}
}
