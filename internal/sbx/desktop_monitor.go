package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// Bind cached samples to both the exact client and proxy generation.
// This is an observation key, never authority to restore or stop a client.
// It contains neither the raw route digest nor connection identifiers.
func desktopSampleEpoch(route string, pid int, started int64) string {
	if route == "" || pid <= 0 || started <= 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("desktop-sample/%s/%d/%d", route, pid, started)))
	return fmt.Sprintf("%x", sum[:16])
}

// A newer local launch can supersede a cached "not running" report before
// the next polling interval. Never transfer counters or language claims from
// the former session. A launch receipt is not evidence of network activity.
func (s *Service) newerDesktopLaunch(sb *Sandbox, old ExitSurfaceStatus, inspect func(int, int64) string) (ExitSurfaceStatus, bool) {
	raw, err := s.Store.Setting(desktopStartKey(sb.ID))
	var rec desktopStartRecord
	if err != nil || raw == "" || json.Unmarshal([]byte(raw), &rec) != nil || rec.Sandbox != sb.ID ||
		rec.PID <= 0 || rec.CreatedMS <= 0 || rec.CreatedMS < old.ClientStartedMS ||
		(rec.PID == old.ClientPID && rec.CreatedMS == old.ClientStartedMS) {
		return old, false
	}
	state := inspect(rec.PID, rec.CreatedMS)
	if state == "exited" || state == "unknown" {
		return old, false
	}
	return ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, Label: "Claude Desktop", Status: rc7StatusNotVerified,
		ClientPID: rec.PID, ClientStartedMS: rec.CreatedMS, ClientRoute: &ClientRouteStats{WindowState: state},
		Error: "已发现新的客户端进程，请重新检查该进程的线路。", ErrorClass: ErrClassProxyUnverified}, true
}

// Other probes may return tens of seconds after the short client sample.
// Recheck local state both at the join and when displaying a cached result.
// No controller request, process launch or window activation is permitted here.
func (s *Service) reviewDesktopSample(ctx context.Context, sb *Sandbox, st ExitSurfaceStatus, inspect func(int, int64) string) (ExitSurfaceStatus, bool) {
	if st.ClientPID <= 0 {
		if st.ErrorClass == rc7ErrorNotRunning {
			return s.newerDesktopLaunch(sb, st, inspect)
		}
		return st, false
	}
	window := "exited"
	if st.ClientStartedMS > 0 {
		window = inspect(st.ClientPID, st.ClientStartedMS)
	}
	if window == "exited" {
		if updated, live := s.newerDesktopLaunch(sb, st, inspect); live {
			return updated, true
		}
		return ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, Label: "Claude Desktop", Status: rc7StatusNotVerified,
			Error: "原客户端进程已退出，请重新检查。", ErrorClass: rc7ErrorNotRunning}, true
	}
	if st.ClientRoute == nil {
		return st, false
	}
	stats := *st.ClientRoute
	stats.WindowState = window
	st.ClientRoute = &stats
	if limaARMGuest && (st.OK || stats.Verified || st.LaunchSample != nil) {
		s.desktopMu.Lock()
		current := s.desktops[sb.ID].relaySampleCurrent(st.ClientPID, st.ClientStartedMS)
		s.desktopMu.Unlock()
		if !current {
			st.ClientRoute, st.LaunchSample, st.MatchedConnections, st.OK = nil, nil, 0, false
			if !st.Degraded {
				st.Status = rc7StatusNotVerified
			}
			st.ErrorClass = ErrClassProxyUnverified
			st.Error = s.restartMessage("无法确认桌面版的代理连接，请重新打开 Claude Desktop。", "Desktop proxy connection unverified. Reopen Claude Desktop.")
			return st, true
		}
	}
	if stats.RouteEpoch != "" {
		ports, err := s.Paths.LookupPorts(sb.ID)
		route, ok := s.desktopRouteKey(ctx, sb, ports)
		if err != nil || !ok || stats.RouteEpoch != desktopSampleEpoch(route, st.ClientPID, st.ClientStartedMS) {
			return ExitSurfaceStatus{ID: rc7SurfaceClaudeDesktop, Label: "Claude Desktop", Status: rc7StatusNotVerified,
				Error: "客户端采样后代理或线路已变化，请重新检查。", ErrorClass: ErrClassProxyUnverified}, true
		}
	}
	// A closed or hidden window does not invalidate bytes really observed
	// from a live background process. Its state is shown separately.
	return st, false
}
