package sbx

import (
	"context"
	"time"
)

// Keep cache ownership in memory. Two routes with the same display name or
// even the same egress ID are distinct after a pool revision or recreation.
type liveExitRoute struct {
	ID, Created, Egress, Kernel string
	Mode                        string
	Status                      Status
	Revision                    int64
	Proxy                       liveProxyIdentity
}

type liveProxyIdentity struct {
	ActualKernel string
	Process      trafficInstance
	Socks        int
}

func (s *Service) liveProxy(sb *Sandbox) liveProxyIdentity {
	if sb.Status != StatusRunning {
		return liveProxyIdentity{}
	}
	p, err := s.Paths.LookupPorts(sb.ID)
	if err != nil || p.BrowserSocks <= 0 {
		return liveProxyIdentity{}
	}
	kind := s.kernel(sb)
	proc, ok := s.trafficInstance(sb, kind)
	if !ok {
		proc = trafficInstance{}
	}
	return liveProxyIdentity{kind, proc, p.BrowserSocks}
}

// Read the selection and revision together. A failed read is never revision 0.
func (s *Service) liveRoute(ctx context.Context, sb *Sandbox) (liveExitRoute, bool) {
	var v liveExitRoute
	if sb == nil || s.Store == nil || ctx.Err() != nil {
		return v, false
	}
	err := s.Store.db.QueryRowContext(ctx, `SELECT id, created_at, custom_egress_id, status, mode,
 coalesce((SELECT CAST(value AS INTEGER) FROM settings WHERE key=?),0),
 coalesce((SELECT value FROM settings WHERE key=?),'')
 FROM sandboxes WHERE id=?`, "line_rev:"+sb.ID, kernelSettingKey(sb.ID), sb.ID).
		Scan(&v.ID, &v.Created, &v.Egress, &v.Status, &v.Mode, &v.Revision, &v.Kernel)
	if err == nil {
		v.Proxy = s.liveProxy(sb)
	}
	return v, err == nil && v.ID == sb.ID && v.Created == sb.CreatedAt && v.Egress == sb.CustomEgressID && v.Status == sb.Status && v.Mode == sb.Mode
}

// Each new attempt owns the cache slot by pointer. Invalidation removes
// the slot, so an older goroutine cannot recreate it or replace a later read.
func (s *Service) beginExitRead(ctx context.Context, sb *Sandbox) (*liveExitRoute, bool) {
	route, ok := s.liveRoute(ctx, sb)
	if !ok {
		return nil, false
	}
	geoKey := s.liveGeoKey(ctx, sb, route)
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	key := "sb:" + sb.ID
	entries := exitCacheOf(s)
	entry := entries[key]
	entry.pending = &route
	entry.pendingGeo = geoKey
	entries[key] = entry
	return &route, true
}

func (s *Service) finishExitRead(ctx context.Context, sb *Sandbox, ticket *liveExitRoute, info ExitIPInfo) bool {
	_, ok := s.publishExitRead(ctx, sb, ticket, info)
	return ok
}

func (s *Service) publishExitRead(ctx context.Context, sb *Sandbox, ticket *liveExitRoute, info ExitIPInfo) (ExitIPInfo, bool) {
	if ticket == nil || info.SandboxID != sb.ID || info.EgressID != sb.CustomEgressID {
		return ExitIPInfo{}, false
	}
	current, ok := s.liveRoute(ctx, sb)
	var geoKey liveGeoKey
	if ok && current == *ticket && strictGeoSource(current, info) {
		geoKey = s.liveGeoKey(ctx, sb, current)
	}
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	key := "sb:" + sb.ID
	entries := exitCacheOf(s)
	old, exists := entries[key]
	if !exists || old.pending != ticket {
		return ExitIPInfo{}, false
	}
	if ctx.Err() != nil || !ok || current != *ticket {
		old.pending = nil
		old.pendingGeo = liveGeoKey{}
		entries[key] = old
		return ExitIPInfo{}, false
	}
	ttl := exitSandboxTTL
	if !info.OK {
		ttl = exitErrorTTL
	}
	at := time.Now()
	entry := exitCacheEntry{route: current, info: info, expires: at.Add(ttl)}
	entry.geo = old.geoForRead(current, geoKey, info, at)
	entries[key] = entry
	return entry.displayExit(at), true
}

func (s *Service) currentSandboxExit(ctx context.Context, sb *Sandbox) (ExitIPInfo, bool) {
	key := "sb:" + sb.ID
	s.exitMu.Lock()
	e, found := exitCacheOf(s)[key]
	s.exitMu.Unlock()
	if !found || e.route.ID == "" || e.info.SandboxID != sb.ID || e.info.EgressID != sb.CustomEgressID || !time.Now().Before(e.expires) {
		return ExitIPInfo{}, false
	}
	current, ok := s.liveRoute(ctx, sb)
	if !ok || current != e.route {
		return ExitIPInfo{}, false
	}
	if e.info.OK {
		if sb.Status != StatusRunning || e.info.Source != "sandbox-strict" || e.info.IP == "" {
			return ExitIPInfo{}, false
		}
		p, err := s.Paths.LookupPorts(sb.ID)
		if err != nil || s.verifyLaunchRoute(sb, p) != nil {
			return ExitIPInfo{}, false
		}
		if e.geo != nil && e.info.CountryCode == "" && s.liveGeoKey(ctx, sb, current) != e.geo.key {
			e.geo = nil
		}
		// Another process can commit a line switch while the controller
		// is answering. Also reject a restart reusing the old port.
		if after, valid := s.liveRoute(ctx, sb); !valid || after != current {
			return ExitIPInfo{}, false
		}
	}
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	last, ok := exitCacheOf(s)[key]
	if !ok || last.expires != e.expires || ctx.Err() != nil || !time.Now().Before(e.expires) {
		return ExitIPInfo{}, false
	}
	return e.displayExit(time.Now()), true
}

func unconfirmedSandboxExit(sb *Sandbox, err error) ExitIPInfo {
	v := ExitIPInfo{SandboxID: sb.ID, EgressID: sb.CustomEgressID, Label: sb.EgressLabel, CheckedAt: now(), Status: rc7StatusNotVerified,
		ErrorClass: ErrClassProxyUnverified, Error: "沙箱或线路状态已变化，请重新检测"}
	if err != nil {
		c := cancelledExitProbe(sb.CustomEgressID, err)
		v.ErrorClass, v.Error = c.ErrorClass, c.Error
	}
	return v
}
