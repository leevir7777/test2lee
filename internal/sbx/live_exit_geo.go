package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// Location is optional display data. Retain it briefly across IP-only echo
// responses, never as proof of an exit. No shared IP-to-location registry.
const liveExitGeoTTL = 2 * time.Minute

type liveGeoKey = [sha256.Size]byte

type liveExitGeo struct {
	key                liveGeoKey
	expires            time.Time
	code, region, city string
}

// A node can be edited in place, and an Xray relay can restart independently
// of the main controller. Compare both at start and finish, without storing
// any credentials or requiring another network request.
func (s *Service) liveGeoKey(ctx context.Context, sb *Sandbox, r liveExitRoute) liveGeoKey {
	p := r.Proxy
	if r.Status != StatusRunning || r.ID == "" || r.Created == "" || r.Egress == "" || r.Revision < 0 ||
		p.Socks <= 0 || p.Process.PID <= 0 || p.Process.StartedMS <= 0 ||
		(p.ActualKernel != KernelClash && p.ActualKernel != KernelSingbox) || ctx.Err() != nil {
		return liveGeoKey{}
	}
	node := &Egress{ID: r.Egress}
	err := s.Store.db.QueryRowContext(ctx, `SELECT e.created_at,e.node_link,e.proxy_config_json
 FROM custom_egresses e JOIN sandboxes b ON b.custom_egress_id=e.id
 WHERE b.id=? AND b.created_at=? AND b.status=? AND e.id=? AND b.proxy_config_json=? AND b.bypass_rules_json=?`,
		r.ID, r.Created, r.Status, r.Egress, sb.ProxyConfigJSON, sb.BypassRulesJSON).
		Scan(&node.CreatedAt, &node.NodeLink, &node.ProxyConfigJSON)
	if err != nil || node.CreatedAt == "" || (node.NodeLink == "" && node.ProxyConfigJSON == "") {
		return liveGeoKey{}
	}
	relay, ok := s.desktopRelayInstance(sb, p.ActualKernel, node)
	if !ok || ctx.Err() != nil {
		return liveGeoKey{}
	}
	b, err := json.Marshal([]any{r, relay, node.CreatedAt, node.NodeLink, node.ProxyConfigJSON, sb.ProxyConfigJSON, sb.BypassRulesJSON})
	if err != nil {
		return liveGeoKey{}
	}
	return sha256.Sum256(b)
}

func strictGeoSource(r liveExitRoute, info ExitIPInfo) bool {
	return r.Status == StatusRunning && info.SandboxID == r.ID && info.EgressID == r.Egress &&
		info.OK && !info.Degraded && info.Source == "sandbox-strict" && info.Status == "healthy" &&
		info.Error == "" && info.ErrorClass == "" && verifiedBrowserIP(info.IP) != nil
}

func (old exitCacheEntry) geoForRead(r liveExitRoute, key liveGeoKey, info ExitIPInfo, at time.Time) *liveExitGeo {
	if info.Diagnostics != nil && info.Diagnostics.Region != nil && info.Diagnostics.Region.State != "confirmed" {
		return nil
	}
	if key == (liveGeoKey{}) || key != old.pendingGeo || !strictGeoSource(r, info) {
		return nil
	}
	if isTwoLetterCountry(info.CountryCode) {
		return &liveExitGeo{key: key, expires: at.Add(liveExitGeoTTL), code: info.CountryCode, region: info.Region, city: info.City}
	}
	// Never mix partial or conflicting location records, nor refresh the
	// original timestamp on repeated plain-IP answers.
	if info.CountryCode != "" || info.Country != "" || info.City != "" || info.Region != "" || info.Timezone != "" ||
		old.geo == nil || old.geo.key != key || !at.Before(old.geo.expires) || old.route != r ||
		!strictGeoSource(old.route, old.info) || info.IP != old.info.IP {
		return nil
	}
	return old.geo
}

func (e exitCacheEntry) displayExit(at time.Time) ExitIPInfo {
	v := e.info
	if g := e.geo; g != nil && v.CountryCode == "" && at.Before(g.expires) {
		v.CountryCode, v.Region, v.City = g.code, g.region, g.city
	}
	return v
}
