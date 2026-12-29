//go:build windows

package sbx

import (
	"path/filepath"
	"testing"
	"time"
)

// Synthetic controller and relay records in a disposable DB. No live port,
// actual user profile, process, or external echo provider is used.
func TestLiveGeo37Refresh(t *testing.T) {
	s, sb, _ := desktop30Fixture(t)
	ctx := t.Context()
	key := "sb:" + sb.ID
	commit := func(v ExitIPInfo) ExitIPInfo {
		t.Helper()
		ticket, ok := s.beginExitRead(ctx, sb)
		if !ok {
			t.Fatal("begin")
		}
		got, ok := s.publishExitRead(ctx, sb, ticket, v)
		if !ok {
			t.Fatal("publish")
		}
		return got
	}
	plain := ExitIPInfo{SandboxID: sb.ID, EgressID: sb.CustomEgressID, IP: "203.0.113.20", Source: "sandbox-strict", OK: true, Status: "healthy", CheckedAt: "new", Attempts: 2}
	full := plain
	full.CountryCode, full.Region, full.City = "JP", "Tokyo", "Chiyoda"
	full.Org, full.ASN, full.Timezone, full.CheckedAt, full.Attempts = "past-org", "past-asn", "Asia/Tokyo", "old", 1
	commit(full)
	first := s.exitCache[key]
	if first.geo == nil || !first.geo.expires.After(first.expires) {
		t.Fatal("missing independent location lifetime")
	}
	until := first.geo.expires
	// Force only the IP record to expire. An old cache entry cannot provide
	// an IP, but a new strict result for that exact IP can carry location.
	first.expires = time.Now().Add(-time.Second)
	s.exitCache[key] = first
	if _, ok := s.currentSandboxExit(ctx, sb); ok {
		t.Fatal("location kept expired IP valid")
	}
	want := plain
	want.CountryCode, want.Region, want.City = full.CountryCode, full.Region, full.City
	for i := 0; i < 3; i++ {
		got := commit(plain)
		entry := s.exitCache[key]
		if got != want || entry.info != plain || entry.geo == nil || !entry.geo.expires.Equal(until) {
			t.Fatal("lost location, changed raw latest data, or renewed original location")
		}
		if entry.displayExit(until.Add(-time.Nanosecond)) != want || entry.displayExit(until) != plain {
			t.Fatal("fixed deadline not enforced inside the fresh IP lifetime")
		}
	}
	entry := s.exitCache[key]
	if entry.geoForRead(entry.route, entry.geo.key, plain, until) != nil {
		t.Fatal("renewed expired location")
	}
	other := plain
	other.IP = "203.0.113.21"
	if commit(other) != other || commit(plain) != plain {
		t.Fatal("reused after a different IP")
	}
	commit(full)
	failed := plain
	failed.OK, failed.IP, failed.ErrorClass = false, "", ErrClassTimeout
	if commit(failed) != failed || commit(plain) != plain {
		t.Fatal("reused across a failed read")
	}
	commit(full)
	changed := plain
	changed.CountryCode = "US"
	if commit(changed) != changed || commit(plain) != changed {
		t.Fatal("mixed a previous city with a new country")
	}
	s.invalidateSandboxExit(sb.ID)
	if commit(plain) != plain {
		t.Fatal("invalidated location recovered")
	}
}

func TestLiveGeo37RejectChanges(t *testing.T) {
	for _, mode := range []string{"another sandbox", "recreation", "revision", "kernel", "port", "same PID reused", "missing owner", "sidecar", "edit before", "edit during", "different egress", "partial geo", "private", "degraded", "node", "stopped", "unverified"} {
		t.Run(mode, func(t *testing.T) {
			s, sb, p := desktop30Fixture(t)
			ctx := t.Context()
			cacheKey := "sb:" + sb.ID
			plain := ExitIPInfo{SandboxID: sb.ID, EgressID: sb.CustomEgressID, IP: "203.0.113.21", Source: "sandbox-strict", OK: true, Status: "healthy"}
			full := plain
			full.CountryCode, full.City = "US", "Seattle"
			a, ok := s.beginExitRead(ctx, sb)
			if !ok || !s.finishExitRead(ctx, sb, a, full) || s.exitCache[cacheKey].geo == nil {
				t.Fatal("seed")
			}
			edit := func() {
				_, err := s.Store.db.Exec("UPDATE custom_egresses SET proxy_config_json='{}' WHERE id=?", sb.CustomEgressID)
				if err != nil {
					t.Fatal(err)
				}
			}
			old := s.exitCache[cacheKey]
			switch mode {
			case "another sandbox":
				old.route.ID = "other"
			case "recreation":
				old.route.Created = "earlier"
			case "different egress":
				old.route.Egress = "other"
			case "revision":
				r34must(t, s.Store.SetSetting(lineRevKey(sb.ID), "1"))
			case "kernel":
				r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox))
			case "port":
				p.BrowserSocks++
				desktop30Ports(t, s, sb, p)
			case "same PID reused", "missing owner", "sidecar":
				path := clashPIDPath(s.Paths.BrowserDir(sb.ID))
				if mode == "sidecar" {
					path = filepath.Join(s.Paths.BrowserDir(sb.ID), "host-xray-1.pid")
				}
				rec, err := readProxyPIDRecord(path)
				if err != nil || rec == nil {
					t.Fatal("PID record")
				}
				rec.ProcessCreatedAtMS++
				if mode == "missing owner" {
					rec.SandboxID = "other"
				}
				r34must(t, writeProxyPIDRecordAtomic(path, rec))
			case "edit before":
				edit()
			case "partial geo":
				plain.Region = "different"
			case "private":
				plain.IP = "192.168.1.1"
			case "degraded":
				plain.Degraded = true
			case "node":
				plain.Source = "egress_node"
			case "stopped":
				sb.Status = StatusStopped
				r34must(t, s.Store.SaveSandbox(sb))
			case "unverified":
				plain.Status = "unverified"
			}
			s.exitCache[cacheKey] = old
			b, ok := s.beginExitRead(ctx, sb)
			if !ok {
				t.Fatal("begin after change")
			}
			if mode == "edit during" {
				edit()
			}
			got, ok := s.publishExitRead(ctx, sb, b, plain)
			if !ok || got != plain || s.exitCache[cacheKey].geo != nil {
				t.Fatal("reused location across a change or failed to publish latest result")
			}
		})
	}
}
