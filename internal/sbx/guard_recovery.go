package sbx

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

// The digest includes the sandbox incarnation, line revision, active core
// and relay process identities. The extension never receives node settings.
func (g guardRefresh) deferBaseline(key liveGeoKey) error {
	if key == (liveGeoKey{}) || g.generation == "" {
		return errBrowserSettingsChanged
	}
	return storeGuardExpected(g.dir, nil, g.port, g.generation, randomHex(12), hex.EncodeToString(key[:]))
}

func pendingGuard(dir string, sb *Sandbox, port int) (guardRefresh, liveGeoKey, bool) {
	return readEmptyGuard(dir, sb, port, true)
}
func readEmptyGuard(dir string, sb *Sandbox, port int, bound bool) (guardRefresh, liveGeoKey, bool) {
	var key liveGeoKey
	var v guardExpected
	filename := filepath.Join(guardExtensionDir(dir), GuardExpectedFile)
	st, err := os.Lstat(filename)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 || sb == nil || sb.Status != StatusRunning || port <= 0 {
		return guardRefresh{}, key, false
	}
	b, err := os.ReadFile(filename)
	if err != nil || json.Unmarshal(b, &v) != nil || v.IPs == nil || len(v.IPs) != 0 || v.SocksPort != port || len(v.Generation) != 24 {
		return guardRefresh{}, key, false
	}
	if _, err := hex.DecodeString(v.Generation); err != nil {
		return guardRefresh{}, key, false
	}
	if !bound && v.PendingRoute != "" {
		return guardRefresh{}, key, false
	}
	if bound {
		if len(v.PendingRoute) != len(key)*2 {
			return guardRefresh{}, key, false
		}
		if _, err = hex.Decode(key[:], []byte(v.PendingRoute)); err != nil || key == (liveGeoKey{}) {
			return guardRefresh{}, liveGeoKey{}, false
		}
	}
	return guardRefresh{dir: dir, port: port, sandbox: sb.ID, egress: sb.CustomEgressID, generation: v.Generation}, key, true
}

// A failed selection leaves an intentionally unbound, empty generation.
// Only an explicit browser check, with matching fresh pages and strict host
// evidence, can recover it. Capture under both mutation locks before doing
// any network I/O. A later mutation rotates the generation and fails CAS.
func (s *Service) captureManualGuard(sb *Sandbox, port int, valid func() bool) guardRefresh {
	if sb == nil || sb.Status != StatusRunning || port < 1 {
		return guardRefresh{}
	}
	dir := s.Paths.BrowserDir(sb.ID)
	cur, _, ok := readEmptyGuard(dir, sb, port, false)
	if !ok {
		return guardRefresh{}
	}
	release, err := s.acquireSandboxOpLock(sb.ID, "browser-check-baseline", "")
	if err != nil {
		return guardRefresh{}
	}
	defer release()
	unlock, err := acquireFileLock(filepath.Join(s.Paths.PortsDir(), sb.ID+".selector.lock"), "browser-check-baseline", "", s.instanceID)
	if err != nil {
		return guardRefresh{}
	}
	defer unlock()
	held, _, ok := readEmptyGuard(dir, sb, port, false)
	if !ok || held != cur || !valid() {
		return guardRefresh{}
	}
	return held
}

// Capture the empty generation BEFORE a fresh host-side measurement. A
// cached IP, a browser page, or an independent node test cannot fill it.
func (s *Service) resumeGuard(ctx context.Context, sb *Sandbox) func(ExitIPInfo) bool {
	if sb == nil || sb.Status != StatusRunning || ctx.Err() != nil || s.Store == nil {
		return nil
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return nil
	}
	g, key, ok := pendingGuard(s.Paths.BrowserDir(sb.ID), sb, ports.BrowserSocks)
	if !ok {
		return nil
	}
	route, ok := s.liveRoute(ctx, sb)
	if !ok || route.Proxy.Socks != g.port || s.liveGeoKey(ctx, sb, route) != key {
		return nil
	}
	return func(info ExitIPInfo) bool {
		if !info.OK || ctx.Err() != nil {
			return false
		}
		current, ok := s.liveRoute(ctx, sb)
		return ok && current == route && s.liveGeoKey(ctx, sb, current) == key && ctx.Err() == nil && g.complete(sb, info)
	}
}
