//go:build windows

package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

// Browser process identity is deliberately separate. Only the exact image
// launched for this Desktop, its profile and creation time can authorize stop.
func ownsDesktopProcess(pid int, started int64, profile, exe string) bool {
	if started <= 0 || pid <= 0 || profile == "" || !filepath.IsAbs(exe) || !strings.EqualFold(filepath.Base(exe), "claude.exe") {
		return false
	}
	if processCreationMS(pid) != started || !strings.EqualFold(processExecutablePath(pid), exe) {
		return false
	}
	line, _, err := probeProxyCommandLine(pid)
	return err == nil && desktopCommandOwnsProfile(line, profile) && processCreationMS(pid) == started
}

// A matching switch anywhere on the command line does not prove ownership
// if a later switch redirects Chromium to another profile or listener.
func desktopCommandOwnsProfile(line, profile string) bool {
	tokens := splitWindowsCommandLine(line)
	_, valid := desktopWebRTCFlags(tokens)
	if !valid {
		return false
	}
	if browserSwitchConflict(tokens) != "" {
		return false
	}
	for _, token := range tokens {
		if strings.HasPrefix(token, "/") || strings.HasPrefix(token, "-") {
			name, _, _ := strings.Cut(strings.TrimLeft(token, "-/"), "=")
			if strings.EqualFold(name, "type") {
				return false
			}
		}
	}
	flags := browserFlagValues(tokens)
	for _, key := range []string{"proxy-bypass-list", "profile-directory"} {
		if _, exists := flags[key]; exists {
			return false
		}
	}
	return sameBrowserProfilePath(flags["user-data-dir"], profile)
}

// Legacy clients had neither policy switch. Keep them visible for ownership
// checks, but never restore them. Partial or conflicting switches are ambiguous.
func desktopWebRTCFlags(tokens []string) (legacy, valid bool) {
	var normal, forced bool
	for _, token := range tokens {
		if !strings.HasPrefix(token, "-") && !strings.HasPrefix(token, "/") {
			continue
		}
		key, _, _ := strings.Cut(strings.TrimLeft(token, "-/"), "=")
		key = strings.ToLower(key)
		var seen *bool
		switch key {
		case "webrtc-ip-handling-policy":
			seen = &normal
		case "force-webrtc-ip-handling-policy":
			seen = &forced
		default:
			continue
		}
		if *seen || token != "--"+key+"="+claudeinject.SignedDesktopWebRTCPolicy {
			return false, false
		}
		*seen = true
	}
	return !normal && !forced, normal == forced
}

func findDesktopRoot(ctx context.Context, exe, profile string, port int) desktopRouteEvidence {
	rows, err := winprocess.ClaudeCommands(ctx, exe)
	if err != nil {
		return desktopRouteEvidence{Unavailable: true}
	}
	ev := selectDesktopRoot(rows, exe, profile, port)
	if ev.Running && !ev.Conflict {
		ev.MainStarted = processCreationMS(ev.MainPID)
		if !ownsDesktopProcess(ev.MainPID, ev.MainStarted, profile, exe) || ctx.Err() != nil {
			ev.Unavailable = true
		}
	}
	return ev
}

// A helper, another sandbox's profile or an ambiguous main process cannot
// establish the identity of a reusable Desktop.
func selectDesktopRoot(rows []winprocess.Command, exe, profile string, port int) (ev desktopRouteEvidence) {
	for _, p := range rows {
		if !strings.EqualFold(p.ExecutablePath, exe) || !commandLineMatchesProfile(p.CommandLine, profile) {
			continue
		}
		tokens := splitWindowsCommandLine(p.CommandLine)
		flags := browserFlagValues(tokens)
		if _, child := flags["type"]; child {
			continue
		}
		if !desktopCommandOwnsProfile(p.CommandLine, profile) {
			ev.Running, ev.Conflict = true, true
			return
		}
		if ev.Running {
			ev.Conflict = true
			return
		}
		ev.Running = true
		ev.MainPID = int(p.ProcessId)
		ev.Locale = flags["lang"]
		ev.LegacyWebRTC, _ = desktopWebRTCFlags(tokens)
		if accept, present := flags["accept-lang"]; present {
			// Older clients omitted this flag. When supplied the first
			// language must agree with the managed Chromium locale.
			first, _, _ := strings.Cut(accept, ",")
			if first == "" || !strings.EqualFold(first, ev.Locale) {
				ev.Conflict = true
				return
			}
		}
		if port <= 0 || port > 65535 || flags["proxy-server"] != fmt.Sprintf("socks5://127.0.0.1:%d", port) {
			ev.Conflict = true
			return
		}
	}
	return
}

// Refresh the descendant set for each sample. Network utility processes
// often restart while Electron's main process and profile stay the same.
func desktopTree(ev desktopRouteEvidence, exe string) (map[int]int64, error) {
	if ev.MainStarted <= 0 || processCreationMS(ev.MainPID) != ev.MainStarted || !strings.EqualFold(processExecutablePath(ev.MainPID), exe) {
		return nil, errors.New("desktop process changed")
	}
	handle, e := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if e != nil {
		return nil, e
	}
	defer windows.CloseHandle(handle)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	descendants := map[int][]int{}
	for e = windows.Process32First(handle, &pe); e == nil; e = windows.Process32Next(handle, &pe) {
		if strings.EqualFold(windows.UTF16ToString(pe.ExeFile[:]), filepath.Base(exe)) {
			parent := int(pe.ParentProcessID)
			descendants[parent] = append(descendants[parent], int(pe.ProcessID))
		}
	}
	if !errors.Is(e, windows.ERROR_NO_MORE_FILES) {
		return nil, e
	}
	owners := map[int]int64{ev.MainPID: ev.MainStarted}
	pending := []int{ev.MainPID}
	for len(pending) > 0 {
		parent := pending[0]
		pending = pending[1:]
		for _, child := range descendants[parent] {
			if owners[child] != 0 {
				continue
			}
			born := processCreationMS(child)
			if born == 0 || born < owners[parent] || !strings.EqualFold(processExecutablePath(child), exe) {
				continue
			}
			owners[child] = born
			pending = append(pending, child)
		}
	}
	return owners, nil
}

type desktopFlow struct {
	ID       string
	Start    json.RawMessage
	Metadata struct {
		Host, SourceIP, Network string
		SourcePort, InboundPort json.RawMessage
	}
	Chains   []string
	Download int64
}
type desktopFlowSample struct {
	download int64
	matched  bool
}
type trafficWindow struct {
	since                    time.Time
	initial                  map[netip.AddrPort]bool
	seen                     map[string]desktopFlowSample
	direct, other, seenLocal map[netip.AddrPort]bool
	paired                   map[netip.AddrPort]int64
	inbound                  int
}

// Join both ends of the established TCP connection from the same local
// socket table. A controller listener and a coincidentally matching source
// port alone cannot prove that this proxy accepted this client's connection.
func (w *trafficWindow) pairDesktopSockets(local map[netip.AddrPort]bool, rows []clientSocket, owners map[int]int64, instance trafficInstance, port int) {
	w.inbound = port
	w.paired = make(map[netip.AddrPort]int64, len(local))
	accepted := make(map[netip.AddrPort]bool, len(local))
	if instance.StartedMS <= 0 || owners[instance.PID] != instance.StartedMS || port <= 0 || port > 65535 {
		return
	}
	socks := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	for _, x := range rows {
		if x.udp || x.state != tcpConnected {
			continue
		}
		if x.pid == instance.PID && x.local == socks && local[x.peer] {
			accepted[x.peer] = true
		} else if x.pid != instance.PID && x.peer == socks && local[x.local] && owners[x.pid] > 0 {
			w.paired[x.local] = owners[x.pid]
		}
	}
	for ep := range w.paired {
		if !accepted[ep] {
			delete(w.paired, ep)
		}
	}
}

func (w *trafficWindow) ownsFlow(ep netip.AddrPort, c desktopFlow) bool {
	if c.Metadata.Network != "" && !strings.EqualFold(c.Metadata.Network, "tcp") {
		return false
	}
	if w.paired == nil {
		return true
	}
	born := w.paired[ep]
	if born <= 0 {
		return false
	}
	if raw := strings.Trim(string(c.Metadata.InboundPort), `"`); raw != "" && raw != "0" && raw != "null" && raw != strconv.Itoa(w.inbound) {
		return false
	}
	var start time.Time
	return len(c.Start) == 0 || json.Unmarshal(c.Start, &start) != nil || start.IsZero() || start.UnixMilli() >= born
}

func (w *trafficWindow) sockets(ev *desktopRouteEvidence, rows []clientSocket, port, controller int, instance trafficInstance) (map[netip.AddrPort]bool, bool) {
	if w.seen == nil {
		w.seen = map[string]desktopFlowSample{}
		w.direct = map[netip.AddrPort]bool{}
		w.other = map[netip.AddrPort]bool{}
		w.seenLocal = map[netip.AddrPort]bool{}
	}
	local := map[netip.AddrPort]bool{}
	udp, ipv6 := 0, 0
	owned := false
	for _, x := range rows {
		if x.pid == instance.PID {
			if !x.udp && x.state == tcpListening && int(x.local.Port()) == controller && x.local.Addr() == netip.MustParseAddr("127.0.0.1") {
				owned = true
			}
			continue
		}
		if x.udp {
			udp++
			if x.local.Addr().Is6() {
				ipv6++
			}
			continue
		}
		if x.state != tcpConnected && x.state != tcpOpening {
			continue
		}
		if x.peer.Addr().Is6() {
			ipv6++
		}
		if !x.peer.Addr().IsLoopback() {
			w.direct[x.local] = true
			continue
		}
		if int(x.peer.Port()) != port || x.peer.Addr() != netip.MustParseAddr("127.0.0.1") {
			w.other[x.local] = true
			continue
		}
		if x.state == tcpConnected && x.local.Addr().IsLoopback() {
			local[x.local] = true
			w.seenLocal[x.local] = true
		}
	}
	if ev.Samples == 0 && !w.since.IsZero() {
		w.initial = local
	}
	ev.Samples++
	ev.UDP, ev.IPv6 = max(ev.UDP, udp), max(ev.IPv6, ipv6)
	ev.Outside, ev.OtherLocal = len(w.direct), len(w.other)
	ev.NonLocal, ev.OtherLoopback = ev.Outside, ev.OtherLocal
	ev.Expected = len(w.seenLocal)
	return local, owned
}

// The controller exposes a lifetime byte counter. A flow already open at
// the beginning of a timed sample needs a baseline. A new connection can
// finish before the next poll, so count its first reply immediately when
// its creation time or a newly observed socket establishes freshness.
func (w *trafficWindow) needsBaseline(ep netip.AddrPort, raw json.RawMessage) bool {
	if w.since.IsZero() {
		// A one-shot window lookup only attributes existing connections.
		return false
	}
	var started time.Time
	if len(raw) != 0 && json.Unmarshal(raw, &started) == nil && !started.IsZero() {
		return started.Before(w.since) || started.After(time.Now())
	}
	return w.initial[ep]
}

func (w *trafficWindow) correlate(ev *desktopRouteEvidence, local map[netip.AddrPort]bool, flows []desktopFlow, want string) {
	for _, c := range flows {
		src, e := strconv.ParseUint(strings.Trim(string(c.Metadata.SourcePort), "\""), 10, 16)
		if e != nil || src == 0 {
			continue
		}
		a, e := netip.ParseAddr(c.Metadata.SourceIP)
		if e != nil || !a.IsLoopback() {
			continue
		}
		ep := netip.AddrPortFrom(a.Unmap(), uint16(src))
		if !local[ep] || !desktopVendorName(c.Metadata.Host) || !w.ownsFlow(ep, c) {
			continue
		}
		if want == "" || len(c.Chains) == 0 || c.Chains[0] != want {
			ev.Conflict = true
			continue
		}
		if c.Download < 0 {
			ev.Unavailable = true
			continue
		}
		key := ep.String() + "/" + c.ID
		sample, exists := w.seen[key]
		if !exists {
			ev.Vendor++
			if w.needsBaseline(ep, c.Start) {
				sample.download = c.Download
			}
		}
		if c.Download > sample.download {
			if !sample.matched {
				ev.Matches++
				sample.matched = true
			}
			ev.Received += c.Download - sample.download
			sample.download = c.Download
		}
		w.seen[key] = sample
	}
}
func desktopFlows(ctx context.Context, client *http.Client, sb *Sandbox, port int) ([]desktopFlow, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/connections", port), nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+clashSecret(sb))
	resp, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("controller unavailable")
	}
	var snap struct{ Connections []desktopFlow }
	b, e := io.ReadAll(io.LimitReader(resp.Body, (8<<20)+1))
	if e != nil || len(b) > 8<<20 || json.Unmarshal(b, &snap) != nil {
		return nil, errors.New("invalid controller data")
	}
	return snap.Connections, nil
}

// Restores only inspect the existing window. A fresh signed launch and
// exit checks can also sample local counters. Observation never sends
// requests to a vendor, changes routes or reads cookies.
func (s *Service) observeDesktopRoute(sb *Sandbox) desktopRouteEvidence {
	return s.watchDesktopRoute(context.Background(), sb, "", 0)
}
func (s *Service) watchDesktopRoute(parent context.Context, sb *Sandbox, profile string, span time.Duration) desktopRouteEvidence {
	var window trafficWindow
	if span > 0 {
		window.since = time.Now()
	}
	p, portsErr := s.Paths.LookupPorts(sb.ID)
	inst, err := claudeinject.Locate()
	if err != nil {
		return desktopRouteEvidence{}
	}
	managed := profile == ""
	if managed {
		if !desktopProfileSafe(s.Paths, sb.ID) {
			return desktopRouteEvidence{Unavailable: true}
		}
		profile = filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
	}
	ctx, cancel := context.WithTimeout(parent, span+7*time.Second)
	defer cancel()
	ev := findDesktopRoot(ctx, inst.Exe, profile, p.BrowserSocks)
	ev.observedExe = inst.Exe
	ev.DeltaOnly = span > 0
	if managed {
		s.applyDesktopStart(sb, p, &ev)
	}
	if !ev.Running || ev.Conflict || ev.Unavailable || ev.LegacyWebRTC {
		return ev
	}
	if portsErr != nil || p.BrowserSocks <= 0 || p.ClashAPI <= 0 {
		ev.Conflict = true
		return ev
	}
	before, ok := s.desktopRouteKey(ctx, sb, p)
	if !ok {
		ev.Conflict = true
		return ev
	}
	ev.Kernel = s.kernel(sb)
	instance, ok := s.trafficInstance(sb, ev.Kernel)
	if !ok || s.verifyLaunchRoute(sb, p) != nil {
		ev.Conflict = true
		return ev
	}
	expected := "proxy-out"
	if ev.Kernel == KernelClash {
		expected = s.clashNameOf(sb, sb.CustomEgressID)
	}
	if expected == "" {
		ev.Conflict = true
		return ev
	}
	client := controllerClient(1200 * time.Millisecond)
	defer client.CloseIdleConnections()
	until := time.Now().Add(span)
	for {
		owners, e := desktopTree(ev, inst.Exe)
		if e != nil {
			ev.Unavailable = true
			return ev
		}
		ev.Processes = max(ev.Processes, len(owners))
		owners[instance.PID] = instance.StartedMS
		rows, e := clientSockets(owners)
		if e != nil {
			ev.Unavailable = true
			return ev
		}
		local, owned := window.sockets(&ev, rows, p.BrowserSocks, p.ClashAPI, instance)
		if !owned {
			ev.Conflict = true
			return ev
		}
		if ev.Outside > 0 || ev.OtherLocal > 0 {
			return ev
		}
		if len(local) > 0 {
			window.pairDesktopSockets(local, rows, owners, instance, p.BrowserSocks)
		}
		if len(local) > 0 && len(window.paired) > 0 {
			flows, e := desktopFlows(ctx, client, sb, p.ClashAPI)
			if e != nil {
				ev.Unavailable = true
				return ev
			}
			window.correlate(&ev, local, flows, expected)
			if ev.Conflict || ev.Unavailable {
				return ev
			}
		}
		if span <= 0 || time.Now().After(until) {
			break
		}
		select {
		case <-ctx.Done():
			ev.Unavailable = true
			return ev
		case <-time.After(min(300*time.Millisecond, time.Until(until))):
		}
	}
	if ctx.Err() != nil || processCreationMS(ev.MainPID) != ev.MainStarted || !strings.EqualFold(processExecutablePath(ev.MainPID), inst.Exe) {
		ev.Unavailable = true
		return ev
	}
	after, ok := s.trafficInstance(sb, ev.Kernel)
	if !ok || after != instance || s.confirmDesktopRoute(ctx, sb, p, before) != nil {
		ev.Conflict = true
		return ev
	}
	ev.observedRoute, ev.observedPorts = before, p
	ev.WindowState = desktopWindowState(ev.MainPID, ev.MainStarted)
	if ev.WindowState == "exited" {
		ev.Unavailable = true
		return ev
	}
	if managed && span > 0 {
		ev.LocaleState = desktopLocaleState(s.Paths.BrowserDir(sb.ID), ev.Locale)
	}
	ev.Verified = span > 0 && ev.Matches > 0 && ev.Received > 0

	return ev
}
