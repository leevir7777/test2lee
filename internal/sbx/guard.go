package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// GuardExpectedFile is the file in the fingerprint-guard extension that names
// the exit address(es) a sandbox is supposed to leave through. The
// extension's service worker fetches it on every probe: an exit IP inside the
// set turns the badge green（安全隔离已开启）, an address outside it turns red
// （出口 IP 与预期不符）, and an empty set stays neutral（隔离状态未知）.
//
// Code Sandbox ships the same three states; its guard knows the egress it
// configured. Here the expected address is measured, not configured by hand:
// the host asks a public echo service through this sandbox's own browser
// SOCKS port and writes the answer.
const GuardExpectedFile = "expected-egress.json"

// guardExpected is the JSON document of GuardExpectedFile.
type guardExpected struct {
	Generation   string   `json:"generation"`
	PendingRoute string   `json:"pending_route,omitempty"`
	IPs          []string `json:"ips"`
	SocksPort    int      `json:"socks_port,omitempty"`
	UpdatedAt    string   `json:"updated_at"`
}

// guardExtensionDir is the fingerprint-guard extension directory of a sandbox.
func guardExtensionDir(browserDir string) string {
	return filepath.Join(browserDir, "fingerprint-guard-extension")
}

// WriteGuardExpected writes expected-egress.json into the sandbox's guard
// extension. Addresses that are not IP literals, and duplicates, are dropped:
// an empty list is written as an empty set, which the guard shows as unknown.
func WriteGuardExpected(browserDir string, ips []string, socksPort int) error {
	return publishGuardExpected(browserDir, ips, socksPort, "", randomHex(12))
}

// Serialize only the file replacement, never a network call. A late cold
// start or a previous line check must not overwrite a newer sandbox choice.
func publishGuardExpected(browserDir string, ips []string, socksPort int, previous, generation string) error {
	return storeGuardExpected(browserDir, ips, socksPort, previous, generation, "")
}

func storeGuardExpected(browserDir string, ips []string, socksPort int, previous, generation, pending string) error {
	clean := make([]string, 0, len(ips))
	seen := map[string]bool{}
	for _, ip := range ips {
		ip = publicGuardIP(ip)
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		clean = append(clean, ip)
	}
	dir := guardExtensionDir(browserDir)
	for _, path := range []string{browserDir, dir} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("无法确认此沙箱的保护扩展目录")
		}
	}
	lock, err := os.OpenFile(filepath.Join(browserDir, ".guard-expected.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	for attempt := 0; ; attempt++ {
		err := tryLockOpGuard(lock)
		if err == nil {
			break
		}
		if !errors.Is(err, errOpGuardBusy) || attempt >= 20 {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer unlockOpGuard(lock)
	path := filepath.Join(dir, GuardExpectedFile)
	if previous != "" {
		var current guardExpected
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &current) != nil || current.Generation != previous || current.SocksPort != socksPort || len(current.IPs) != 0 {
			return errors.New("预期出口已重新检测")
		}
	}
	return writeJSONAtomic(path, guardExpected{Generation: generation, IPs: clean, SocksPort: socksPort, UpdatedAt: now(), PendingRoute: pending})
}

// Global-unicast classification also accepts shared WAN and benchmark
// space. Some DNS proxies synthesize exactly these addresses. Matching
// one on every surface cannot establish a public egress.
var nonExitNetworks = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:2::/48"),
}

func publicGuardIP(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return ""
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return ""
	}
	for _, prefix := range nonExitNetworks {
		if prefix.Contains(addr) {
			return ""
		}
	}
	return addr.String()
}

// Only a complete IP literal or an IP echo JSON document is evidence.
// An HTML error page, quoted IP, or arbitrary text containing an IP is not.
func parseEgressIP(body string) string {
	if len(body) > 8192 {
		return ""
	}
	body = strings.TrimSpace(body)
	if !strings.HasPrefix(body, "{") {
		return publicGuardIP(body)
	}
	if !json.Valid([]byte(body)) {
		return ""
	}
	d := json.NewDecoder(strings.NewReader(body))
	_, _ = d.Token()
	var ip string
	seen := map[string]bool{}
	for d.More() {
		key, _ := d.Token()
		name, ok := key.(string)
		if !ok || seen[name] {
			return ""
		}
		seen[name] = true
		switch name {
		case "ip":
			if d.Decode(&ip) != nil {
				return ""
			}
		case "hostname", "city", "region", "country", "loc", "org", "postal", "timezone", "readme", "anycast", "asn", "country_code":
			var metadata json.RawMessage
			if d.Decode(&metadata) != nil {
				return ""
			}
		default:
			return ""
		}
	}
	return publicGuardIP(ip)
}

// ProbeSocksEgressIP asks a public echo service for the exit address through a
// loopback SOCKS5 port — the sandbox browser's own proxy port, which needs no
// credentials. It returns "" when no service answered in time.
func ProbeSocksEgressIP(ctx context.Context, socksPort int, timeout time.Duration) string {
	if socksPort <= 0 || socksPort > 65535 || timeout <= 0 || ctx == nil || ctx.Err() != nil {
		return ""
	}
	dialer, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)), nil, proxy.Direct)
	if err != nil {
		return ""
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:         dialer.(proxy.ContextDialer).DialContext,
			TLSHandshakeTimeout: timeout,
		},
		Timeout: timeout,
	}
	defer client.CloseIdleConnections()
	// Prefer the endpoint that returns plain text for a browser user-agent.
	for _, url := range []string{"https://api.ipify.org", "https://ip.me/"} {
		body, err := fetch(ctx, client, url)
		if err != nil {
			var status exitHTTPError
			if errors.As(err, &status) && status < 500 {
				return ""
			}
			switch classifyProxyTransportError(err, "") {
			case ErrClassAuth, ErrClassTLS, ErrClassCancelled, ErrClassProxyAbsent:
				return ""
			}
			continue
		}
		if ip := parseEgressIP(string(body)); ip != "" {
			return ip
		}
	}
	return ""
}

// The empty generation is published before a route change or a new probe.
// Failures (including a rollback without a fresh measurement) stay unknown.
type guardRefresh struct {
	dir, generation, sandbox, egress string
	port                             int
}

func beginGuardRefresh(paths Paths, sb *Sandbox, port int) (guardRefresh, error) {
	g := guardRefresh{dir: paths.BrowserDir(sb.ID), port: port, generation: randomHex(12), sandbox: sb.ID, egress: sb.CustomEgressID}
	return g, publishGuardExpected(g.dir, nil, port, "", g.generation)
}

func (g guardRefresh) complete(sb *Sandbox, info ExitIPInfo) bool {
	if sb == nil || sb.ID != g.sandbox || sb.CustomEgressID != g.egress || sb.Status != StatusRunning || g.generation == "" || g.port < 1 || g.port > 65535 ||
		!info.OK || info.Degraded || info.ErrorClass != "" || info.Error != "" || info.Source != "sandbox-strict" ||
		info.SandboxID != sb.ID || info.EgressID != sb.CustomEgressID || info.ProxyKind != "socks5" ||
		info.Endpoint != net.JoinHostPort("127.0.0.1", strconv.Itoa(g.port)) || publicGuardIP(info.IP) == "" {
		return false
	}
	return publishGuardExpected(g.dir, []string{info.IP}, g.port, g.generation, randomHex(12)) == nil
}

func (s *Service) refreshBrowserGuard(ctx context.Context, sb *Sandbox, g guardRefresh) bool {
	// Optional badge measurement only. Never extend the browser gate's
	// deadline or substitute an independent node check for sandbox traffic.
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	route, ok := s.liveRoute(bounded, sb)
	if !ok || route.Status != StatusRunning || route.Proxy.Socks != g.port {
		return false
	}
	key := s.liveGeoKey(bounded, sb, route)
	probe := s.probeSandboxProxyStrict(bounded, sb)
	after, ok := s.liveRoute(bounded, sb)
	if ok && after == route && bounded.Err() == nil && g.complete(sb, probe) {
		return true
	}
	// A slow first measurement must not leave the browser permanently
	// unverified. Bind only this empty cold-start record to its route.
	// A selector transition or failed rollback has no recovery marker.
	if ctx.Err() == nil && key != (liveGeoKey{}) {
		_ = g.deferBaseline(key)
	}
	return false
}
