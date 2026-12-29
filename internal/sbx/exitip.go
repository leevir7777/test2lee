package sbx

// exitip.go answers "what is the exit IP right now" for the workbench's
// always-visible status bar (the Claude-Cage cue: 出口 IP 实时显示). For a
// running sandbox the probe goes through the sandbox's own browser SOCKS port
// — the same path the browser and Claude use — and falls back to the egress
// check for a readable reason when the node is dead. Results are cached
// briefly so the page can poll every few seconds without paying for a fresh
// probe on every tick.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// ExitIPInfo is the live exit address of a sandbox or of an egress.
type ExitIPInfo struct {
	Diagnostics *NodeDiagnostics `json:"diagnostics,omitempty"`
	Attempts    int              `json:"attempts,omitempty"`
	DurationMS  int64            `json:"duration_ms,omitempty"`
	OK          bool             `json:"ok"`
	IP          string           `json:"ip,omitempty"`
	Country     string           `json:"country,omitempty"`
	CountryCode string           `json:"country_code,omitempty"`
	Region      string           `json:"region,omitempty"`
	City        string           `json:"city,omitempty"`
	Timezone    string           `json:"timezone,omitempty"`
	ASN         string           `json:"asn,omitempty"`
	Org         string           `json:"org,omitempty"`
	Label       string           `json:"label,omitempty"`
	SandboxID   string           `json:"sandbox_id,omitempty"`
	EgressID    string           `json:"egress_id,omitempty"`
	Source      string           `json:"source,omitempty"` // sandbox | sandbox-strict | direct_unverified | egress_node
	CheckedAt   string           `json:"checked_at,omitempty"`
	Error       string           `json:"error,omitempty"`
	// ErrorClass 是 P0-01 统一错误分类（auth_failed/dns_failed/tls_failed/
	// protocol_error/upstream_unreachable/proxy_absent/timeout/probe_unavailable）。
	ErrorClass string `json:"error_class,omitempty"`
	// Degraded/Status 明确区分“有 IP 但数据面未验证”和真正健康。
	Degraded            bool   `json:"degraded,omitempty"`
	Status              string `json:"status,omitempty"`
	ProxyKind           string `json:"proxy_kind,omitempty"`
	Endpoint            string `json:"endpoint,omitempty"`
	NextCheckAt         string `json:"next_check_at,omitempty"`
	ConsecutiveFailures int    `json:"consecutive_failures,omitempty"`
	Remediation         string `json:"remediation,omitempty"`
	// NodeReachable/NodeIP 只表示独立出口节点自身可达，绝不代表沙箱数据面 OK。
	NodeReachable bool   `json:"node_reachable,omitempty"`
	NodeIP        string `json:"node_ip,omitempty"`
	NodeSource    string `json:"node_source,omitempty"`
}

// LiveExitReport is GET /api/live-exit: the exit shown in the top bar and
// status bar, plus every sandbox's last known exit for the cards.
type LiveExitReport struct {
	Exit      ExitIPInfo            `json:"exit"`
	BySandbox map[string]ExitIPInfo `json:"by_sandbox"`
}

type exitCacheEntry struct {
	route      liveExitRoute
	pending    *liveExitRoute
	pendingGeo [sha256.Size]byte
	geo        *liveExitGeo
	node       [sha256.Size]byte
	info       ExitIPInfo
	expires    time.Time
}

const (
	exitSandboxTTL = 25 * time.Second
	exitEgressTTL  = 5 * time.Minute
	exitErrorTTL   = 15 * time.Second

	// ErrClassProxyUnverified 表示 guest 直连拿到了公网 IP，但没有经过
	// 显式认证代理，不能证明浏览器/终端/Claude 的代理数据面可用。
	ErrClassProxyUnverified = "proxy_unverified"
)

func exitCacheOf(s *Service) map[string]exitCacheEntry {
	if s.exitCache == nil {
		s.exitCache = map[string]exitCacheEntry{}
	}
	return s.exitCache
}

func (s *Service) cachedExit(key string) (ExitIPInfo, bool) {
	return s.cachedRouteExit(key, nil)
}

func (s *Service) cachedRouteExit(key string, node *[sha256.Size]byte) (ExitIPInfo, bool) {
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	if e, ok := exitCacheOf(s)[key]; ok && (node == nil || e.node == *node) && time.Now().Before(e.expires) {
		return e.info, true
	}
	return ExitIPInfo{}, false
}

// invalidateSandboxExit drops the cached live exit of one sandbox so the next
// read probes the new line instead of showing the previous line's IP.
func (s *Service) invalidateSandboxExit(id string) {
	if s == nil || id == "" {
		return
	}
	s.exitMu.Lock()
	delete(exitCacheOf(s), "sb:"+id)
	s.exitMu.Unlock()
}

func (s *Service) storeExit(key string, info ExitIPInfo) {
	s.storeRouteExit(key, info, [sha256.Size]byte{})
}

func (s *Service) storeRouteExit(key string, info ExitIPInfo, node [sha256.Size]byte) {
	ttl := exitSandboxTTL
	switch {
	case !info.OK && info.Error != "":
		ttl = exitErrorTTL
	case strings.HasPrefix(key, "sb:"):
		// 沙箱的实时出口永远只短缓存：即使这次是回退到出口探测的结果，
		// 换线后也要尽快重新探测，不能把旧线路的 IP 留存几分钟。
		ttl = exitSandboxTTL
	case info.Source == "egress" || info.Source == "egress_node":
		ttl = exitEgressTTL
	}
	s.exitMu.Lock()
	exitCacheOf(s)[key] = exitCacheEntry{node: node, info: info, expires: time.Now().Add(ttl)}
	s.exitMu.Unlock()
}

// exitProbeRunning marks key as being probed. It returns true when a probe is
// already in flight (the caller should skip starting another one).
func (s *Service) exitProbeRunning(key string) bool {
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	if s.exitInflight == nil {
		s.exitInflight = map[string]bool{}
	}
	if s.exitInflight[key] {
		return true
	}
	s.exitInflight[key] = true
	return false
}

func (s *Service) exitProbeDone(key string) {
	s.exitMu.Lock()
	delete(s.exitInflight, key)
	s.exitMu.Unlock()
}

// ExitIP probes the exit of one sandbox (or, when sandboxID is empty, one
// egress). With neither given it probes the workbench's primary sandbox, or
// the first egress when there is no sandbox.
func (s *Service) ExitIP(ctx context.Context, sandboxID, egressID string) (ExitIPInfo, error) {
	sandboxID, egressID = strings.TrimSpace(sandboxID), strings.TrimSpace(egressID)
	if sandboxID != "" {
		sb, err := s.get(sandboxID)
		if err != nil {
			return ExitIPInfo{}, err
		}
		return s.probeSandboxExit(ctx, sb), nil
	}
	if egressID != "" {
		return s.probeEgressExit(ctx, egressID), nil
	}
	sandboxes, _ := s.List()
	for _, sb := range sandboxes {
		if sb.Status == StatusRunning {
			return s.probeSandboxExit(ctx, sb), nil
		}
	}
	if len(sandboxes) > 0 {
		return s.probeSandboxExit(ctx, sandboxes[0]), nil
	}
	egresses, _ := s.ListEgresses()
	if len(egresses) > 0 {
		return s.probeEgressExit(ctx, egresses[0].ID), nil
	}
	return ExitIPInfo{CheckedAt: now(), Error: "还没有沙箱或出口"}, nil
}

// sandboxEgressID is the egress currently carrying the sandbox's traffic:
// its selected egress, or the first entry of its line pool.
func (s *Service) sandboxEgressID(sb *Sandbox) string {
	if sb == nil {
		return ""
	}
	if sb.CustomEgressID != "" {
		return sb.CustomEgressID
	}
	if pool, err := s.poolEgresses(sb); err == nil && len(pool) > 0 && pool[0] != nil {
		return pool[0].ID
	}
	return ""
}

const browserExitDiagnosticBudget = 26 * time.Second

type sandboxExitTiming struct {
	region                              bool
	budget, request, handshake, stagger time.Duration
	confirm                             bool
	manualBrowser                       bool
	switchRecoveryAfter                 time.Duration
	browserRecoveryAfter                time.Duration
}

// A stalled VLESS connection can be closed from upstream at ~16 seconds.
// A successful core redial then needs 2-3 more seconds. Give each read
// this opportunity within the old 22 s automatic node budget. Do not
// issue more requests, extend any caller deadline, or retry a rejection.
func xrayAdmissionTiming(ctx context.Context) sandboxExitTiming {
	const ceiling = 22 * time.Second
	remaining := ceiling
	if end, ok := ctx.Deadline(); ok {
		remaining = min(ceiling, max(time.Nanosecond, time.Until(end)))
	}
	return sandboxExitTiming{
		budget: remaining, request: remaining,
		handshake: min(21*time.Second, remaining),
		stagger:   min(1250*time.Millisecond, max(time.Nanosecond, remaining/4)),
	}
}

func switchExitTiming(_ context.Context) sandboxExitTiming {
	return sandboxExitTiming{
		budget: 14 * time.Second, request: 13 * time.Second,
		handshake: 11 * time.Second, stagger: 4 * time.Second,
	}
}

// A slow but valid echo can take 18 seconds to arrive. Give even the last
// provider that opportunity on a full diagnostic budget. Shorter caller
// deadlines still apply to every worker, including optional metadata.
func diagnosticExitTiming(ctx context.Context) sandboxExitTiming {
	remaining := browserExitDiagnosticBudget
	if end, ok := ctx.Deadline(); ok {
		remaining = min(remaining, max(time.Nanosecond, time.Until(end)))
	}
	return sandboxExitTiming{
		budget:    remaining,
		request:   min(24*time.Second, remaining),
		handshake: min(21*time.Second, remaining),
		stagger:   min(2500*time.Millisecond, max(time.Nanosecond, remaining/4)),
	}
}

// Only a user-requested browser comparison gets one additional independent
// echo if the usual providers stall. Leave room for a ~19 s reply without
// extending any parent deadline, handshake limit or per-request timeout.
func manualBrowserExitTiming(ctx context.Context) sandboxExitTiming {
	t := diagnosticExitTiming(ctx)
	t.stagger = min(t.stagger, 2*time.Second)
	t.manualBrowser = true
	return t
}

const slowManualExitBudget = 44 * time.Second

// Opening one browser needs only one valid response. Allow already started
// HTTPS reads to finish on a slow VLESS uplink. All four initial reads can
// stall in the same first ~16 s upstream connection window. Only a pending
// or timed-out manual check may use an independent host after that window.
func vlessBrowserOpenTiming(ctx context.Context) sandboxExitTiming {
	t := manualBrowserExitTiming(ctx)
	remaining := slowManualExitBudget
	if end, ok := ctx.Deadline(); ok {
		remaining = min(remaining, max(time.Nanosecond, time.Until(end)))
	}
	t.budget, t.request, t.handshake = remaining, remaining, remaining
	if remaining >= 20*time.Second {
		t.browserRecoveryAfter = 16 * time.Second
	}
	return t
}

// The three normal providers stay in flight. On slow manual VLESS switches
// we have observed a verified response after 34.8 s on the live route.
// Reserve a final window for independent verification without reissuing a
// request to the same provider. Never extend the caller's own deadline.
func manualVLESSSelectionTiming(ctx context.Context) sandboxExitTiming {
	t := xrayAdmissionTiming(ctx)
	remaining := slowManualExitBudget
	if end, ok := ctx.Deadline(); ok {
		remaining = min(remaining, max(time.Nanosecond, time.Until(end)))
	}
	t.budget, t.request, t.handshake = remaining, remaining, remaining
	t.confirm = true
	// The last provider must also have the observed ~35 s available.
	// Keep the initial three unchanged and avoid a burst on fast routes.
	t.switchRecoveryAfter = 7500 * time.Millisecond
	return t
}

func (timing sandboxExitTiming) measure(ctx context.Context, client *http.Client, m *nodeMeasurements) (exitInfo, int, error) {
	probe, cancel := context.WithTimeout(ctx, timing.budget)
	defer cancel()
	if timing.region {
		return readRegionSet(probe, client, timing, m)
	}
	return readExitSet(probe, client, timing, m)
}

// probeSandboxProxyStrict is the data-plane acceptance probe used before a
// line switch is committed. Unlike probeSandboxExit it:
//   - never returns a cached result;
//   - never falls back to probing the egress node on its own (an egress that
//     can reach the internet proves nothing about this sandbox's broken path);
//   - requires this running sandbox's own SOCKS port to carry the request.
//
// Failure means the candidate path is not usable, even if the node itself is
// healthy. The caller decides whether to roll back.
func (s *Service) probeSandboxProxyStrict(ctx context.Context, sb *Sandbox) ExitIPInfo {
	return s.probeCandidateExit(ctx, sb, false)
}

// Require independent connections before committing the running selector.
// Keep diagnostics and non-switch reads at their original request budget.
func (s *Service) probeLineSwitchCandidate(ctx context.Context, sb *Sandbox) ExitIPInfo {
	return s.probeCandidateExit(ctx, sb, true)
}

func (s *Service) probeCandidateExit(ctx context.Context, sb *Sandbox, confirm bool) ExitIPInfo {
	return s.probeSelectionWithPolicy(ctx, sb, confirm, false)
}

func (s *Service) probeManualLineSwitch(ctx context.Context, sb *Sandbox) ExitIPInfo {
	info := s.probeSelectionWithPolicy(ctx, sb, true, true)
	if !info.OK {
		if v := lineVerification(info); v != nil {
			info.Error += fmt.Sprintf("（检测 %d 站，有效回复 %d 站，TLS 握手超时 %d 站，用时 %d 毫秒）", v.Attempts, v.Valid, v.TLSTimeouts, v.DurationMS)
		}
	}
	return info
}

func (s *Service) probeSelectionWithPolicy(ctx context.Context, sb *Sandbox, confirm, manual bool) ExitIPInfo {
	timing := switchExitTiming
	// Select by the candidate, not the old persisted selection. The caller
	// may still be verifying the new live route before committing it.
	if sb != nil && sb.CustomEgressID != "" && s.Store != nil && ctx.Err() == nil {
		if node, err := s.Store.GetEgress(sb.CustomEgressID); err == nil && node != nil && isVLESSLink(node.NodeLink) {
			timing = xrayAdmissionTiming
			if manual && confirm {
				timing = manualVLESSSelectionTiming
			}
		}
	}
	return s.probeSandboxProxyWithTiming(ctx, sb, func(ctx context.Context) sandboxExitTiming {
		t := timing(ctx)
		t.confirm = confirm
		return t
	})
}

// The browser comparison always obtains its baseline through this sandbox.
func (s *Service) probeSandboxProxyDiagnostic(ctx context.Context, sb *Sandbox) ExitIPInfo {
	return s.measureSandboxProxyBaseline(ctx, sb, manualBrowserExitTiming)
}

// Status polling and scheduled surface checks retain the three-provider plan.
func (s *Service) probeSandboxProxyRoutine(ctx context.Context, sb *Sandbox) ExitIPInfo {
	return s.measureSandboxProxyBaseline(ctx, sb, diagnosticExitTiming)
}

func (s *Service) measureSandboxProxyBaseline(ctx context.Context, sb *Sandbox, schedule func(context.Context) sandboxExitTiming) ExitIPInfo {
	return s.measureSandboxProxyBaselineWithin(ctx, sb, schedule, browserExitDiagnosticBudget)
}

func (s *Service) measureSandboxProxyBaselineWithin(ctx context.Context, sb *Sandbox, schedule nodeExitSchedule, budget time.Duration) ExitIPInfo {
	probe, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	resume := s.resumeGuard(probe, sb)
	info := s.probeSandboxProxyWithTiming(probe, sb, schedule)
	if resume != nil {
		resume(info)
	}
	return info
}

func (s *Service) probeSandboxProxyWithTiming(ctx context.Context, sb *Sandbox, schedule func(context.Context) sandboxExitTiming) (info ExitIPInfo) {
	if ctx.Err() != nil {
		return unconfirmedSandboxExit(sb, ctx.Err())
	}
	start := time.Now()
	info = ExitIPInfo{SandboxID: sb.ID, EgressID: sandboxEgressIDOr(sb), Label: sb.EgressLabel, Source: "sandbox-strict", CheckedAt: now()}
	defer func() {
		info.DurationMS = time.Since(start).Milliseconds()
		if info.OK {
			info.Degraded = false
			info.Status = "healthy"
			return
		}
		info.Degraded = true
		if info.Status == "" {
			info.Status = "degraded"
		}
		if info.Remediation == "" {
			info.Remediation = rc7RemediationForErrorClass(info.ErrorClass)
		}
	}()
	if sb.Status != StatusRunning {
		info.ErrorClass = ErrClassUnavailable
		info.Error = "path_failed: 沙箱未运行，无法验证真实代理通路"
		return info
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil || ports.BrowserSocks <= 0 {
		info.ErrorClass = ErrClassProxyAbsent
		info.Error = "path_failed: 沙箱代理端口未配置"
		return info
	}
	info.ProxyKind = "socks5"
	info.Endpoint = net.JoinHostPort("127.0.0.1", strconv.Itoa(ports.BrowserSocks))
	if !portsOpen(ports.BrowserSocks) {
		info.ErrorClass = ErrClassProxyAbsent
		info.Error = "path_failed: 沙箱代理端口未监听"
		return info
	}
	if ctx.Err() != nil {
		return unconfirmedSandboxExit(sb, ctx.Err())
	}
	identity := s.liveProxy(sb)
	if identity.Socks != ports.BrowserSocks || s.verifyLaunchRoute(sb, ports) != nil {
		info.ErrorClass = ErrClassProxyUnverified
		info.Error = "path_failed: 沙箱代理端口归属或所选线路未通过核对"
		return info
	}
	dialer, derr := proxy.SOCKS5("tcp", info.Endpoint, nil, proxy.Direct)
	if derr != nil {
		info.ErrorClass = ErrClassProtocol
		info.Error = "path_failed: 沙箱代理拨号器初始化失败：" + derr.Error()
		return info
	}
	// Route ownership checks also consume the caller's time. Derive the
	// fallback spacing just before sending the first diagnostic request.
	timing := schedule(ctx)
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:         dialer.(proxy.ContextDialer).DialContext,
			TLSHandshakeTimeout: timing.handshake,
			DisableKeepAlives:   true,
		},
		Timeout: timing.request,
	}
	var m nodeMeasurements
	ei, attempts, qerr := timing.measure(ctx, client, &m)
	info.Diagnostics = m.snapshot(false, qerr)
	info.Attempts = attempts
	if ctx.Err() != nil {
		info.ErrorClass = ErrClassCancelled
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			info.ErrorClass = ErrClassTimeout
		}
		info.Error = "path_failed: 出口检查已取消或超时"
		return info
	}
	if qerr != nil || ei.IP == "" {
		// A persistent engine log contains unrelated requests and previous
		// sessions. It cannot diagnose this particular sandbox measurement.
		if errors.Is(qerr, errConflictingExit) || errors.Is(qerr, errSingleExit) {
			info.ErrorClass = ErrClassProxyUnverified
			info.Error = "path_failed: " + qerr.Error()
			return info
		}
		msg := "沙箱真实代理通路不可用"
		if qerr != nil {
			msg = friendlyProxyFailure("", qerr)
		}
		info.ErrorClass = classifyProxyTransportError(qerr, "")
		info.Error = "path_failed: " + msg
		return info
	}
	if s.verifyLaunchRoute(sb, ports) != nil || s.liveProxy(sb) != identity || ctx.Err() != nil {
		info.ErrorClass = ErrClassProxyUnverified
		info.Error = "path_failed: 检测期间线路或代理归属发生变化"
		return info
	}
	applyExitIPInfo(&info, ei)
	info.OK = true
	info.Degraded = false
	info.Status = "healthy"
	info.Error = ""
	info.ErrorClass = ""
	return info
}

// Live status and manual strict checks use the same authenticated route.
// Only the former can cache an answer or report independent node health.
func (s *Service) probeSandboxExit(ctx context.Context, sb *Sandbox) ExitIPInfo {
	if ctx == nil {
		ctx = context.Background()
	}
	if cached, ok := s.currentSandboxExit(ctx, sb); ok {
		return cached
	}
	ticket, ok := s.beginExitRead(ctx, sb)
	if !ok {
		return unconfirmedSandboxExit(sb, ctx.Err())
	}
	info := ExitIPInfo{SandboxID: sb.ID, EgressID: sb.CustomEgressID, Label: sb.EgressLabel, CheckedAt: now(), Status: rc7StatusNotVerified, ErrorClass: ErrClassUnavailable}
	// A secondary node observation shares the diagnostic deadline. The
	// original caller still owns publication of a timeout result.
	work, cancel := context.WithTimeout(ctx, browserExitDiagnosticBudget)
	defer cancel()
	if sb.Status == StatusRunning {
		info = s.probeSandboxProxyRoutine(work, sb)
	} else if sb.Status == StatusStopped {
		info.Error = "沙箱未运行"
	} else {
		info.Error = "沙箱尚未就绪"
	}
	// Keep a secondary node check separate from the failed surface. Do not
	// let a missing, stale or unowned sandbox route trigger a direct request.
	if !info.OK && work.Err() == nil && info.ErrorClass != ErrClassProxyUnverified && (sb.Status == StatusStopped || sb.Status == StatusRunning) {
		if id := s.sandboxEgressID(sb); id != "" {
			node := s.probeEgressExit(work, id)
			if node.EgressID == id && node.OK {
				info.NodeReachable, info.NodeIP, info.NodeSource = true, node.IP, node.Source
			}
		}
	}
	result, published := s.publishExitRead(ctx, sb, ticket, info)
	if !published {
		return unconfirmedSandboxExit(sb, ctx.Err())
	}
	return result
}

func sandboxEgressIDOr(sb *Sandbox) string {
	if sb == nil {
		return ""
	}
	return sb.CustomEgressID
}

func applyExitIPInfo(info *ExitIPInfo, ei exitInfo) {
	info.IP, info.Country, info.CountryCode = ei.IP, ei.Country, ei.CountryCode
	info.Region, info.City, info.Timezone = ei.Region, ei.City, ei.Timezone
	info.ASN, info.Org = ei.ASN, ei.Org
}

// Manual checks bypass both positive and negative monitor caches.
type freshEgressProbeKey struct{}

func cancelledExitProbe(id string, err error) ExitIPInfo {
	info := ExitIPInfo{EgressID: id, Source: "egress_node", CheckedAt: now(), Error: "出口检测已取消", ErrorClass: ErrClassCancelled}
	if err == context.DeadlineExceeded {
		info.Error = "出口检测超时"
		info.ErrorClass = ErrClassTimeout
	}
	return info
}

func (s *Service) nodeProbeSnapshot(id string) ([sha256.Size]byte, *Egress, error) {
	eg, err := s.Store.GetEgress(id)
	if err != nil {
		if rc7EgressNodeProbeHook != nil && errors.Is(err, ErrNotFound) {
			return [sha256.Size]byte{}, &Egress{ID: id}, nil
		}
		return [sha256.Size]byte{}, nil, err
	}
	// A cached node result must also survive edits made by another process.
	// Keep only the local digest in the cache, never the share link.
	digest := sha256.Sum256([]byte(eg.CreatedAt + "\x00" + eg.Name + "\x00" + eg.NodeLink + "\x00" + eg.ProxyConfigJSON))
	return digest, eg, nil
}

func (s *Service) probeEgressExit(ctx context.Context, egressID string) ExitIPInfo {
	key := "eg:" + egressID
	if ctx.Err() != nil {
		return cancelledExitProbe(egressID, ctx.Err())
	}
	node, egress, lookupErr := s.nodeProbeSnapshot(egressID)
	if lookupErr != nil {
		return ExitIPInfo{EgressID: egressID, Source: "egress_node", CheckedAt: now(), Error: "无法读取待检测的出口"}
	}
	finish := func(info ExitIPInfo) ExitIPInfo {
		if ctx.Err() != nil {
			return cancelledExitProbe(egressID, ctx.Err())
		}
		if current, _, err := s.nodeProbeSnapshot(egressID); err != nil || current != node {
			return ExitIPInfo{EgressID: egressID, Source: "egress_node", CheckedAt: now(), Error: "出口已变化，请重新检测"}
		}
		s.storeRouteExit(key, info, node)
		return info
	}
	fresh, _ := ctx.Value(freshEgressProbeKey{}).(bool)
	if !fresh {
		if info, ok := s.cachedRouteExit(key, &node); ok {
			return info
		}
	} else {
		if s.exitProbeRunning("manual:" + key) {
			return ExitIPInfo{EgressID: egressID, Source: "egress_node", CheckedAt: now(), Error: "该出口正在检测，请稍候"}
		}
		defer s.exitProbeDone("manual:" + key)
	}
	// Use the same snapshot for policy, probe and cache validation. A manual
	// refresh only extends the measurement window for a VLESS node.
	budget, xray := nodeDiagnosticPlan(egress, fresh)
	pctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if rc7EgressNodeProbeHook != nil {
		info := rc7EgressNodeProbeHook(pctx, s, egressID)
		if pctx.Err() != nil {
			return cancelledExitProbe(egressID, pctx.Err())
		}
		if info.EgressID == "" {
			info.EgressID = egressID
		}
		if info.Source == "" {
			info.Source = "egress_node"
		}
		if info.CheckedAt == "" {
			info.CheckedAt = now()
		}
		return finish(info)
	}
	info := ExitIPInfo{EgressID: egressID, Source: "egress_node", CheckedAt: now(), Label: egress.Name}
	start := time.Now()
	res, err := s.checkLoadedEgress(pctx, egress, xray, diagnosticExitTiming, diagnosticExitTiming)
	if pctx.Err() != nil {
		return cancelledExitProbe(egressID, pctx.Err())
	}
	info.DurationMS = time.Since(start).Milliseconds()
	info.Attempts = res.Attempts
	info.Diagnostics = res.Diagnostics
	if err != nil {
		info.Error = "出口检测失败：" + err.Error()
		return finish(info)
	}
	info.CheckedAt = res.CheckedAt
	if info.CheckedAt == "" {
		info.CheckedAt = now()
	}
	info.IP, info.Country, info.CountryCode = res.IP, res.Country, res.CountryCode
	info.Region, info.City, info.Timezone = res.Region, res.City, res.Timezone
	info.ASN, info.Org = res.ASN, res.Organization
	info.OK = res.OK && publicGuardIP(res.IP) != ""
	info.ErrorClass = res.ErrorClass
	if !info.OK {
		info.Error = res.Error
		if info.Error == "" {
			info.Error = "出口未响应"
		}
		if info.ErrorClass == "" {
			info.ErrorClass = ErrClassUpstream
		}
	}
	return finish(info)
}

func isTwoLetterCountry(s string) bool {
	if len(s) != 2 {
		return false
	}
	for _, r := range s {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}

// LiveExit is GET /api/live-exit. It probes the requested (or primary)
// sandbox with a short hard deadline, triggers background refreshes for the
// other running sandboxes, and returns immediately — never waiting on slow or
// dead nodes.
func (s *Service) LiveExit(ctx context.Context, sandboxID string) (LiveExitReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	report := LiveExitReport{BySandbox: map[string]ExitIPInfo{}}
	sandboxes, err := s.listContext(ctx, true)
	if err != nil {
		return report, err
	}
	byID := map[string]*Sandbox{}
	for _, sb := range sandboxes {
		byID[sb.ID] = sb
	}
	primaryID := strings.TrimSpace(sandboxID)
	var primary *Sandbox
	if primaryID != "" {
		primary = byID[primaryID]
		if primary == nil {
			return report, ErrNotFound
		}
	} else {
		for _, sb := range sandboxes {
			if sb.Status == StatusRunning {
				primary = sb
				break
			}
		}
		if primary == nil && len(sandboxes) > 0 {
			primary = sandboxes[0]
		}
	}
	if primary != nil {
		key := "sb:" + primary.ID
		if cached, ok := s.currentSandboxExit(ctx, primary); ok {
			report.Exit = cached
		} else {
			startProbe := func() chan ExitIPInfo {
				if s.exitProbeRunning(key) {
					return nil
				}
				ch := make(chan ExitIPInfo, 1)
				pc := *primary
				go func() {
					defer s.exitProbeDone(key)
					pctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					ch <- s.probeSandboxExit(pctx, &pc)
				}()
				return ch
			}
			if ch := startProbe(); ch != nil {
				select {
				case got := <-ch:
					report.Exit = got
				case <-time.After(2500 * time.Millisecond):
					// 仍在探测：空 Error 表示「检测中」；后台探测结束后写入缓存。
					report.Exit = ExitIPInfo{SandboxID: primary.ID, EgressID: sandboxEgressIDOr(primary), Label: primary.EgressLabel, CheckedAt: now()}
				case <-ctx.Done():
					report.Exit = ExitIPInfo{SandboxID: primary.ID, CheckedAt: now()}
				}
			} else {
				report.Exit = ExitIPInfo{SandboxID: primary.ID, EgressID: sandboxEgressIDOr(primary), Label: primary.EgressLabel, CheckedAt: now()}
			}
		}
	} else if egresses, _ := s.ListEgresses(); len(egresses) > 0 {
		report.Exit = s.probeEgressExit(ctx, egresses[0].ID)
	} else {
		report.Exit = ExitIPInfo{CheckedAt: now(), Error: "还没有沙箱或出口"}
	}

	// Refresh stale running sandboxes in the background without blocking the
	// response; at most two probes at a time.
	sem := make(chan struct{}, 2)
	for _, sb := range sandboxes {
		if primary != nil && sb.ID == primary.ID {
			continue
		}
		if sb.Status != StatusRunning {
			continue
		}
		if cached, fresh := s.currentSandboxExit(ctx, sb); fresh {
			report.BySandbox[sb.ID] = cached
			continue
		}
		if s.exitProbeRunning("sb:" + sb.ID) {
			continue
		}
		sbCopy := sb
		go func() {
			defer s.exitProbeDone("sb:" + sbCopy.ID)
			select {
			case sem <- struct{}{}:
			default:
				return
			}
			defer func() { <-sem }()
			bg, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			s.probeSandboxExit(bg, sbCopy)
		}()
	}

	if primary != nil && report.Exit.SandboxID == primary.ID && primary.Status == StatusRunning && (report.Exit.OK || report.Exit.Error != "") {
		report.BySandbox[primary.ID] = report.Exit
	}
	return report, nil
}
