package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	exitMonitorStateKey  = "exit_monitor_state"
	exitCheckIntervalKey = "exit_check_interval_sec"

	defaultExitCheckIntervalSec = 180
	minExitCheckIntervalSec     = 60
	maxExitCheckIntervalSec     = 3600

	rc7SurfaceBrowser       = "browser"
	rc7SurfaceTerminal      = "terminal"
	rc7SurfaceClaudeCLI     = "claude-cli"
	rc7SurfaceClaudeDesktop = "claude-desktop"

	rc7StatusHealthy         = "healthy"
	rc7StatusDegraded        = "degraded"
	rc7StatusUnknown         = "unknown"
	rc7StatusNotVerified     = "not_verified"
	rc7ErrorNotRunning       = "not_running"
	rc7SourceGuestProxy      = "guest_authenticated_proxy"
	rc7SourceClaudePreflight = "claude_ai_preflight"
)

// ExitSurfaceStatus is one of the four egress surfaces. A successful IP is
// only accepted when that surface's own data plane was strictly verified.
type ExitSurfaceStatus struct {
	GuestIssue          string                `json:"guest_issue,omitempty"`
	Diagnostics         *NodeDiagnostics      `json:"diagnostics,omitempty"`
	DurationMS          int64                 `json:"duration_ms,omitempty"`
	Transport           *ClaudeProbeTransport `json:"transport,omitempty"`
	IPErrorClass        string                `json:"ip_error_class,omitempty"`
	IPAttempts          int                   `json:"ip_attempts,omitempty"`
	IPReads             []GuestIPAttempt      `json:"ip_reads,omitempty"`
	APIHTTPStatus       int                   `json:"api_http_status,omitempty"`
	ClientTimezone      string                `json:"client_timezone,omitempty"`
	ClientPID           int                   `json:"client_pid,omitempty"`
	ClientStartedMS     int64                 `json:"client_started_ms,omitempty"`
	ClientRoute         *ClientRouteStats     `json:"client_route,omitempty"`
	LaunchSample        *DesktopLaunchSample  `json:"launch_sample,omitempty"`
	Attempts            int                   `json:"attempts,omitempty"`
	FirstErrorClass     string                `json:"first_error_class,omitempty"`
	MatchedConnections  int                   `json:"matched_connections,omitempty"`
	ClientLocale        string                `json:"client_locale,omitempty"`
	ID                  string                `json:"id"`
	Label               string                `json:"label"`
	OK                  bool                  `json:"ok"`
	Degraded            bool                  `json:"degraded"`
	Status              string                `json:"status"`
	IP                  string                `json:"ip,omitempty"`
	Geo                 string                `json:"geo,omitempty"`
	EgressID            string                `json:"egress_id,omitempty"`
	EgressLabel         string                `json:"egress_label,omitempty"`
	Source              string                `json:"source,omitempty"`
	ProxyKind           string                `json:"proxy_kind,omitempty"`
	Endpoint            string                `json:"endpoint,omitempty"`
	CheckedAt           string                `json:"checked_at,omitempty"`
	NextCheckAt         string                `json:"next_check_at,omitempty"`
	Error               string                `json:"error,omitempty"`
	ErrorClass          string                `json:"error_class,omitempty"`
	ConsecutiveFailures int                   `json:"consecutive_failures"`
	Remediation         string                `json:"remediation,omitempty"`
	LastIP              string                `json:"last_ip,omitempty"`
	LastGeo             string                `json:"last_geo,omitempty"`
	LastSuccessAt       string                `json:"last_success_at,omitempty"`
	Stale               bool                  `json:"stale,omitempty"`
}

// An aggregate address requires fresh, matching browser, terminal and CLI
// evidence. Desktop has no independent address and can be idle.
type ExitSandboxReport struct {
	WebOnly             bool                         `json:"web_only,omitempty"`
	AddressState        string                       `json:"address_state,omitempty"`
	RecoveredAfterRetry bool                         `json:"recovered_after_retry,omitempty"`
	SampleOrder         int64                        `json:"sample_order,omitempty"`
	SampleStarted       string                       `json:"sample_started,omitempty"`
	CheckedLocale       string                       `json:"checked_locale,omitempty"`
	CheckedTimezone     string                       `json:"checked_timezone,omitempty"`
	RouteRevision       int                          `json:"route_revision,omitempty"`
	SandboxID           string                       `json:"sandbox_id"`
	Name                string                       `json:"name,omitempty"`
	OK                  bool                         `json:"ok"`
	Degraded            bool                         `json:"degraded"`
	Status              string                       `json:"status"`
	IP                  string                       `json:"ip,omitempty"`
	Geo                 string                       `json:"geo,omitempty"`
	EgressID            string                       `json:"egress_id,omitempty"`
	EgressLabel         string                       `json:"egress_label,omitempty"`
	Source              string                       `json:"source,omitempty"`
	ProxyKind           string                       `json:"proxy_kind,omitempty"`
	Endpoint            string                       `json:"endpoint,omitempty"`
	CheckedAt           string                       `json:"checked_at,omitempty"`
	NextCheckAt         string                       `json:"next_check_at,omitempty"`
	Error               string                       `json:"error,omitempty"`
	ErrorClass          string                       `json:"error_class,omitempty"`
	ConsecutiveFailures int                          `json:"consecutive_failures"`
	Remediation         string                       `json:"remediation,omitempty"`
	Surfaces            map[string]ExitSurfaceStatus `json:"surfaces"`
}

// ExitMonitorReport is the unified GET/POST response. BySandbox carries the
// per-sandbox surface map; Surfaces is the same surface map flattened for
// callers that only want the selected sandbox's surface dictionary.
type ExitMonitorReport struct {
	IntervalSec int                          `json:"interval_sec"`
	Enabled     bool                         `json:"enabled"`
	CheckedAt   string                       `json:"checked_at,omitempty"`
	NextCheckAt string                       `json:"next_check_at,omitempty"`
	BySandbox   map[string]ExitSandboxReport `json:"by_sandbox"`
	Surfaces    map[string]ExitSurfaceStatus `json:"surfaces,omitempty"`
}

type rc7ExitMonitorHandle struct {
	cancel context.CancelFunc
	reset  chan struct{}
}

var (
	rc7MonitorStateMu sync.Mutex
	rc7MonitorStarts  sync.Map // *Service -> *rc7ExitMonitorHandle

	// Test seams. Production keeps the real guest/runtime/desktop paths.
	rc7GuestHostHook       func(*Service, *Sandbox) (string, error)
	rc7GuestEgressHook     func(context.Context, *Service, *Sandbox) ExitSurfaceStatus
	rc7BrowserExitHook     func(context.Context, *Service, *Sandbox) ExitIPInfo
	rc7AIProbeHook         func(context.Context, *Service, *Sandbox) *ClaudeNetworkProbe
	rc7DesktopRunningHook  func(*Service, string) bool
	rc7EgressNodeProbeHook func(context.Context, *Service, string) ExitIPInfo
	rc7GeoLookupHook       func(context.Context, *ExitIPInfo)
)

func rc7SurfaceDefinitions() []struct{ ID, Label string } {
	return []struct{ ID, Label string }{
		{rc7SurfaceBrowser, "浏览器"},
		{rc7SurfaceTerminal, "终端"},
		{rc7SurfaceClaudeCLI, "Claude Code CLI"},
		{rc7SurfaceClaudeDesktop, "Claude Desktop"},
	}
}

func rc7FormatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func rc7NextCheck(now time.Time, intervalSec int) string {
	return rc7FormatTime(now.Add(time.Duration(intervalSec) * time.Second))
}

func rc7RemediationForErrorClass(class string) string {
	switch class {
	case ErrClassAuth:
		return "检查 guest 代理用户名/密码及 Claude 专用代理凭据；凭据更新后重启代理或重新写入 guest 代理环境。"
	case ErrClassAuthRequired:
		return "代理要求认证但未提供凭据；检查 guestProxySpec 的用户名/密码。"
	case ErrClassProxyAbsent:
		return "沙箱代理端口未监听或未分配；重启沙箱/代理内核，并确认 VMSocks/BrowserSocks 端口记录存在。"
	case ErrClassDNS:
		return "代理上游 DNS 解析失败；检查节点配置、DNS 与订阅有效性。"
	case ErrClassTLS:
		return "TLS 握手失败；检查节点证书、SNI、Reality/传输配置及系统时间。"
	case ErrClassTimeout:
		return "探测超时；检查节点延迟、跨洋链路与代理内核日志，必要时切换线路。"
	case ErrClassUpstream, ErrClassResponseMismatch:
		return "上游节点或受控响应异常；查看代理内核日志并切换节点/线路后重新检查。"
	case ErrClassProtocol:
		return "代理协议应答异常；确认内核版本、入站协议与客户端配置一致。"
	case ErrClassCancelled:
		return "探测被取消；重新发起立即检查。"
	case ErrClassUnavailable:
		return "沙箱未运行、guest 无法执行或运行时不可用；启动沙箱后再检查。"
	case ErrClassProxyUnverified:
		return "当前只证明 guest 能直连公网，未证明显式代理数据面可用；请检查 -x/--noproxy 与代理认证配置，不要把直连 IP 当作线路出口。"
	case rc7ErrorNotRunning:
		return "Claude Desktop 进程未运行；启动 Desktop 后再验证其 BrowserSocks 数据面。"
	default:
		return "检查沙箱代理、节点可用性与代理内核日志；修复后点击“立即检查出口”。"
	}
}

func rc7GeoText(info *ExitIPInfo) string {
	if info == nil {
		return ""
	}
	parts := []string{}
	for _, v := range []string{info.CountryCode, info.Country, info.Region, info.City} {
		if v = strings.TrimSpace(v); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

func rc7CopyGeo(dst *ExitSurfaceStatus, src *ExitIPInfo) {
	if dst == nil || src == nil {
		return
	}
	dst.Geo = rc7GeoText(src)
}

// ExitCheckIntervalSec reads and clamps the configured monitor interval.
// Invalid or absent settings fall back to 180 seconds.
func (s *Service) ExitCheckIntervalSec() int {
	const fallback = defaultExitCheckIntervalSec
	if s == nil || s.Store == nil {
		return fallback
	}
	raw, err := s.Store.Setting(exitCheckIntervalKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return fallback
	}
	var n int
	if _, err := fmt.Sscanf(strings.TrimSpace(raw), "%d", &n); err != nil {
		return fallback
	}
	if n < minExitCheckIntervalSec {
		return minExitCheckIntervalSec
	}
	if n > maxExitCheckIntervalSec {
		return maxExitCheckIntervalSec
	}
	return n
}

func rc7MonitorRunning() bool {
	active := false
	rc7MonitorStarts.Range(func(_, _ any) bool {
		active = true
		return false
	})
	return active
}

func (s *Service) exitMonitorStateRaw() (report ExitMonitorReport, err error) {
	report = ExitMonitorReport{
		IntervalSec: s.ExitCheckIntervalSec(),
		BySandbox:   map[string]ExitSandboxReport{},
	}
	defer func() { report.Enabled = rc7MonitorRunning() }()
	if s == nil || s.Store == nil {
		return report, nil
	}
	raw, settingErr := s.Store.Setting(exitMonitorStateKey)
	if settingErr != nil || strings.TrimSpace(raw) == "" {
		return report, nil
	}
	if unmarshalErr := json.Unmarshal([]byte(raw), &report); unmarshalErr != nil {
		report = ExitMonitorReport{IntervalSec: s.ExitCheckIntervalSec(), BySandbox: map[string]ExitSandboxReport{}}
		return report, nil
	}
	if report.BySandbox == nil {
		report.BySandbox = map[string]ExitSandboxReport{}
	}
	// Startup samples are live, response-only annotations. Never import
	// evidence from a persisted report, including one from an older build.
	for _, item := range report.BySandbox {
		for key, surface := range item.Surfaces {
			if surface.LaunchSample != nil {
				surface.LaunchSample = nil
				item.Surfaces[key] = surface
			}
		}
	}
	report.IntervalSec = s.ExitCheckIntervalSec()
	return report, nil
}

// GetExitMonitorReport returns persisted monitor state. It never performs a
// network probe.
func (s *Service) GetExitMonitorReport() ExitMonitorReport {
	rc7MonitorStateMu.Lock()
	defer rc7MonitorStateMu.Unlock()
	report, _ := s.exitMonitorStateRaw()
	// A report from another route, or a stopped sandbox, must never lend
	// its previous client, address or success badge to the current route.
	report.Surfaces = nil
	for id, item := range report.BySandbox {
		sb, e := s.Store.GetSandbox(id)
		if e != nil || item.WebOnly != sb.webOnly() {
			delete(report.BySandbox, id)
			continue
		}
		desktop := item.Surfaces[rc7SurfaceClaudeDesktop]
		cli := item.Surfaces[rc7SurfaceClaudeCLI]
		legacyCLI := cli.OK && (cli.Source != rc7SourceClaudePreflight || cli.APIHTTPStatus < 100)
		if legacyCLI || sb.Locale != item.CheckedLocale || sb.Timezone != item.CheckedTimezone || sb.Status != StatusRunning || sb.CustomEgressID != item.EgressID || item.RouteRevision != s.Store.lineRevisionCounter(id) || desktop.IP != "" || desktop.LastIP != "" || (desktop.OK && desktop.ClientRoute == nil) {
			report.BySandbox[id] = ExitSandboxReport{SandboxID: id, Name: sb.Name, Status: rc7StatusNotVerified, EgressID: sb.CustomEgressID, EgressLabel: sb.EgressLabel, Surfaces: map[string]ExitSurfaceStatus{}, Error: "沙箱设置或线路状态已变化，请重新检查。"}
			continue
		}
		if sb.webOnly() {
			continue
		}
		// Older builds counted lifetime bytes. Do not describe those values
		// as new traffic or discard the other surfaces in the same report.
		desktop, discarded := s.reviewDesktopSample(context.Background(), sb, desktop, desktopWindowState)
		if desktop.ID == rc7SurfaceClaudeDesktop {
			item.Surfaces[rc7SurfaceClaudeDesktop] = desktop
		}
		route := desktop.ClientRoute
		legacyBytes := route != nil && !route.DeltaOnly && (desktop.OK || route.Verified || route.Received > 0 || desktop.MatchedConnections > 0)
		if legacyBytes {
			route.Received, route.Verified = 0, false
			desktop.OK, desktop.MatchedConnections = false, 0
			if !desktop.Degraded && desktop.Status != rc7StatusDegraded {
				desktop.Status, desktop.ErrorClass = rc7StatusNotVerified, ErrClassProxyUnverified
				desktop.Error = "旧版客户端流量未区分历史回包，请重新检查线路。"
			}
			item.Surfaces[rc7SurfaceClaudeDesktop] = desktop
		}
		if discarded || legacyBytes || (item.AddressState == "" && len(item.Surfaces) != 0) {
			stamp, e := time.Parse(time.RFC3339Nano, item.CheckedAt)
			if e != nil {
				delete(report.BySandbox, id)
				continue
			}
			revised := rc7OverallReport(sb, item.Surfaces, report.IntervalSec, stamp)
			revised.RouteRevision = item.RouteRevision
			revised.SampleStarted = item.SampleStarted
			revised.SampleOrder = item.SampleOrder
			report.BySandbox[id] = revised
		}
	}
	now := time.Now().UTC()
	if report.CheckedAt == "" {
		report.CheckedAt = rc7FormatTime(now)
	}
	if report.NextCheckAt == "" {
		report.NextCheckAt = rc7NextCheck(now, report.IntervalSec)
	}
	s.attachDesktopLaunchSamples(&report)
	return report
}

// wall clocks can have equal ticks, or move backwards. Allocate the order
// in the shared local DB before any probes, including across CLI/GUI processes.
const monitorOrderSQL = `INSERT INTO settings (key,value,updated_at) VALUES ('exit_monitor_sequence','1',?)
    ON CONFLICT(key) DO UPDATE SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT),updated_at=excluded.updated_at
    RETURNING CAST(value AS INTEGER)`

func (s *Store) nextMonitorOrder(ctx context.Context) (int64, error) {
	if err := s.beginStateWrite(); err != nil {
		return 0, err
	}
	defer s.endStateWrite()
	var order int64
	err := s.db.QueryRowContext(ctx, monitorOrderSQL, now()).Scan(&order)
	if err == nil && order <= 0 {
		err = errors.New("出口检测序号无效")
	}
	return order, err
}

func rc7PreviousSurface(report ExitSandboxReport, id string) ExitSurfaceStatus {
	if report.Surfaces == nil {
		return ExitSurfaceStatus{}
	}
	return report.Surfaces[id]
}

// mergeExitSurface preserves the last successful IP/geo and consecutive
// failure count. A not-running/unknown result does not increment failures.
func mergeExitSurface(prev ExitSurfaceStatus, cur ExitSurfaceStatus, intervalSec int, checked time.Time) ExitSurfaceStatus {
	if cur.ID == rc7SurfaceClaudeCLI && prev.Source != rc7SourceClaudePreflight {
		prev = ExitSurfaceStatus{}
	}
	if cur.ID == rc7SurfaceClaudeDesktop {
		if prev.ClientPID != cur.ClientPID || prev.ClientStartedMS != cur.ClientStartedMS {
			prev = ExitSurfaceStatus{}
		}
		// Remove any IP copied by an older version, even when this sample is idle.
		prev.IP, prev.Geo, prev.LastIP, prev.LastGeo = "", "", "", ""
		cur.IP, cur.Geo, cur.LastIP, cur.LastGeo = "", "", "", ""
	}
	cur.CheckedAt = rc7FormatTime(checked)
	cur.NextCheckAt = rc7NextCheck(checked, intervalSec)
	if cur.Success() {
		cur.ConsecutiveFailures = 0
		cur.Stale = false
		if cur.IP != "" {
			cur.LastIP = cur.IP
			cur.LastGeo = cur.Geo
			cur.LastSuccessAt = cur.CheckedAt
		} else if prev.LastIP != "" {
			cur.IP = prev.LastIP
			cur.Geo = prev.LastGeo
			cur.LastIP = prev.LastIP
			cur.LastGeo = prev.LastGeo
			cur.LastSuccessAt = prev.LastSuccessAt
			cur.Stale = true
		}
		if cur.Status == "" {
			cur.Status = rc7StatusHealthy
		}
		cur.Degraded = false
		return cur
	}

	if cur.Status == rc7StatusNotVerified || cur.ErrorClass == rc7ErrorNotRunning || cur.ErrorClass == ErrClassUnavailable {
		// Optional/stopped surfaces remain unknown, but do not erase the last
		// verified address or turn an unavailable runtime into a failure
		// streak.
		cur.ConsecutiveFailures = prev.ConsecutiveFailures
		if cur.IP == "" {
			cur.IP = prev.LastIP
		}
		if cur.Geo == "" {
			cur.Geo = prev.LastGeo
		}
		if cur.LastIP == "" {
			cur.LastIP = prev.LastIP
		}
		if cur.LastGeo == "" {
			cur.LastGeo = prev.LastGeo
		}
		if cur.LastSuccessAt == "" {
			cur.LastSuccessAt = prev.LastSuccessAt
		}
		cur.Stale = prev.LastIP != ""
		if cur.Status == "" {
			cur.Status = rc7StatusNotVerified
		}
		cur.Degraded = false
		return cur
	}

	cur.ConsecutiveFailures = prev.ConsecutiveFailures + 1
	cur.Degraded = true
	if cur.Status == "" {
		cur.Status = rc7StatusDegraded
	}
	if cur.IP == "" {
		cur.IP = prev.LastIP
		cur.Geo = prev.LastGeo
	}
	cur.LastIP = prev.LastIP
	cur.LastGeo = prev.LastGeo
	cur.LastSuccessAt = prev.LastSuccessAt
	cur.Stale = prev.LastIP != ""
	if cur.Remediation == "" {
		cur.Remediation = rc7RemediationForErrorClass(cur.ErrorClass)
	}
	return cur
}

func (s ExitSurfaceStatus) Success() bool {
	return s.OK && (s.IP != "" || (s.ID == rc7SurfaceClaudeDesktop && s.ClientRoute != nil && s.ClientRoute.Verified && s.MatchedConnections > 0 && s.ClientRoute.Received > 0))
}

func rc7SurfaceFromExitInfo(id, label string, info ExitIPInfo) ExitSurfaceStatus {
	return ExitSurfaceStatus{
		Diagnostics:         info.Diagnostics,
		DurationMS:          info.DurationMS,
		ID:                  id,
		Label:               label,
		OK:                  info.OK,
		Degraded:            info.Degraded,
		Status:              info.Status,
		IP:                  info.IP,
		Geo:                 rc7GeoText(&info),
		Attempts:            info.Attempts,
		EgressID:            info.EgressID,
		EgressLabel:         info.Label,
		Source:              info.Source,
		ProxyKind:           info.ProxyKind,
		Endpoint:            info.Endpoint,
		CheckedAt:           info.CheckedAt,
		Error:               info.Error,
		ErrorClass:          info.ErrorClass,
		ConsecutiveFailures: info.ConsecutiveFailures,
		Remediation:         info.Remediation,
	}
}

func (s *Service) rc7GuestHost(ctx context.Context, sb *Sandbox) (string, error) {
	if rc7GuestHostHook != nil {
		return rc7GuestHostHook(s, sb)
	}
	if s.runtime == nil {
		return "", errors.New("guest runtime unavailable")
	}
	return s.runtime.GuestHostAddressContext(ctx, sb)
}

func rc7ClassifyGuestCurl(err error, output string) string {
	base := classifyProxyTransportError(err, output)
	if base == ErrClassAuth || base == ErrClassTLS || base == ErrClassProxyAbsent {
		return base
	}
	text := strings.ToLower(output)
	switch {
	case strings.Contains(text, "curl: (28)") || strings.Contains(text, "timed out"):
		return ErrClassTimeout
	case strings.Contains(text, "could not connect"):
		return ErrClassProxyAbsent
	case strings.Contains(text, "authentication required"):
		return ErrClassAuth
	default:
		return base
	}
}

// The script travels to bash on stdin. Keep proxy credentials off the curl
// command line and require a 200 response from the exact HTTPS endpoint.
func guestExitScript(spec GuestProxySpec, target string, seconds int) string {
	return fmt.Sprintf(`rc=0
reply=$(env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy -u NO_PROXY -u no_proxy curl -q -fs --max-time %d --max-filesize 1024 --noproxy '' --config - --write-out '\n%%{http_code} %%{http_connect} %%{time_connect} %%{time_appconnect} %%{time_starttransfer} %%{time_total}' %s <<'LEE_GUEST_PROXY'
proxy = "%s"
LEE_GUEST_PROXY
) || rc=$?
stats=${reply##*$'\n'}
case "$stats" in ''|*[!0-9.\ ]*) exit 125 ;; esac
printf 'LEE_IP %%s RC=%%s\n' "$stats" "$rc"
case "$rc:$stats" in
  0:200\ 200\ *) printf '%%s\n' "${reply%%$'\n'*}" ;;
esac
`, seconds, shQuote(target), spec.HTTPURL)
}

// Another IP service can recover a transient read timeout on the same
// authenticated route. Never retry rejected authentication, TLS or policy.
func retryGuestExit(class, output string) bool {
	if class == ErrClassTimeout {
		return true
	}
	if class != ErrClassUpstream {
		return false
	}
	text := strings.ToLower(output)
	// Only an IP echo origin's explicit 429 permits trying the next IP
	// provider. CONNECT errors and Claude responses use separate rules.
	if strings.Contains(text, "curl: (22)") && strings.Contains(text, "requested url returned error: 429") && !strings.Contains(text, "connect tunnel") {
		return true
	}
	return strings.Contains(text, "curl: (52)") || strings.Contains(text, "connection reset") ||
		containsHTTPStatusToken(text, "502") || containsHTTPStatusToken(text, "503") || containsHTTPStatusToken(text, "504")
}

// Use the same deadline policy for both surfaces. Each makes independent
// requests and validates its own response over the sandbox proxy.
type guestIPRead struct {
	url     string
	seconds int
}

var guestIPReads = [...]guestIPRead{
	{"https://api.ipify.org", 5}, {"https://ip.me/", 7}, {"https://ipinfo.io/ip", 11},
}

// Allow one slow public IP response only if the caller has explicitly
// allocated enough time. Keep both fast attempts, the original retry
// policy and an independent reserve for startup and cleanup.
func guestReadPlan(ctx context.Context) (time.Duration, [len(guestIPReads)]guestIPRead) {
	reads := guestIPReads
	const extra = 9 * time.Second
	const extended = guestIPBudget + extra
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) >= extended+3*time.Second && ctx.Err() == nil {
		reads[len(reads)-1].seconds += int(extra / time.Second)
		return extended, reads
	}
	return guestIPBudget, reads
}

// probeGuestAuthenticatedExit never falls back to the host or a different node.
func (s *Service) probeGuestAuthenticatedExit(ctx context.Context, sb *Sandbox, surfaceID string) ExitSurfaceStatus {
	label := surfaceLabel(surfaceID)
	checked := time.Now().UTC()
	attempts, firstError := 0, ""
	var reads []GuestIPAttempt
	fail := func(class, msg string) ExitSurfaceStatus {
		return ExitSurfaceStatus{
			IPReads:             reads,
			Attempts:            attempts,
			FirstErrorClass:     firstError,
			ID:                  surfaceID,
			Label:               label,
			OK:                  false,
			Degraded:            true,
			Status:              rc7StatusDegraded,
			CheckedAt:           rc7FormatTime(checked),
			Error:               msg,
			ErrorClass:          class,
			ConsecutiveFailures: 1,
			Remediation:         rc7RemediationForErrorClass(class),
			EgressID:            s.sandboxEgressID(sb),
		}
	}
	if sb == nil || s.runtime == nil {
		return fail(ErrClassUnavailable, "guest 运行时不可用，无法执行显式代理探测")
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return fail(guestCheckClass(err), "未能确认 WSL 运行状态："+err.Error())
	}
	if !up {
		return ExitSurfaceStatus{
			ID:         surfaceID,
			Label:      label,
			Status:     rc7StatusNotVerified,
			OK:         false,
			ErrorClass: ErrClassUnavailable,
			Error:      "沙箱未运行，无法验证 guest 代理出口",
			CheckedAt:  rc7FormatTime(checked),
		}
	}
	host, err := s.rc7GuestHost(ctx, sb)
	if err != nil || strings.TrimSpace(host) == "" {
		return fail(guestCheckClass(err), "读取 guest 代理地址失败："+errText(err))
	}
	spec, err := s.guestProxySpecForHost(sb, s.kernel(sb), host)
	if err != nil {
		class := ErrClassProxyAbsent
		if strings.Contains(err.Error(), "runtime") || strings.Contains(err.Error(), "unavailable") {
			class = ErrClassUnavailable
		}
		return fail(class, "读取 guest 显式代理配置失败："+err.Error())
	}

	if spec.Username == "" || spec.Password == "" || spec.HTTPURL == "" || strings.ContainsAny(spec.HTTPURL, "\r\n\"\\") {
		return fail(ErrClassAuthRequired, "未取得有效的沙箱代理凭据")
	}
	// The guest uses a distinct authenticated proxy. Do not send its
	// credentials to a stale NAT gateway or a replacement listener.
	var pin *claudeGuestPin
	if runtime.GOOS == "windows" && rc7GuestHostHook == nil {
		pin = &claudeGuestPin{spec, s.liveProxy(sb).Process}
		if err := pin.verify(spec); err != nil {
			st := fail(ErrClassProxyUnverified, err.Error())
			st.GuestIssue, st.Remediation = "guest_proxy_unverified", guestProxyAdvice
			return st
		}
		// Do not spend the IP lookup budget (or send credentials) when
		// the guest cannot even reach the Windows listener.
		source, status := s.localChallenge(ctx, sb, pin)
		if status == "timeout" && source != "" {
			st := fail(ErrClassTimeout, fmt.Sprintf("WSL 虚拟网络 %s → Windows 代理 %s:%d 连接超时，已停止出口查询", source, spec.Host, spec.Port))
			st.Source, st.ProxyKind = rc7SourceGuestProxy, GuestProxySchemeHTTP
			st.Endpoint = net.JoinHostPort(spec.Host, fmt.Sprint(spec.Port))
			st.GuestIssue, st.Remediation = "guest_proxy_unreachable", guestProxyAdvice
			return st
		}
		if status != "407" || pin.verify(spec) != nil {
			st := fail(ErrClassProxyUnverified, "未能确认 Windows 代理的身份与认证要求，已停止终端出口查询")
			st.GuestIssue, st.Remediation = "guest_proxy_unverified", guestProxyAdvice
			return st
		}
	}
	result := s.readGuestExitAddress(ctx, sb, spec)
	reads = result.reads
	attempts, firstError = result.attempts, result.firstError
	if failedGuestTCP(result.class, reads) {
		st := fail(result.class, "终端未能连接到 Windows 上的沙箱代理")
		st.Source, st.ProxyKind = rc7SourceGuestProxy, GuestProxySchemeHTTP
		st.GuestIssue, st.Remediation = "guest_proxy_unreachable", guestProxyAdvice
		if pin != nil {
			st.Endpoint = net.JoinHostPort(spec.Host, fmt.Sprint(spec.Port))
			st.Error += s.explainClaudeGuestTCP(ctx, sb, pin)
		}
		return st
	}
	switch result.class {
	case ErrClassTimeout:
		return fail(ErrClassTimeout, "沙箱出口检测超时")
	case ErrClassCancelled:
		return fail(ErrClassCancelled, "沙箱出口检测已取消")
	case ErrClassResponseMismatch:
		return fail(ErrClassProtocol, "出口查询未返回单个有效公网地址")
	case "":
		if result.ip == "" {
			return fail(ErrClassUnavailable, "沙箱出口检测未完成")
		}
	default:
		return fail(result.class, "沙箱代理出口检测失败（"+result.class+"）")
	}

	info := ExitIPInfo{
		IP:        result.ip,
		Source:    rc7SourceGuestProxy,
		ProxyKind: GuestProxySchemeHTTP,
		Endpoint:  net.JoinHostPort(spec.Host, fmt.Sprintf("%d", spec.Port)),
		EgressID:  s.sandboxEgressID(sb),
		CheckedAt: rc7FormatTime(checked),
	}
	if rc7GeoLookupHook != nil {
		rc7GeoLookupHook(ctx, &info)
	}
	if ctx.Err() != nil {
		return fail(guestCheckClass(ctx.Err()), "沙箱出口检测未完成")
	}
	status := rc7SurfaceFromExitInfo(surfaceID, label, info)
	status.IPReads = reads
	status.Attempts, status.FirstErrorClass = attempts, firstError
	status.OK = true
	status.Degraded = false
	status.Status = rc7StatusHealthy
	status.ConsecutiveFailures = 0
	status.Error = ""
	status.ErrorClass = ""
	status.Remediation = ""
	return status
}

// Geo is optional. Reuse only an independently verified, identical exit
// in this probe cycle. Never contact an external service from the host.
func inheritVerifiedGeo(surface *ExitSurfaceStatus, browser ExitSurfaceStatus) {
	if surface == nil || !surface.OK || !browser.OK || surface.Degraded || browser.Degraded || surface.Geo != "" || browser.Geo == "" || surface.EgressID == "" || surface.EgressID != browser.EgressID {
		return
	}
	ip := net.ParseIP(surface.IP)
	if ip != nil && ip.Equal(net.ParseIP(browser.IP)) {
		surface.Geo = browser.Geo
	}
}

func surfaceLabel(id string) string {
	for _, d := range rc7SurfaceDefinitions() {
		if d.ID == id {
			return d.Label
		}
	}
	return id
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// CLI evidence must come from its configured API preflight. A successful
// terminal lookup is independent and cannot turn a failed API check green.
func (s *Service) probeClaudeCLISurface(ctx context.Context, sb *Sandbox) ExitSurfaceStatus {
	st := ExitSurfaceStatus{ID: rc7SurfaceClaudeCLI, Label: surfaceLabel(rc7SurfaceClaudeCLI), EgressID: s.sandboxEgressID(sb), Source: rc7SourceClaudePreflight, ProxyKind: "guest-http", CheckedAt: now(), Status: rc7StatusNotVerified, ErrorClass: ErrClassUnavailable}
	var probe *ClaudeNetworkProbe
	if rc7AIProbeHook != nil {
		probe = rc7AIProbeHook(ctx, s, sb)
	} else {
		val := s.probeClaudeGuestNetwork(ctx, sb)
		probe = &val
	}
	if probe == nil || ctx.Err() != nil {
		st.Error = "Claude CLI 网络预检未完成"
		return st
	}
	st.Attempts = probe.Attempts
	st.APIHTTPStatus = probe.APIHTTPStatus
	st.Transport = probe.Transport
	st.IPErrorClass = probe.IPErrorClass
	st.IPAttempts = probe.IPAttempts
	st.IPReads = probe.IPReads
	if probe.State == "guest_proxy_unreachable" || probe.State == "guest_proxy_unverified" {
		st.Status, st.Degraded = rc7StatusDegraded, true
		st.GuestIssue, st.ErrorClass = probe.State, probe.ErrorClass
		if st.ErrorClass == "" || st.ErrorClass == ErrClassUnavailable {
			st.ErrorClass = ErrClassProxyUnverified
		}
		st.Error, st.Remediation = probe.summary(), guestProxyAdvice
		return st
	}
	// An origin HTTP 403 is distinct from the negative control's CONNECT 403.
	if probe.originRejected() && probe.ProxyAuthOK && probe.ProxyAuthRequired {
		st.Status, st.Degraded = rc7StatusDegraded, true
		st.ErrorClass = "origin_rejected"
		st.Error = probe.summary()
		return st
	}
	if probe.State != "proxy_ok" || !probe.ProxyAuthOK || !probe.ProxyAuthRequired || probe.APIHTTPStatus < 100 || probe.APIHTTPStatus >= 500 {
		st.Status, st.Degraded = rc7StatusDegraded, true
		st.ErrorClass = probe.ErrorClass
		if st.ErrorClass == "" {
			st.ErrorClass = ErrClassProxyUnverified
		}
		st.Error = "Claude CLI 网络预检失败（" + st.ErrorClass + "）"
		st.Remediation = rc7RemediationForErrorClass(st.ErrorClass)
		return st
	}
	ip := net.ParseIP(publicGuardIP(probe.EgressIP))
	if ip == nil {
		st.Error = "已收到 Claude API 应答，尚未核实 CLI 出口 IP"
		if probe.IPErrorClass != "" {
			st.ErrorClass = probe.IPErrorClass
			st.Remediation = rc7RemediationForErrorClass(probe.IPErrorClass)
		}
		return st
	}
	st.IP = ip.String()
	st.OK, st.Status, st.ErrorClass = true, rc7StatusHealthy, ""
	return st
}

// Do not assign an IP obtained by a separate browser request to Claude.
// Its own process traffic and the shared proxy health have different evidence.
func desktopSurfaceStatus(sb *Sandbox, ev desktopRouteEvidence, browser ExitSurfaceStatus) ExitSurfaceStatus {
	st := ExitSurfaceStatus{
		ID: rc7SurfaceClaudeDesktop, Label: surfaceLabel(rc7SurfaceClaudeDesktop),
		Status: rc7StatusNotVerified, CheckedAt: now(), ClientLocale: ev.Locale,
		ClientTimezone: ev.StartTimezone, ClientPID: ev.MainPID, ClientStartedMS: ev.MainStarted,
		EgressID: sb.CustomEgressID, EgressLabel: sb.EgressLabel,
		Source: "客户端进程与代理连接", ErrorClass: ErrClassProxyUnverified,
	}
	if ev.Running || ev.Samples > 0 {
		ev.RouteEpoch = desktopSampleEpoch(ev.observedRoute, ev.MainPID, ev.MainStarted)
		st.ClientRoute = &ev.ClientRouteStats
		st.MatchedConnections = ev.Matches
	}
	fail := func(reason string) ExitSurfaceStatus {
		st.Degraded = true
		st.Status = rc7StatusDegraded
		st.Error = reason
		if st.ClientRoute != nil {
			st.ClientRoute.Verified = false
		}
		return st
	}
	if ev.Conflict || ev.Outside > 0 || ev.OtherLocal > 0 {
		return fail("客户端和所选线路不匹配，或检测到其他 TCP 连接。请检查当前沙箱代理。")
	}
	if ev.Unavailable {
		st.Error = "本次未能完整读取客户端与本机代理连接，请重新检查。"
		return st
	}
	if !ev.Running {
		st.ErrorClass = rc7ErrorNotRunning
		st.Error = "Claude Desktop 未运行"
		return st
	}
	if ev.LegacyWebRTC {
		return fail(errDesktopLegacyWebRTC.Error())
	}
	lang, _ := browserLanguage(sb.Locale)
	if ev.SettingsChanged {
		return fail("沙箱的语言或时区已更改。请保存工作并完全退出该客户端后重新打开。")
	}
	if ev.Locale != "" && !strings.EqualFold(ev.Locale, lang) {
		return fail("客户端语言与沙箱设置不同。请完整退出该客户端后重新打开。")
	}
	if !browser.OK || browser.Degraded {
		st.Status = rc7StatusDegraded
		st.Degraded = true
		if browser.ErrorClass != "" {
			st.ErrorClass = browser.ErrorClass
		}
		st.Error = "沙箱代理的独立出口检测未通过"
		if ev.Verified {
			st.Error = "已收到客户端厂商回包，独立出口检测未通过"
		}
		st.Remediation = rc7RemediationForErrorClass(st.ErrorClass)
		return st
	}
	if ev.Verified && ev.Received > 0 && ev.Matches > 0 {
		// This surface verifies routing only. Even a successful vendor
		// download cannot establish that Electron rendered its sign-in UI.
		st.Status = rc7StatusHealthy
		st.OK = true
		st.ErrorClass = ""
	} else if ev.Vendor > 0 {
		st.Error = "采样期间厂商连接没有新增回包。可在检查时刷新客户端登录页。"
	} else {
		st.Error = "采样期间未观察到新的厂商流量。可在检查时刷新客户端登录页。"
	}
	return st
}

func (s *Service) beginDesktopSample(ctx context.Context, sb *Sandbox) <-chan desktopRouteEvidence {
	done := make(chan desktopRouteEvidence, 1)
	if rc7DesktopRunningHook != nil {
		done <- desktopRouteEvidence{Running: rc7DesktopRunningHook(s, sb.ID)}
		return done
	}
	copy := *sb
	go func() {
		ev := s.watchDesktopRoute(ctx, &copy, "", 8*time.Second)
		if !ev.Running && s.activeDesktop(copy.ID) != nil {
			ev.Running = true
			ev.Unavailable = true
		}
		done <- ev
	}()
	return done
}

func (s *Service) probeBrowserSurface(ctx context.Context, sb *Sandbox) ExitSurfaceStatus {
	return s.probeBrowserSurfaceFor(ctx, sb, false)
}
func (s *Service) probeBrowserSurfaceFor(ctx context.Context, sb *Sandbox, regional bool) ExitSurfaceStatus {
	var info ExitIPInfo
	if rc7BrowserExitHook != nil {
		info = rc7BrowserExitHook(ctx, s, sb)
	} else if regional {
		info = s.probeRegionalExit(ctx, sb)
	} else {
		info = s.probeSandboxProxyRoutine(ctx, sb)
	}
	st := rc7SurfaceFromExitInfo(rc7SurfaceBrowser, surfaceLabel(rc7SurfaceBrowser), info)
	if st.Status == "" {
		if st.OK {
			st.Status = rc7StatusHealthy
		} else {
			st.Status = rc7StatusDegraded
		}
	}
	if !st.OK && st.ErrorClass == "" {
		st.ErrorClass = ErrClassProxyUnverified
	}
	if !st.OK && st.Remediation == "" {
		st.Remediation = rc7RemediationForErrorClass(st.ErrorClass)
	}
	return st
}

// Keep independently observed values on each surface even when the combined
// result is inconclusive. Distinct IP families cannot be compared directly.
func (r *ExitSandboxReport) compareCurrentAddresses() {
	r.AddressState = "incomplete"
	r.RecoveredAfterRetry = false
	ips := map[bool]net.IP{}
	complete := true
	conflict := false
	required := []string{rc7SurfaceBrowser, rc7SurfaceTerminal, rc7SurfaceClaudeCLI}
	if r.WebOnly {
		required = required[:1]
	}
	for _, key := range required {
		st, found := r.Surfaces[key]
		ip := net.ParseIP(publicGuardIP(st.IP))
		if !found || !st.OK || st.Stale || st.Degraded || (st.Status != "" && st.Status != rc7StatusHealthy) || ip == nil {
			complete = false
			continue
		}
		retried := st.Attempts > 1 || st.IPAttempts > 1
		if key == rc7SurfaceBrowser {
			// Older browser snapshots counted staggered lookups too. Do not
			// infer a prior failure without evidence of a sequential retry.
			retried = st.Diagnostics != nil && st.Diagnostics.RetryReads > 0
		}
		if retried {
			r.RecoveredAfterRetry = true
		}
		v4 := ip.To4() != nil
		if prev, seen := ips[v4]; seen && !prev.Equal(ip) {
			conflict = true
		}
		ips[v4] = ip
	}
	switch {
	case conflict:
		r.AddressState = "different"
	case !complete:
		return
	case len(ips) != 1:
		r.AddressState = "mixed_family"
	default:
		st := r.Surfaces[rc7SurfaceBrowser]
		r.AddressState = "matched"
		if r.WebOnly {
			r.AddressState = "browser_only"
		}
		r.IP = net.ParseIP(publicGuardIP(st.IP)).String()
		r.Geo, r.Source, r.ProxyKind, r.Endpoint = st.Geo, st.Source, st.ProxyKind, st.Endpoint
	}
}

func rc7OverallReport(sb *Sandbox, surfaces map[string]ExitSurfaceStatus, intervalSec int, checked time.Time) ExitSandboxReport {
	report := ExitSandboxReport{
		WebOnly:       sb.webOnly(),
		CheckedLocale: sb.Locale, CheckedTimezone: sb.Timezone,
		SandboxID:   sb.ID,
		Name:        sb.Name,
		Status:      rc7StatusHealthy,
		Surfaces:    surfaces,
		CheckedAt:   rc7FormatTime(checked),
		NextCheckAt: rc7NextCheck(checked, intervalSec),
		EgressID:    sb.CustomEgressID,
		EgressLabel: sb.EgressLabel,
	}
	ordered := []string{rc7SurfaceBrowser, rc7SurfaceTerminal, rc7SurfaceClaudeCLI, rc7SurfaceClaudeDesktop}
	if sb.webOnly() {
		ordered = ordered[:1]
	}
	var firstFailure *ExitSurfaceStatus
	maxFailures := 0
	hasUnknown := false
	for _, id := range ordered {
		st := surfaces[id]
		if st.Degraded || (!st.OK && st.Status == rc7StatusDegraded) {
			// Prefer a measured WSL failure to a generic guest IP timeout.
			// Neither may overwrite a failed browser or an auth/TLS error.
			if firstFailure == nil || (firstFailure.ID == rc7SurfaceTerminal && firstFailure.ErrorClass == ErrClassTimeout &&
				firstFailure.GuestIssue == "" && st.ID == rc7SurfaceClaudeCLI && st.GuestIssue != "") {
				copy := st
				firstFailure = &copy
			}
			if st.ConsecutiveFailures > maxFailures {
				maxFailures = st.ConsecutiveFailures
			}
		} else if !st.OK {
			// Optional surfaces such as Desktop being stopped are unknown,
			// not a data-plane failure. The active browser/terminal/CLI
			// surfaces still determine overall degraded.
			hasUnknown = true
		}
	}
	report.compareCurrentAddresses()
	if firstFailure != nil {
		report.OK = false
		report.Degraded = true
		report.Status = rc7StatusDegraded
		report.Error = firstFailure.Error
		report.ErrorClass = firstFailure.ErrorClass
		report.Remediation = firstFailure.Remediation
		report.ConsecutiveFailures = maxFailures
	} else if report.AddressState == "different" {
		report.Status, report.Degraded = rc7StatusDegraded, true
		report.ErrorClass = "exit_mismatch"
		report.Error = "本轮检测到不同的出口地址"
		report.Remediation = "请核对浏览器、终端和 Claude CLI 各自的代理。动态出口也可能产生不同地址。"
	} else if report.AddressState != "matched" && report.AddressState != "browser_only" {
		report.Status = "partial_unknown"
		if report.AddressState == "mixed_family" {
			report.ErrorClass = "exit_mixed_family"
			report.Error = "本轮同时观察到 IPv4 和 IPv6，无法确认统一出口地址"
		}
	} else if hasUnknown {
		report.OK = true
		report.Degraded = false
		report.Status = "partial_unknown"
	} else {
		report.OK = true
		report.Degraded = false
		report.Status = rc7StatusHealthy
	}
	return report
}

// checkSandboxExit performs all four surfaces for a running sandbox and
// persists the merged state. Stopped sandboxes are reported not_verified
// without overwriting the last failure streak.
func (s *Service) checkSandboxExit(ctx context.Context, sb *Sandbox) (ExitSandboxReport, error) {
	return s.checkSandboxExitFor(ctx, sb, false)
}
func (s *Service) checkSandboxExitFor(ctx context.Context, sb *Sandbox, regional bool) (ExitSandboxReport, error) {
	interval := s.ExitCheckIntervalSec()
	if ctx == nil {
		ctx = context.Background()
	}
	checked := time.Now().UTC()
	if ctx.Err() != nil {
		return ExitSandboxReport{}, ctx.Err()
	}

	up := sb.Status == StatusRunning
	if !sb.webOnly() {
		var err error
		up, err = s.runtime.preflightRunning(ctx, sb)
		if err != nil {
			return ExitSandboxReport{}, fmt.Errorf("未能确认沙箱运行状态：%w", err)
		}
	}
	if !up {
		report := ExitSandboxReport{}
		report.SandboxID = sb.ID
		report.Name = sb.Name
		report.CheckedAt = rc7FormatTime(checked)
		report.NextCheckAt = rc7NextCheck(checked, interval)
		report.Status = rc7StatusNotVerified
		report.OK = false
		report.Degraded = false
		report.Error = "沙箱未运行，出口状态未验证"
		if report.Surfaces == nil {
			report.Surfaces = map[string]ExitSurfaceStatus{}
		}
		return report, nil
	}

	order, err := s.Store.nextMonitorOrder(ctx)
	if err != nil {
		return ExitSandboxReport{}, err
	}
	started := time.Now().UTC()
	rev := s.Store.lineRevisionCounter(sb.ID)
	raws := make(map[string]ExitSurfaceStatus, 4)
	if sb.webOnly() {
		raws[rc7SurfaceBrowser] = s.probeBrowserSurfaceFor(ctx, sb, regional)
	} else {
		client := s.beginDesktopSample(ctx, sb)
		// The API and the terminal have distinct evidence and budgets. Always
		// join before persisting or returning so no probe outlives this sample.
		cli := make(chan ExitSurfaceStatus, 1)
		go func() { cli <- s.probeClaudeCLISurface(ctx, sb) }()
		browserRaw := s.probeBrowserSurfaceFor(ctx, sb, regional)
		terminalRaw := s.probeGuestAuthenticatedExit(ctx, sb, rc7SurfaceTerminal)
		cliRaw := <-cli
		desktopRaw := desktopSurfaceStatus(sb, <-client, browserRaw)
		desktopRaw, _ = s.reviewDesktopSample(ctx, sb, desktopRaw, desktopWindowState)
		inheritVerifiedGeo(&terminalRaw, browserRaw)
		inheritVerifiedGeo(&cliRaw, browserRaw)

		raws[rc7SurfaceBrowser] = browserRaw
		raws[rc7SurfaceTerminal] = terminalRaw
		raws[rc7SurfaceClaudeCLI] = cliRaw
		raws[rc7SurfaceClaudeDesktop] = desktopRaw
	}
	if ctx.Err() != nil {
		return ExitSandboxReport{}, ctx.Err()
	}
	checked = time.Now().UTC()
	surfaces := make(map[string]ExitSurfaceStatus, len(raws))
	var report ExitSandboxReport

	rc7MonitorStateMu.Lock()
	defer rc7MonitorStateMu.Unlock()
	// Serialize read/merge/write across processes too. No network or WSL calls
	// may run inside this transaction.
	if err = s.Store.beginStateWrite(); err != nil {
		return ExitSandboxReport{}, err
	}
	defer s.Store.endStateWrite()
	tx, err := s.Store.db.BeginTx(ctx, nil)
	if err != nil {
		return ExitSandboxReport{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO settings(key,value,updated_at) VALUES (?, '', ?)", exitMonitorStateKey, now()); err != nil {
		return ExitSandboxReport{}, err
	}
	var current string
	if err = tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", exitMonitorStateKey).Scan(&current); err != nil {
		return ExitSandboxReport{}, err
	}
	var global ExitMonitorReport
	if current != "" && json.Unmarshal([]byte(current), &global) != nil {
		global = ExitMonitorReport{}
	}
	if global.BySandbox == nil {
		global.BySandbox = map[string]ExitSandboxReport{}
	}
	var active, locale, tz, mode string
	var status Status
	var actualRev int
	err = tx.QueryRowContext(ctx, `SELECT custom_egress_id,locale,timezone,status,mode,
        coalesce((SELECT CAST(value AS INTEGER) FROM settings WHERE key=?),0)
        FROM sandboxes WHERE id=?`, "line_rev:"+sb.ID, sb.ID).Scan(&active, &locale, &tz, &status, &mode, &actualRev)
	if err != nil {
		return ExitSandboxReport{}, err
	}
	if mode != sb.Mode || locale != sb.Locale || tz != sb.Timezone || active != sb.CustomEgressID || status != StatusRunning || rev != actualRev {
		return ExitSandboxReport{}, fmt.Errorf("%w: 检查期间沙箱设置或线路已更改，请重新检查", ErrLineRevisionConflict)
	}
	latestPrev := global.BySandbox[sb.ID]
	if latestPrev.WebOnly != sb.webOnly() {
		latestPrev = ExitSandboxReport{}
	}
	if ctx != nil && ctx.Err() != nil {
		return ExitSandboxReport{}, ctx.Err()
	}
	if latestPrev.SampleOrder >= order && latestPrev.RouteRevision == rev && latestPrev.EgressID == sb.CustomEgressID && latestPrev.CheckedLocale == sb.Locale && latestPrev.CheckedTimezone == sb.Timezone {
		// A later manual check has already committed. Do not reapply the
		// older probe or double-increment a failure streak.
		return latestPrev, nil
	}
	if latestPrev.CheckedLocale != sb.Locale || latestPrev.CheckedTimezone != sb.Timezone || latestPrev.EgressID != sb.CustomEgressID || latestPrev.RouteRevision != rev {
		latestPrev = ExitSandboxReport{}
	}
	for id, raw := range raws {
		surfaces[id] = mergeExitSurface(rc7PreviousSurface(latestPrev, id), raw, interval, checked)
	}
	report = rc7OverallReport(sb, surfaces, interval, checked)
	report.RouteRevision = rev
	report.SampleStarted = started.Format(time.RFC3339Nano)
	report.SampleOrder = order
	global.BySandbox[sb.ID] = report
	global.IntervalSec = interval
	global.CheckedAt = report.CheckedAt
	global.NextCheckAt = report.NextCheckAt
	payload, err := json.Marshal(global)
	if err != nil {
		return report, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE settings SET value=?,updated_at=? WHERE key=?", string(payload), now(), exitMonitorStateKey); err != nil {
		return report, err
	}
	return report, tx.Commit()
}

// CheckSandboxExitNow immediately probes one sandbox and persists the result.
func (s *Service) CheckSandboxExitNow(ctx context.Context, id string) (*ExitMonitorReport, error) {
	return s.checkOneExit(ctx, id, false)
}
func (s *Service) checkOneExit(ctx context.Context, id string, regional bool) (*ExitMonitorReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	budget := sandboxExitBudget
	// Only a manual regional check of one running VLESS route gets the
	// longer guest reads. Leave batches, timers and unknown routes alone.
	// The browser runs before the terminal (44s + guest lookup), while
	// Claude runs its own 40s API preflight and lookup in parallel.
	if regional && sb.Status == StatusRunning && sb.CustomEgressID != "" && ctx.Err() == nil {
		if node, err := s.Store.GetEgress(sb.CustomEgressID); err == nil && node != nil && isVLESSLink(node.NodeLink) {
			budget = 120 * time.Second
			ctx = context.WithValue(ctx, regionalGuestKey{sb.ID, sb.CustomEgressID}, true)
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if _, err := s.checkSandboxExitFor(probeCtx, sb, regional); err != nil {
		return nil, err
	}
	report := s.GetExitMonitorReport()
	return &report, nil
}

const exitProbeConcurrency = 2

// Start each batch with room for a full per-sandbox probe. A deadline on
// the caller still takes precedence and a cancellation stops queued work.
func exitBatchBudget(running int) time.Duration {
	batches := (running + exitProbeConcurrency - 1) / exitProbeConcurrency
	return max(120*time.Second, time.Duration(batches)*sandboxExitBudget+5*time.Second)
}

// CheckAllExitNow probes every running sandbox. Stopped sandboxes keep their
// last persisted state and are not treated as data-plane failures.
func (s *Service) CheckAllExitNow(ctx context.Context) (*ExitMonitorReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sandboxes, err := s.listContext(ctx, true)
	if err != nil {
		// As with a cancellation between batches, preserve historical sample
		// timestamps and propagate the error so the API marks this partial.
		report := s.GetExitMonitorReport()
		return &report, err
	}
	// Two active sandboxes should see the same short client activity burst.
	// Keep the number of concurrent WSL and browser checks bounded. A stale
	// selection in one sandbox must not cancel checks for its neighbors.
	type entry struct {
		index int
		sb    *Sandbox
	}
	queue := make(chan entry, len(sandboxes))
	for i, sb := range sandboxes {
		if sb.Status == StatusRunning {
			queue <- entry{i, sb}
		}
	}
	close(queue)
	probeCtx, cancel := context.WithTimeout(ctx, exitBatchBudget(len(queue)))
	defer cancel()
	errs := make([]error, len(sandboxes))
	var wg sync.WaitGroup
	workers := min(exitProbeConcurrency, len(queue))
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range queue {
				if probeCtx.Err() != nil {
					return
				}
				one, release := context.WithTimeout(probeCtx, sandboxExitBudget)
				_, errs[job.index] = s.checkSandboxExit(one, job.sb)
				release()
			}
		}()
	}
	wg.Wait()
	report := s.GetExitMonitorReport()
	if err := probeCtx.Err(); err != nil {
		return &report, err
	}
	return &report, errors.Join(errs...)
}

func (s *Service) exitMonitorTick(ctx context.Context) error {
	_, err := s.CheckAllExitNow(ctx)
	return err
}

// StartExitMonitor starts the periodic monitor. The configured interval is
// read on every tick so settings changes take effect without restarting.
func (s *Service) StartExitMonitor(ctx context.Context, defaultInterval time.Duration) {
	if s == nil {
		return
	}
	if old, ok := rc7MonitorStarts.Load(s); ok {
		if h, ok := old.(*rc7ExitMonitorHandle); ok && h != nil {
			h.cancel()
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	resetCh := make(chan struct{}, 1)
	handle := &rc7ExitMonitorHandle{cancel: cancel, reset: resetCh}
	rc7MonitorStarts.Store(s, handle)

	interval := s.ExitCheckIntervalSec()
	if interval <= 0 {
		interval = int(defaultInterval / time.Second)
	}
	if interval < minExitCheckIntervalSec {
		interval = minExitCheckIntervalSec
	}
	if interval > maxExitCheckIntervalSec {
		interval = maxExitCheckIntervalSec
	}

	go func() {
		defer rc7MonitorStarts.CompareAndDelete(s, handle)
		// Startup probe is asynchronous so the workbench never waits on WSL.
		_ = s.exitMonitorTick(runCtx)
		timer := time.NewTimer(time.Duration(interval) * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-resetCh:
				// Config changed: apply the new interval immediately without
				// waiting for the old timer to expire.
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				next := s.ExitCheckIntervalSec()
				timer.Reset(time.Duration(next) * time.Second)
			case <-timer.C:
				_ = s.exitMonitorTick(runCtx)
				next := s.ExitCheckIntervalSec()
				timer.Reset(time.Duration(next) * time.Second)
			}
		}
	}()
}
