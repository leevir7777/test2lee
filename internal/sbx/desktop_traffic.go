package sbx

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

type desktopRouteEvidence struct {
	MainPID                      int
	MainStarted                  int64
	Running, Conflict            bool
	Matches, Outside, OtherLocal int
	Locale                       string
	StartTimezone                string
	SettingsChanged              bool
	LegacyWebRTC                 bool
	recordedRoute, observedRoute string
	observedExe                  string
	observedPorts                Ports
	ClientRouteStats
	Unavailable bool
}

// Only aggregate data and an opaque sample identifier leave the observer.
// UDP socket binds are not evidence of packets sent or of a destination.
type ClientRouteStats struct {
	Samples       int    `json:"samples"`
	Processes     int    `json:"processes"`
	IPv6          int    `json:"ipv6_sockets"`
	UDP           int    `json:"udp_bound"`
	Expected      int    `json:"proxy_connections"`
	Vendor        int    `json:"vendor_connections"`
	Received      int64  `json:"vendor_bytes"`
	DeltaOnly     bool   `json:"vendor_bytes_delta,omitempty"`
	NonLocal      int    `json:"nonlocal_tcp"`
	OtherLoopback int    `json:"other_local_tcp"`
	Verified      bool   `json:"route_verified"`
	Kernel        string `json:"kernel,omitempty"`
	LocaleState   string `json:"locale_state,omitempty"`
	WindowState   string `json:"window_state,omitempty"`
	RouteEpoch    string `json:"route_epoch,omitempty"`
}

// Electron can change its saved UI language independently of Chromium's
// --lang. Only report the comparison, never the contents of the profile.
func desktopLocaleState(sandboxRoot, lang string) string {
	if lang == "" {
		return "unknown"
	}
	match, err := claudeinject.SignedDesktopLocaleMatches(sandboxRoot, lang)
	switch {
	case os.IsNotExist(err):
		return "missing"
	case err != nil:
		return "unreadable"
	case !match:
		return "mismatch"
	default:
		return "matched"
	}
}

func desktopVendorName(name string) bool {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	for _, d := range []string{"claude.ai", "claude.com", "anthropic.com"} {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// A live listener is not enough. Confirm the owner before sending the local
// controller a credential, and check its current selection against the row.
func (s *Service) verifyLaunchRoute(sb *Sandbox, p Ports) error {
	_, err := s.inspectLaunchRoute(sb, p, "")
	return err
}

// A node report also needs the observed selector on a mismatch. Read it
// once, and only after ownership is confirmed. Launches still fail early
// without contacting the controller when local validation fails.
func (s *Service) inspectLaunchRoute(sb *Sandbox, p Ports, reportKernel string) (string, error) {
	var invalid error
	if err := validateBypassRulesJSON(sb.BypassRulesJSON); err != nil {
		invalid = fmt.Errorf("proxy_unavailable: 当前沙箱的分流设置无效：%w", err)
		if reportKernel != KernelClash {
			return "", invalid
		}
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		return "", nil
	}
	kernel := reportKernel
	if kernel == "" {
		kernel = s.kernel(sb)
	}
	if kernel == KernelClash && s.proxyIdentityMatches(p, sb, KernelClash) {
		var want string
		if invalid == nil {
			want, invalid = s.confirmClashOutbound(sb, p)
		}
		if invalid != nil && reportKernel == "" {
			return "", invalid
		}
		selected, err := ClashSelected(p, clashSecret(sb))
		if err != nil {
			selected = ""
		}
		if invalid != nil {
			return selected, invalid
		}
		if err != nil || selected != want {
			return selected, errors.New("proxy_unavailable: 代理当前线路和沙箱所选出口不一致，请在总览中重启网络组件")
		}
		return selected, nil
	}
	if kernel == KernelSingbox && s.proxyIdentityMatches(p, sb, KernelSingbox) {
		return "", s.verifySingboxRuntime(s.proxySnapshot(sb, sb.CustomEgressID), &ProxyMaterialization{})
	}
	return "", errors.New("proxy_unavailable: 沙箱代理端口归属无法确认，请重新启动该沙箱")
}
