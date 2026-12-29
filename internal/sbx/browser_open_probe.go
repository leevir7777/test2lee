package sbx

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// A browser can navigate anywhere. Its admission check should prove that
// its own listener carries a verified HTTPS exchange, without making one
// AI provider a dependency of every unrelated site and every new window.
func browserOpenExitGate(sb *Sandbox, ports Ports, info ExitIPInfo) error {
	valid := sb != nil && sb.ID != "" && sb.CustomEgressID != "" && info.SandboxID == sb.ID && info.EgressID == sb.CustomEgressID &&
		ports.BrowserSocks > 0 && ports.BrowserSocks <= 65535 && info.ProxyKind == "socks5" &&
		info.Endpoint == net.JoinHostPort("127.0.0.1", strconv.Itoa(ports.BrowserSocks)) &&
		info.Attempts > 0 && info.OK && !info.Degraded && info.Error == "" && info.ErrorClass == "" &&
		info.Source == "sandbox-strict" && verifiedBrowserIP(info.IP) != nil
	if valid {
		return nil
	}
	reason := "没有取得与当前沙箱和线路一致的公网出口"
	switch info.ErrorClass {
	case ErrClassTimeout:
		reason = "出口检测超时"
		// Only report a stalled HTTPS stage when every attempted provider
		// got as far as TLS through the verified SOCKS listener.
		if d := info.Diagnostics; d != nil && info.Attempts > 0 && len(d.Sources) == info.Attempts {
			allTLS := true
			for _, src := range d.Sources {
				if src.Phase != "tls" || (src.Result != ErrClassTimeout && src.Result != ErrClassCancelled) {
					allTLS = false
					break
				}
			}
			if allTLS {
				reason = "出口检测超时，已通过本地代理发起请求，各检测站点均未完成 HTTPS 握手"
			}
		}
	case ErrClassTLS:
		reason = "HTTPS 证书或握手校验失败"
	case ErrClassAuth:
		reason = "代理认证失败"
	case ErrClassProxyAbsent:
		reason = "代理端口未监听"
	case ErrClassProxyUnverified:
		reason = "代理进程或线路归属未通过复核"
	case ErrClassCancelled:
		reason = "检查已取消"
	}
	return fmt.Errorf("sbx: proxy_unavailable: %s（已发起 %d 次检测，用时 %.1f 秒）。未打开新窗口，已有窗口保持不变。请检查当前沙箱的线路和代理后重试", reason, info.Attempts, float64(info.DurationMS)/1000)
}

func (s *Service) manualBrowserPlan(ctx context.Context, sb *Sandbox) (nodeExitSchedule, string) {
	if sb != nil && sb.CustomEgressID != "" && s.Store != nil && ctx.Err() == nil {
		if node, err := s.Store.GetEgress(sb.CustomEgressID); err == nil && node != nil && isVLESSLink(node.NodeLink) {
			return vlessBrowserOpenTiming, "正在通过当前沙箱代理核验 HTTPS 出口，慢速线路最多等待 44 秒…"
		}
	}
	return manualBrowserExitTiming, "正在通过当前沙箱代理核验 HTTPS 出口，慢速线路最多等待 26 秒…"
}

// Do not replace an operator-specified target or nonce with a public echo.
// These explicit contracts still require a matching response from that site.
func (s *Service) browserOpenProbe(ctx context.Context, sb *Sandbox, p Ports, log func(string)) (*ExitIPInfo, error) {
	if r07BrowserDataPlaneHook != nil || strings.TrimSpace(os.Getenv(guestBrowserProbeTargetEnv)) != "" || browserProbeNonce() != "" {
		dp := s.verifyBrowserSOCKSWithin(ctx, sb, p, 30*time.Second)
		if err := browserDataPlaneGateError(dp); err != nil {
			return nil, err
		}
		if log != nil && (dp.Attempts > 1 || dp.InteractiveChallenge) {
			log(dp.launchNotice(s.Prefs().Language))
		}
		return nil, ctx.Err()
	}
	plan, notice := s.manualBrowserPlan(ctx, sb)
	check, cancel := context.WithTimeout(ctx, plan(ctx).budget)
	defer cancel()
	if log != nil {
		log(notice)
	}
	info := s.probeSandboxProxyWithTiming(check, sb, plan)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if check.Err() != nil {
		info.OK = false
		info.ErrorClass = ErrClassTimeout
	}
	if err := browserOpenExitGate(sb, p, info); err != nil {
		return nil, err
	}
	if log != nil {
		log(fmt.Sprintf("已通过本沙箱代理核验出口，检测 %d 次，用时 %.1f 秒。", info.Attempts, float64(info.DurationMS)/1000))
	}
	return &info, nil
}
