package sbx

// clash.go 是宿主代理的另一套内核：mihomo(Clash Meta)。sing-box 那套是一进程一条
// 线路，切线路要重启；mihomo 一个进程装下整个线路池，节点是 selector 里的选项，
// 切换只改选择、不断已经建立的连接，还能顺手测每个节点的延迟。

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/managedproxy"
	"go.yaml.in/yaml/v3"
)

// 宿主代理内核。显式设置优先，其次核对已运行的实例。
const (
	KernelSingbox = "singbox"
	KernelClash   = "clash"
)

// clashGroup 是线路池在 mihomo 里的 selector 名字，节点选择就是换它。
const clashGroup = "线路"

// 节点延迟按这个地址测：和 Clash 面板默认一致，返回 204 极省流量。
const delayProbeURL = "https://www.gstatic.com/generate_204"

// Node 是线路池里的一个节点，也就是一条出口在 mihomo 里的样子。
type Node struct {
	selectorName string // controller only, never a displayed or accepted UI label
	EgressID     string `json:"egress_id,omitempty"`
	ProbeState   string `json:"probe_state,omitempty"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	Server       string `json:"server"`
	Active       bool   `json:"active"`
	Delay        int    `json:"delay"` // 毫秒；-1 表示没测过或超时
}

// NodesReport 是节点面板的全部内容。
type NodesReport struct {
	Verification *LineVerification `json:"verification,omitempty"`
	RouteState   string            `json:"route_state"`
	SandboxID    string            `json:"sandbox_id"`
	Kernel       string            `json:"kernel"`
	Group        string            `json:"group"`
	Selected     string            `json:"selected"`
	Running      bool              `json:"running"`
	Nodes        []Node            `json:"nodes"`
	Message      string            `json:"message,omitempty"`
	// GuestDataPlane 是最近一次内核切换时的 Guest 数据面验证结果（P0-01/R07）。
	// unavailable/failed/cancelled/timeout 都表示未通过严格闸门，不会提交运行内核。
	GuestDataPlane *GuestDataPlaneResult `json:"guest_data_plane,omitempty"`
	// BrowserDataPlane 是浏览器本地 SOCKS 数据面的最近一次验证结果（R07）。
	BrowserDataPlane *GuestDataPlaneResult `json:"browser_data_plane,omitempty"`
	// PendingKernel 是停止态保存、等待下次启动验证的内核选择（R07）。
	// 运行态切换必须 verified，不会写 pending；停止态只写 pending，不报运行成功。
	PendingKernel *PendingKernelInfo `json:"pending_kernel,omitempty"`
}

// PendingKernelInfo 是停止态离线保存的内核配置状态。
type PendingKernelInfo struct {
	Kernel    string `json:"kernel"`
	Status    string `json:"status"` // pending_validation | validation_failed
	NextStart bool   `json:"next_start"`
	Reason    string `json:"reason,omitempty"`
	LastGood  string `json:"last_good,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

// PendingKernelStatusValidation 是待验证状态常量。
const (
	PendingKernelStatusValidation = "pending_validation"
	// PendingKernelStatusFailed 是启动消费候选失败后的终态：不再自动重试，
	// 保留失败原因与上次可用内核，等待用户处理或重新保存。
	PendingKernelStatusFailed = "validation_failed"
)

func pendingKernelSettingKey(id string) string   { return "proxy_kernel_pending:" + id }
func kernelDesiredSettingKey(id string) string   { return "proxy_kernel_desired:" + id }
func kernelEffectiveSettingKey(id string) string { return "proxy_kernel_effective:" + id }
func kernelLastGoodSettingKey(id string) string  { return "proxy_kernel_last_good:" + id }

// markPendingKernel 持久化停止态保存的内核选择（下次启动生效，尚未验证），
// 同时把当前已提交内核记为 last_good，把新选择记为 desired。
func (s *Service) markPendingKernel(id, kernel, reason string, lastGood ...string) error {
	lg := ""
	if len(lastGood) > 0 {
		lg = lastGood[0]
	}
	if strings.TrimSpace(lg) == "" {
		lg = s.lastGoodKernel(id)
	}
	if lg == "" {
		if cur, err := s.Store.Setting(kernelSettingKey(id)); err == nil {
			lg = strings.TrimSpace(cur)
		}
	}
	info := PendingKernelInfo{
		Kernel:    kernel,
		Status:    PendingKernelStatusValidation,
		NextStart: true,
		Reason:    reason,
		LastGood:  lg,
		UpdatedAt: now(),
	}
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	values := map[string]string{pendingKernelSettingKey(id): string(b), kernelDesiredSettingKey(id): kernel, kernelSettingKey(id): kernel}
	if lg != "" {
		values[kernelLastGoodSettingKey(id)] = lg
	}
	if s.writeKernelSettingHook != nil {
		if err := s.writeKernelSettingHook(kernelSettingKey(id), kernel); err != nil {
			return err
		}
	}
	return s.Store.SetSettingsAtomic(values)
}

// clearPendingKernel 在运行态严格验证通过并提交后清除 pending 标记。
func (s *Service) clearPendingKernel(id string) {
	_ = s.Store.SetSetting(pendingKernelSettingKey(id), "")
}

// markPendingKernelFailed 把 pending 记录置为失败终态（保留 Kernel/LastGood/
// 原因），这样 Start 不会把它当作待验证项反复自动重试，也不会让 pending 永久
// 停留在“启动成功”的假象里。
func (s *Service) markPendingKernelFailed(id, reason string, fallbackKernel ...string) {
	info := s.PendingKernel(id)
	if info == nil {
		kernel := ""
		if len(fallbackKernel) > 0 {
			kernel = strings.TrimSpace(fallbackKernel[0])
		}
		info = &PendingKernelInfo{Kernel: kernel, Status: PendingKernelStatusFailed, UpdatedAt: now()}
	}
	info.Status = PendingKernelStatusFailed
	info.NextStart = false
	info.Reason = reason
	info.UpdatedAt = now()
	if b, err := json.Marshal(info); err == nil {
		_ = s.Store.SetSetting(pendingKernelSettingKey(id), string(b))
	}
}

// PendingKernel 读取 pending 标记；不存在或解析失败返回 nil。已失败终态仍
// 可读（UI 展示），但 ActivePendingKernel 只返回待验证记录。
func (s *Service) PendingKernel(id string) *PendingKernelInfo {
	raw, err := s.Store.Setting(pendingKernelSettingKey(id))
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var info PendingKernelInfo
	if json.Unmarshal([]byte(raw), &info) != nil || info.Kernel == "" {
		return nil
	}
	return &info
}

// ActivePendingKernel 返回仍需在下次 Start 消费验证的 pending 记录；失败终态
// 与已清除记录返回 nil。
func (s *Service) ActivePendingKernel(id string) *PendingKernelInfo {
	info := s.PendingKernel(id)
	if info == nil || info.Status != PendingKernelStatusValidation {
		return nil
	}
	return info
}

// lastGoodKernel 读取上次验证通过的内核；缺失时回退到当前 proxy_kernel。
func (s *Service) lastGoodKernel(id string) string {
	if v, err := s.Store.Setting(kernelLastGoodSettingKey(id)); err == nil && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, err := s.Store.Setting(kernelEffectiveSettingKey(id)); err == nil && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, err := s.Store.Setting(kernelSettingKey(id)); err == nil {
		return strings.TrimSpace(v)
	}
	return ""
}

// commitVerifiedKernel 在候选内核通过双数据面验证后，原子记录 desired/
// effective/last_good 与兼容的 proxy_kernel 选择。
func (s *Service) commitVerifiedKernel(id, kernel string) error {
	if s.writeKernelSettingHook != nil {
		if err := s.writeKernelSettingHook(kernelSettingKey(id), kernel); err != nil {
			return err
		}
	}
	// desired/effective/last_good 必须在同一事务内翻转；单独 autocommit 会在
	// 崩溃窗口留下“desired 已更新、effective 仍旧”的歧义状态。
	return s.Store.SetSettingsAtomic(map[string]string{
		kernelSettingKey(id):          kernel,
		pendingKernelSettingKey(id):   "",
		kernelDesiredSettingKey(id):   kernel,
		kernelEffectiveSettingKey(id): kernel,
		kernelLastGoodSettingKey(id):  kernel,
	})
}

// Kernel 读取显式选择或已核实的运行内核。
func (s *Service) Kernel(id string) (string, error) {
	sb, err := s.get(id)
	if err != nil {
		return "", err
	}
	return s.kernel(sb), nil
}

func (s *Service) kernel(sb *Sandbox) string {
	if v, err := s.Store.Setting("proxy_kernel:" + sb.ID); err == nil && strings.TrimSpace(v) != "" {
		if strings.TrimSpace(v) == KernelSingbox {
			return KernelSingbox
		}
		return KernelClash
	}
	// A CLI or worker may run outside the install directory. A missing binary
	// beside that caller must not change the reported live sandbox kernel.
	fallback, other := KernelClash, KernelSingbox
	if _, err := ClashCore(s.Paths); err != nil {
		fallback, other = other, fallback
	}
	if sb.Status == StatusRunning && s.Paths.Local != "" {
		if p, err := s.Paths.LookupPorts(sb.ID); err == nil && s.proxyIdentityMatches(p, sb, other) {
			return other
		}
	}
	return fallback
}

// kernelSettingKey is the persisted proxy kernel choice.
func kernelSettingKey(id string) string { return "proxy_kernel:" + id }

// writeKernelSetting persists the chosen kernel. Tests inject a failure via
// writeKernelSettingHook; production writes the settings table.
func (s *Service) writeKernelSetting(id, kernel string) error {
	if s.writeKernelSettingHook != nil {
		return s.writeKernelSettingHook(kernelSettingKey(id), kernel)
	}
	return s.Store.SetSetting(kernelSettingKey(id), kernel)
}

// kernelRecoverTimeout bounds every rollback step. Recovery must run on an
// independent context created at the actual failure moment (not before the
// candidate probe starts): the request that triggered the switch may already
// be canceled or the probe may have consumed most of the budget, but the old
// kernel, config and guest proxy env must still be restored. It is a var so
// fault-injection tests can shorten it.
var kernelRecoverTimeout = 45 * time.Second

// kernelRestoreVerifyTimeout 是旧内核恢复后复检真实数据面的独立预算。
const kernelRestoreVerifyTimeout = 15 * time.Second

// restoreKernelRuntime stops a failed candidate (if any) and brings the old
// kernel proxy back. It returns an error when the old proxy cannot be
// restarted, the old Guest proxy environment cannot be rewritten, or the
// restored old data plane deterministically fails; the caller then marks the
// sandbox degraded instead of claiming recovery. The old persisted setting is
// rewritten only when it differs from what is already stored, so an unset
// default is not materialized as an empty row. After the old kernel is back,
// the guest proxy profile is idempotently rewritten so the guest points at the
// restored entry (P0-01/R07), and the real old path is re-verified within a
// bounded budget. A restarted process alone is insufficient for recovery.
func (s *Service) restoreKernelRuntime(ctx context.Context, sb *Sandbox, oldStored, oldEffective string, log func(string)) error {
	if log == nil {
		log = func(string) {}
	}
	if cur, err := s.Store.Setting(kernelSettingKey(sb.ID)); err == nil && cur != oldStored {
		if werr := s.writeKernelSetting(sb.ID, oldStored); werr != nil {
			return fmt.Errorf("恢复旧内核设置失败：%w（且旧代理重启未完成）", werr)
		}
	}
	// A failure to stop the candidate/old process must not be swallowed:
	// starting the old kernel on a still-occupied port would otherwise look
	// like a successful recovery.
	if err := StopProxyAt(s.Paths.BrowserDir(sb.ID)); err != nil {
		return fmt.Errorf("停止残留代理进程失败，旧内核恢复中止：%w", err)
	}
	if err := s.startProxyForKernel(ctx, sb, oldEffective, log); err != nil {
		sb.Status = StatusError
		sb.LastError = "degraded: 内核切换失败且旧内核代理未能恢复：" + err.Error()
		_ = s.Store.SaveSandbox(sb)
		return fmt.Errorf("旧内核代理恢复失败（degraded）：%w", err)
	}
	// 旧内核已恢复：把 Guest profile.d 按旧内核契约幂等重写。
	written, err := s.writeCheckedGuestProxyEnv(ctx, sb, oldEffective, nil, log)
	if err != nil {
		sb.Status = StatusError
		sb.LastError = "degraded: 旧内核进程已恢复，但 Guest 代理环境重写失败：" + err.Error()
		_ = s.Store.SaveSandbox(sb)
		return fmt.Errorf("旧内核 Guest 环境恢复失败（degraded）：%w", err)
	}
	// 恢复后必须复检真实旧数据面。运行时确实在跑却无法确认
	// （unavailable/timeout/cancelled/证据不全）时，不能返回 nil 把恢复
	// 当成已验证成功：明确 degraded，由调用方报告。
	if s.runtime != nil {
		verifyCtx, cancel := context.WithTimeout(ctx, kernelRestoreVerifyTimeout)
		spec, specErr := s.guestProxySpecContext(verifyCtx, sb, oldEffective)
		if specErr == nil && written != spec {
			specErr = errors.New("恢复期间 Guest 代理地址或配置已更改")
		}
		if specErr == nil {
			dp := s.verifyGuestDataPlane(verifyCtx, sb, spec)
			verifyErr := verifyCtx.Err()
			cancel()
			if verifyErr != nil || dp.Status != GuestDataPlaneOK || !dp.Verified() {
				if verifyErr != nil {
					dp.Status, dp.ErrorClass, dp.Detail = GuestDataPlaneUnavailable, guestCheckClass(verifyErr), verifyErr.Error()
				}
				sb.Status = StatusError
				sb.LastError = "degraded: 旧内核恢复后数据面未通过（" + dp.Status + "/" + dp.ErrorClass + "）：" + dp.Detail
				_ = s.Store.SaveSandbox(sb)
				return fmt.Errorf("旧内核数据面恢复后验证未通过（degraded，%s/%s）：%s",
					dp.Status, dp.ErrorClass, dp.Detail)
			}
		} else {
			cancel()
			sb.Status = StatusError
			sb.LastError = "degraded: 旧内核已启动，但无法构造 Guest 代理契约复检：" + specErr.Error()
			_ = s.Store.SaveSandbox(sb)
			return fmt.Errorf("旧内核 Guest 契约复检失败（degraded）：%w", specErr)
		}
	}
	if strings.TrimSpace(oldEffective) != "" {
		_ = s.Store.SetSetting(kernelEffectiveSettingKey(sb.ID), oldEffective)
		_ = s.Store.SetSetting(kernelLastGoodSettingKey(sb.ID), oldEffective)
	}
	return nil
}

// startPendingKernelOnStart consumes the stopped-saved pending kernel during
// Start. It builds/starts the candidate, verifies Guest + browser data planes,
// and only then commits effective/last_good and clears pending. On any
// failure it restores last_good (or reports degraded), marks the pending
// record failed terminal, and returns an error so Start does not report a
// running success while the candidate is unverified.
//
// The caller must hold egressMu. handled=false means there was no active
// pending record and the normal start path should run.
func (s *Service) startPendingKernelOnStart(ctx context.Context, sb *Sandbox, log func(string), peerPorts ...int) (bool, error) {
	pk := s.ActivePendingKernel(sb.ID)
	if pk == nil {
		return false, nil
	}
	if log == nil {
		log = func(string) {}
	}
	candidate := strings.TrimSpace(pk.Kernel)
	lastGood := strings.TrimSpace(pk.LastGood)
	if lastGood == "" {
		lastGood = s.lastGoodKernel(sb.ID)
	}
	if lastGood == "" {
		lastGood = s.kernel(sb)
	}
	oldStored := lastGood

	// Guest data-plane probes require an in-memory running status; the DB
	// status is only flipped to running after start() succeeds.
	sb.Status = StatusRunning
	if _, err := s.Paths.EnsurePorts(sb.ID); err != nil {
		return false, fmt.Errorf("待启动内核的端口记录不可用: %w", err)
	}

	fail := func(cause error, prefix string) (bool, error) {
		recoverCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), kernelRecoverTimeout)
		defer cancel()
		rerr := s.restoreKernelRuntime(recoverCtx, sb, oldStored, lastGood, log)
		s.markPendingKernelFailed(sb.ID, prefix+"："+cause.Error())
		if rerr != nil {
			return true, fmt.Errorf("%s；恢复上次可用内核失败（degraded）：%v；原始错误：%w", prefix, rerr, cause)
		}
		return true, fmt.Errorf("%s，已恢复上次可用内核 %s：%w", prefix, lastGood, cause)
	}

	if err := StopProxyAt(s.Paths.BrowserDir(sb.ID)); err != nil {
		return fail(err, "启动前停止残留代理失败")
	}
	if err := s.startProxyForKernel(ctx, sb, candidate, log); err != nil {
		return fail(err, "候选内核启动失败")
	}
	// The normal Start path ensures the guest agent after bringing the proxy
	// up; for the pending verification we need it before probing the guest
	// data plane. EnsureGuestAgent is idempotent, so the later Start call is
	// a harmless no-op.
	if s.runtime != nil {
		if err := s.runtime.ensureGuestAgentContext(ctx, sb, peerPorts...); err != nil {
			return fail(err, "候选内核启动后 Guest Agent 就绪失败")
		}
	}

	ports, _ := s.Paths.LookupPorts(sb.ID)
	spec, specErr := s.guestProxySpecContext(ctx, sb, candidate)
	if specErr != nil {
		return fail(specErr, "候选内核 Guest 代理配置未确认")
	}
	dp := s.verifyGuestDataPlane(ctx, sb, spec)
	browserDP := s.verifyBrowserSOCKSDataPlane(ctx, sb, ports)
	strict := s.guestDataPlaneStrictEnabled()

	guestBad := guestHardFail(dp)
	guestUncertain := dp.Status == GuestDataPlaneUnavailable || dp.Status == GuestDataPlaneSkipped
	browserBad := browserHardFail(&browserDP)
	browserUncertain := browserDP.Status == GuestDataPlaneUnavailable ||
		browserDP.Status == GuestDataPlaneSkipped || browserDP.Status == ""
	blocked := guestBad || browserBad || (strict && (guestUncertain || browserUncertain))
	if blocked {
		var reasons []string
		if guestBad {
			reasons = append(reasons, fmt.Sprintf("guest 数据面验证失败（%s/%s）：%s", dp.Status, dp.ErrorClass, dp.Detail))
		}
		if browserBad {
			reasons = append(reasons, fmt.Sprintf("browser 数据面验证失败（%s/%s）：%s", browserDP.Status, browserDP.ErrorClass, browserDP.Detail))
		}
		if strict && (guestUncertain || browserUncertain) && !guestBad && !browserBad {
			reasons = append(reasons, fmt.Sprintf("候选内核数据面无法验证（严格闸门，guest=%s/%s browser=%s/%s）",
				dp.Status, dp.ErrorClass, browserDP.Status, browserDP.ErrorClass))
		}
		if len(reasons) == 0 {
			reasons = append(reasons, fmt.Sprintf("候选内核数据面未通过（guest=%s/%s browser=%s/%s）",
				dp.Status, dp.ErrorClass, browserDP.Status, browserDP.ErrorClass))
		}
		return fail(errors.New(strings.Join(reasons, "；")), "启动候选内核数据面验证失败")
	}

	// Verified: commit desired/effective/last_good and consume pending.
	if err := s.commitGuestProxyEnv(ctx, sb, spec, log); err != nil {
		return fail(err, "候选内核环境写入失败")
	}
	if err := s.commitVerifiedKernel(sb.ID, candidate); err != nil {
		return fail(err, "验证通过但内核设置提交失败")
	}
	if guestUncertain || browserUncertain {
		log(fmt.Sprintf("启动时内核 %s 已提交，Guest 或浏览器数据面未完全验证", candidate))
	} else {
		log(fmt.Sprintf("启动时待验证内核 %s 已通过 Guest/浏览器数据面验证并提交", candidate))
	}
	return true, nil
}

func (s *Service) commitGuestProxyEnv(ctx context.Context, sb *Sandbox, spec GuestProxySpec, log func(string)) error {
	commitCtx, cancel := context.WithTimeout(ctx, kernelRestoreVerifyTimeout)
	defer cancel()
	_, err := s.writeCheckedGuestProxyEnv(commitCtx, sb, spec.Kernel, &spec, log)
	if commitCtx.Err() != nil {
		return commitCtx.Err()
	}
	return err
}

// guestDataPlaneStrictEnabled 决定运行态内核切换是否要求 Guest/浏览器数据面
// 全部 verified（R07）。默认严格：failed/unavailable/timeout/cancelled 都不提交，
// 并恢复旧内核。仅当显式设置 LEE_SANDBOX_KERNEL_GUEST_STRICT=0/false/no/off
// （或测试字段强制关闭）时，才退回“unavailable 可 best-effort 提交”的旧行为；
// failed 始终阻断。测试字段 guestDataPlaneStrict=true 可强制开启。
func (s *Service) guestDataPlaneStrictEnabled() bool {
	if s.guestDataPlaneStrict {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv("LEE_SANDBOX_KERNEL_GUEST_STRICT")))
	switch v {
	case "0", "false", "no", "off":
		return false
	case "1", "true", "yes", "on":
		return true
	default:
		return true // R07：默认严格
	}
}

// dataPlaneVerified 是运行态提交前的统一判定：Guest 与浏览器 SOCKS 都必须
// 真实 verified（状态 ok 且认证负例/应答证据齐全）。仅状态为 ok 但缺少
// 匿名拒绝、nonce 应答等证据时，不能视为通过。浏览器结果缺省（未执行）时
// 按 unavailable 处理。
func dataPlaneVerified(guest GuestDataPlaneResult, browser *GuestDataPlaneResult) (bool, string) {
	if guest.Status != GuestDataPlaneOK || !guest.Verified() {
		return false, "guest 数据面验证失败（" + guest.Status + "/" + guest.ErrorClass + "）"
	}
	if browser == nil || browser.Status != GuestDataPlaneOK || !browser.ResponseMatched {
		cls := ""
		if browser != nil {
			cls = browser.ErrorClass
		}
		return false, "browser 数据面验证失败（" + browserStatus(browser) + "/" + cls + "）"
	}
	return true, ""
}

// guestHardFail 表示确定性失败：failed/cancelled/timeout，或状态为 ok 但
// 证据不完整（匿名未拒绝、应答不匹配等）。任何严格模式都不提交。
func guestHardFail(dp GuestDataPlaneResult) bool {
	if dp.Status == GuestDataPlaneFailed || dp.Status == GuestDataPlaneCancelled ||
		dp.Status == GuestDataPlaneTimeout {
		return true
	}
	return dp.Status == GuestDataPlaneOK && !dp.Verified()
}

// browserHardFail 同 guestHardFail，但浏览器本地 SOCKS 是无认证入口，
// 只要求 TLS+应答匹配（ResponseMatched）。
func browserHardFail(b *GuestDataPlaneResult) bool {
	if b == nil {
		return false // 缺省由 uncertain 处理
	}
	if b.Status == GuestDataPlaneFailed || b.Status == GuestDataPlaneCancelled ||
		b.Status == GuestDataPlaneTimeout {
		return true
	}
	return b.Status == GuestDataPlaneOK && !b.ResponseMatched
}

func browserStatus(b *GuestDataPlaneResult) string {
	if b == nil {
		return GuestDataPlaneUnavailable
	}
	return b.Status
}

// SetKernel 换宿主代理内核。
//
// 停止态：只持久化选择并标记 PendingValidation/NextStart，不报告运行成功、
// 不启动代理；这是显式的离线保存入口。
//
// 运行态（R07 严格闸门，默认开启）：先停旧代理、用候选内核启动并验证端口/属主/
// 控制面，然后必须同时通过 Guest HTTP 代理数据面（匿名/错误凭据被拒、正确凭据
// TLS+nonce）与浏览器 SOCKS 数据面验证。failed/unavailable/timeout/cancelled
// 均不提交，恢复旧内核、旧配置、旧代理进程与 Guest 环境；恢复使用在“实际进入
// recover 的时刻”新建的独立有限超时 ctx，不继承请求取消、也不被候选探测耗时
// 提前耗尽。旧内核起不来或恢复后数据面确定性失败时明确 degraded。
// 仅当显式 LEE_SANDBOX_KERNEL_GUEST_STRICT=0 时退回 unavailable 可 best-effort
// 提交的旧行为；failed/timeout/cancelled 仍阻断。
func (s *Service) SetKernel(ctx context.Context, id, kernel string, log func(string)) (NodesReport, error) {
	if log == nil {
		log = func(string) {}
	}
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	switch kernel {
	case KernelSingbox, KernelClash:
	default:
		return NodesReport{}, fmt.Errorf("%w: 代理内核只认 sing-box 或 mihomo（%s）", ErrInvalid, kernel)
	}
	sb, release, err := s.lockNetworkEdit(id, "set-kernel")
	if err != nil {
		return NodesReport{}, err
	}
	defer release()
	id = sb.ID
	if kernel == KernelClash {
		if _, err := ClashCore(s.Paths); err != nil {
			return NodesReport{}, err
		}
	}
	oldStored, _ := s.Store.Setting(kernelSettingKey(id))
	oldEffective := s.kernel(sb)

	// 停止态：允许离线保存配置，但标记 pending validation/next start，
	// 绝不能报告“运行中已切换成功”。
	if sb.Status != StatusRunning {
		if err := s.markPendingKernel(id, kernel, "沙箱已停止：配置已保存，将在下次启动时验证", oldEffective); err != nil {
			return NodesReport{}, err
		}
		log(fmt.Sprintf("代理内核配置已保存为 %s，待下次启动验证（当前未运行，未提交运行内核）", kernel))
		report, nerr := s.nodesReport(sb.ID, false)
		if nerr != nil {
			return NodesReport{}, nerr
		}
		report.PendingKernel = s.PendingKernel(id)
		report.Message = "内核选择已保存，将在下次启动时验证；当前沙箱未运行。"
		return report, nil
	}

	if sb.webOnly() {
		return NodesReport{}, fmt.Errorf("%w: 请先停止浏览器网络，再更换代理内核", ErrInvalid)
	}

	// Running kernel switching is an explicit proxy restart/reconfiguration.
	// EnsurePorts fills a genuinely missing reservation but never overwrites a
	// corrupt record; pure status/probe reads use LookupPorts.
	if _, err := s.Paths.EnsurePorts(sb.ID); err != nil {
		return NodesReport{}, fmt.Errorf("内核切换前端口记录不可用: %w", err)
	}

	strict := s.guestDataPlaneStrictEnabled()

	// Resolve the guest before touching the healthy proxy. An unknown gateway
	// cannot be waived by the optional transport verification policy.
	spec, specErr := s.guestProxySpecContext(ctx, sb, kernel)
	if specErr != nil {
		return NodesReport{}, fmt.Errorf("内核切换前未能确认 Guest 代理配置，保留原代理：%w", specErr)
	}

	// Running: stop the old proxy first, then start the candidate while the
	// persisted choice is still the old one. startProxyForKernel verifies the
	// listening ports, process ownership and control-plane version.
	if err := StopProxyAt(s.Paths.BrowserDir(sb.ID)); err != nil {
		return NodesReport{}, fmt.Errorf("停止旧内核代理失败，未切换设置：%w", err)
	}
	candidateErr := s.startProxyForKernel(ctx, sb, kernel, log)
	if candidateErr != nil {
		return s.rollbackKernelAfterFailure(ctx, sb, oldStored, oldEffective, log,
			candidateErr, "候选内核启动失败")
	}

	// 控制面/端口/属主通过不等于数据面可用。Guest HTTP CONNECT 与浏览器 SOCKS
	// 是两条独立数据面，都要验证。
	ports, _ := s.Paths.LookupPorts(sb.ID)
	// A legacy sandbox may receive its independent proxy credential on
	// startup. Probe with the newly started listener's credentials.
	spec, specErr = s.guestProxySpecForHost(sb, kernel, spec.Host)
	if specErr != nil {
		return s.rollbackKernelAfterFailure(ctx, sb, oldStored, oldEffective, log, specErr, "候选内核 Guest 代理配置无效")
	}
	dp := s.verifyGuestDataPlane(ctx, sb, spec)
	browserDP := s.verifyBrowserSOCKSDataPlane(ctx, sb, ports)

	guestBad := guestHardFail(dp)
	guestUncertain := dp.Status == GuestDataPlaneUnavailable || dp.Status == GuestDataPlaneSkipped
	browserBad := browserHardFail(&browserDP)
	browserUncertain := browserDP.Status == GuestDataPlaneUnavailable ||
		browserDP.Status == GuestDataPlaneSkipped || browserDP.Status == ""

	// 严格模式（默认）：不确定（unavailable/skipped/未执行）也阻断；非严格
	// 显式关闭时仅放行不确定结果（best-effort 提交并告警）。确定性失败、
	// 超时、取消、证据不完整在任何模式都阻断。
	blocked := guestBad || browserBad || (strict && (guestUncertain || browserUncertain))
	if blocked {
		var reasons []string
		if guestBad {
			reasons = append(reasons, fmt.Sprintf("guest 数据面验证失败（%s/%s）：%s",
				dp.Status, dp.ErrorClass, dp.Detail))
		}
		if browserBad {
			reasons = append(reasons, fmt.Sprintf("browser 数据面验证失败（%s/%s）：%s",
				browserDP.Status, browserDP.ErrorClass, browserDP.Detail))
		}
		if strict && (guestUncertain || browserUncertain) && !guestBad && !browserBad {
			reasons = append(reasons, fmt.Sprintf("候选内核数据面无法验证（严格闸门，guest=%s/%s browser=%s/%s）",
				dp.Status, dp.ErrorClass, browserDP.Status, browserDP.ErrorClass))
		}
		if len(reasons) == 0 {
			reasons = append(reasons, fmt.Sprintf("候选内核数据面未通过（guest=%s/%s browser=%s/%s）",
				dp.Status, dp.ErrorClass, browserDP.Status, browserDP.ErrorClass))
		}
		cause := errors.New(strings.Join(reasons, "；"))
		prefix := "候选内核数据面验证失败"
		if !guestBad && !browserBad {
			prefix = "候选内核数据面无法验证（严格闸门）"
		}
		return s.rollbackKernelAfterFailure(ctx, sb, oldStored, oldEffective, log, cause, prefix)
	}

	// 双数据面 verified（或显式关闭严格模式的不确定豁免）：此刻才提交持久化选择。
	if err := s.commitGuestProxyEnv(ctx, sb, spec, log); err != nil {
		return s.rollbackKernelAfterFailure(ctx, sb, oldStored, oldEffective, log, err, "候选内核环境写入失败")
	}
	if err := s.commitVerifiedKernel(sb.ID, kernel); err != nil {
		return s.rollbackKernelAfterFailure(ctx, sb, oldStored, oldEffective, log, err, "内核设置写入失败")
	}
	if !strict && (guestUncertain || browserUncertain) {
		log(fmt.Sprintf("警告：数据面未完全验证（guest=%s browser=%s）；内核已提交但未做完整真实流量确认",
			dp.Status, browserDP.Status))
	} else {
		log(fmt.Sprintf("代理内核已切到 %s（Guest 与浏览器数据面验证通过）", kernel))
	}
	report, err := s.nodesReport(sb.ID, false)
	if err != nil {
		return NodesReport{}, err
	}
	report.GuestDataPlane = &dp
	b := browserDP
	report.BrowserDataPlane = &b
	return report, nil
}

// rollbackKernelAfterFailure 在“实际进入恢复”的时刻构造独立有限超时 ctx
// （不继承请求取消，也不从候选启动前开始计时），执行旧内核恢复与 Guest 环境
// 重写，并把候选失败原因与恢复结果组合成错误。旧内核恢复失败时
// restoreKernelRuntime 已把沙箱标记为 degraded，错误文本保留 degraded 字样。
func (s *Service) rollbackKernelAfterFailure(reqCtx context.Context, sb *Sandbox, oldStored, oldEffective string, log func(string), cause error, prefix string) (NodesReport, error) {
	recoverCtx, cancelRecover := context.WithTimeout(context.WithoutCancel(reqCtx), kernelRecoverTimeout)
	defer cancelRecover()
	if rerr := s.restoreKernelRuntime(recoverCtx, sb, oldStored, oldEffective, log); rerr != nil {
		return NodesReport{}, fmt.Errorf("%s：%v；%v", prefix, cause, rerr)
	}
	return NodesReport{}, fmt.Errorf("%s，已恢复旧内核代理：%w", prefix, cause)
}

// clashSecret 是控制口的密码。按沙箱算出来，不用额外存，重启后也一致。
func clashSecret(sb *Sandbox) string {
	sum := sha256.Sum256([]byte("clash|" + sb.ID + "|" + sb.RootPassword))
	return hex.EncodeToString(sum[:16])
}

// ClashCore 找宿主上的 mihomo。
func ClashCore(p Paths) (string, error) {
	if c, err := hostCoreFile(p, "mihomo", "LEE_SANDBOX_MIHOMO"); err != nil || c != "" {
		return c, err
	}
	if c := bundledAsset("mihomo.exe", "mihomo-windows-amd64.exe", "mihomo"); c != "" {
		return c, nil
	}
	return "", errors.New("sbx: mihomo is not installed; put mihomo.exe beside the program or in host-tools/mihomo")
}

// validateNodeLink 在建出口那一刻就把分享链接解一遍。解不开的链接进了库，线路池
// 里就多一个永远选不上的节点（mihomo 配置里根本没有它），所以这里直接拒绝。
func validateNodeLink(link string) error {
	eg, parseErr := NewEgress("", link)
	if parseErr != nil {
		return parseErr
	}
	nodes, err := managedproxy.Parse([]byte(eg.NodeLink+"\n"), "check")
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		return errors.New("链接里没有节点")
	}
	return nil
}

// Runtime selectors and visible labels share the same disambiguation rules,
// but may have different bases after a display-only subscription refresh.
func nodeNames() func(string, string) string {
	used := map[string]bool{clashGroup: true, "DIRECT": true, "REJECT": true, "GLOBAL": true}
	return func(base, id string) string {
		base = firstNonEmpty(strings.TrimSpace(base), id)
		name := base
		for seq := 2; used[name]; seq++ {
			name = fmt.Sprintf("%s (%d)", base, seq)
		}
		used[name] = true
		return name
	}
}

func nodeDisplayNames(pool []*Egress, selectors map[string]string) map[string]string {
	next := nodeNames()
	names := make(map[string]string, len(selectors))
	for _, e := range pool {
		if e != nil && selectors[e.ID] != "" {
			names[e.ID] = next(e.Name, e.ID)
		}
	}
	return names
}

// clashNodes renders the controller's selector names, not their UI labels.
func clashNodes(pool []*Egress) (proxies []map[string]any, names []string, nameByID map[string]string, skipped []string) {
	proxies = make([]map[string]any, 0, len(pool))
	names = make([]string, 0, len(pool))
	skipped = nil
	nameByID = make(map[string]string, len(pool))
	nextName := nodeNames()
	for _, egress := range pool {
		if egress == nil {
			continue
		}
		link := strings.TrimSpace(egress.NodeLink)
		if link == "" {
			skipped = append(skipped, egress.Name+"：没有分享链接")
			continue
		}
		nodes, err := managedproxy.Parse([]byte(link+"\n"), egress.ID)
		if err != nil || len(nodes) == 0 {
			skipped = append(skipped, egress.Name+"：链接没解开")
			continue
		}
		config := map[string]any{}
		for k, v := range nodes[0].Config {
			config[k] = v
		}
		name := nextName(firstNonEmpty(egress.selectorBase, egress.Name), egress.ID)
		config["name"] = name
		proxies = append(proxies, config)
		names = append(names, name)
		nameByID[egress.ID] = name
	}
	return proxies, names, nameByID, skipped
}

// renderClashConfig 渲染一份 mihomo 配置：浏览器走本机 socks，沙箱走带口令的
// socks listener，整池节点挂在 selector「线路」下，其余按沙箱的分流规则走。
func renderClashConfig(ports Ports, proxies []map[string]any, names []string, vmUser, vmPassword, secret string, bypass, telemetry []string) []byte {
	rules := make([]string, 0, len(bypass)+len(telemetry)+8)
	for _, domain := range telemetry {
		domain = strings.TrimSpace(domain)
		if domain != "" {
			rules = append(rules, "DOMAIN-SUFFIX,"+domain+",REJECT")
		}
	}
	target := clashGroup
	if len(names) == 0 {
		target = "REJECT"
	}
	for _, domain := range LockedProxyDomains {
		rules = append(rules, "DOMAIN-SUFFIX,"+domain+","+target)
	}
	for _, rule := range bypass {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		if strings.Contains(rule, "/") {
			rules = append(rules, "IP-CIDR,"+rule+",DIRECT,no-resolve")
		} else {
			rules = append(rules, "DOMAIN-SUFFIX,"+rule+",DIRECT")
		}
	}
	// 节点自己在公网，走代理会死循环；内网地址和回环直接出。节点地址是域名时
	// 也要直连（有些机场给的是域名，解析出多个 IP，只写 IP 规则挡不住域名请求）。
	seenServer := map[string]bool{}
	for _, proxy := range proxies {
		if server, ok := proxy["server"].(string); ok && server != "" {
			server = strings.TrimSpace(server)
			if server == "" || seenServer[server] {
				continue
			}
			seenServer[server] = true
			if looksLikeIPv4(server) {
				rules = append(rules, "IP-CIDR,"+server+"/32,DIRECT,no-resolve")
			} else {
				rules = append(rules, "DOMAIN-SUFFIX,"+server+",DIRECT")
			}
		}
	}
	rules = append(rules,
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
	)
	rules = append(rules, "MATCH,"+target)
	config := map[string]any{
		"mode":                "rule",
		"log-level":           "warning",
		"ipv6":                false,
		"bind-address":        "127.0.0.1",
		"socks-port":          ports.BrowserSocks,
		"external-controller": fmt.Sprintf("127.0.0.1:%d", ports.ClashAPI),
		"secret":              secret,
		// mixed = SOCKS5 + HTTP CONNECT 同一个口：沙箱内 guestd 用 socks5h，
		// Claude Code CLI 一类只认 HTTP(S)_PROXY 的程序也能走这个口出网。
		"dns": map[string]any{
			"enable":     true,
			"ipv6":       false,
			"nameserver": []string{"https://1.1.1.1/dns-query", "https://dns.google/dns-query"},
		},
		"profile": map[string]any{"store-selected": true, "store-fake-ip": false},
		"rules":   rules,
	}
	var listeners []map[string]any
	for i, host := range guestBindAddresses() {
		name := "guest-socks"
		if i > 0 {
			name = fmt.Sprintf("guest-wsl-%d", i)
		}
		listeners = append(listeners, map[string]any{"name": name, "type": "mixed", "listen": host, "port": ports.VMSocks, "users": []map[string]any{{"username": vmUser, "password": vmPassword}}})
	}
	config["listeners"] = listeners
	if len(proxies) > 0 {
		config["proxies"] = proxies
		config["proxy-groups"] = []map[string]any{{
			"name":    clashGroup,
			"type":    "select",
			"proxies": names,
		}}
	}
	var buf bytes.Buffer
	encoder := yaml.NewEncoder(&buf)
	encoder.SetIndent(2)
	if err := encoder.Encode(config); err != nil {
		// 配置是纯数据拼出来的，编不出来只可能是节点里塞了非 YAML 类型。
		return []byte("# clash 配置渲染失败：" + err.Error() + "\n")
	}
	encoder.Close()
	return buf.Bytes()
}

// looksLikeIPv4 只认点分四段，够用来判断节点地址能不能写成 /32 直连规则。
func looksLikeIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// WriteClashConfig 渲染沙箱的 mihomo 配置，线路池整个装进去。
func WriteClashConfig(p Paths, sb *Sandbox, pool []*Egress) (Ports, string, error) {
	ports, err := p.LookupPorts(sb.ID)
	if err != nil {
		return ports, "", err
	}
	proxies, names, ids, _ := clashNodes(pool)
	if sb.CustomEgressID != "" && ids[sb.CustomEgressID] == "" {
		return ports, "", errors.New("当前出口无法解析，已停止启动，未选用其他线路")
	}
	if len(proxies) == 0 {
		return ports, "", errors.New("sbx: 线路池里没有能用的节点；先加一条出口")
	}
	// VLESS 节点（尤其 REALITY + vision）由 Xray-core sidecar 承接：mihomo 里
	// 只留一个本地 socks5 入口，节点名不变，线路选择与分流规则原样保留。
	if err := validateBypassRulesJSON(sb.BypassRulesJSON); err != nil {
		return ports, "", fmt.Errorf("sbx: bypass 规则非法: %w", err)
	}
	xports, _, xerr := WriteXraySidecar(p, sb, pool)
	if xerr != nil {
		return ports, "", xerr
	}
	success := false
	defer func() {
		if !success && len(xports) > 0 {
			_ = stopXraySidecars(p.BrowserDir(sb.ID))
		}
	}()
	if len(xports) > 0 {
		for i, pr := range proxies {
			name, _ := pr["name"].(string)
			if pt, ok := xports[name]; ok {
				proxies[i] = map[string]any{
					"name":   name,
					"type":   "socks5",
					"server": "127.0.0.1",
					"port":   pt,
				}
			}
		}
	}
	var bypass []string
	json.Unmarshal([]byte(sb.BypassRulesJSON), &bypass)
	user, password := vmSocksCredential(sb)
	config := renderClashConfig(ports, proxies, names, user, password, clashSecret(sb), bypass, sb.TelemetryDomains())
	dir := p.BrowserDir(sb.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ports, "", err
	}
	configPath := filepath.Join(dir, "host-clash.yaml")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		return ports, "", err
	}
	success = true
	return ports, configPath, nil
}

// StartClash 起 mihomo，并等到两个 socks 口都能连上。结构化 PID 身份记录在
// 端口与属主校验通过后原子写入；启动失败只杀候选进程，不留 PID 记录。
func StartClash(ctx context.Context, core, configPath string, ports Ports, opts ...ProxyStartOption) (*Proxy, error) {
	loaded, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	id := ProxyStartIdentity{Role: proxyRoleClash}
	for _, o := range opts {
		o(&id)
	}
	dir := filepath.Dir(configPath)
	pidPath := clashPIDPath(dir)
	if err := ensureProxyPIDWritable(pidPath); err != nil {
		return nil, err
	}
	logPath := filepath.Join(dir, "host-clash.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer logf.Close()
	cmd := exec.Command(core, "-d", dir, "-f", configPath)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = hideWindow()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("sbx: start mihomo: %w", err)
	}
	px := &Proxy{cmd: cmd, Ports: ports, Config: configPath}
	if err := waitForPorts(ctx, logPath, ports.BrowserSocks, ports.VMSocks, ports.ClashAPI); err != nil {
		px.Stop()
		return nil, err
	}
	if !proxyPortOwnersMatch(cmd.Process.Pid, ports.BrowserSocks, ports.VMSocks, ports.ClashAPI) {
		px.Stop()
		return nil, fmt.Errorf("sbx: 代理端口被其他进程占用（不是本次启动的 mihomo），已停止候选进程")
	}
	rec := &ProxyPIDRecord{
		Version:            proxyRecordVersion,
		SandboxID:          id.SandboxID,
		Generation:         id.Generation,
		PID:                cmd.Process.Pid,
		ProcessCreatedAtMS: processCreationMS(cmd.Process.Pid),
		ExePath:            core,
		ConfigPath:         configPath,
		ConfigSHA256:       fmt.Sprintf("%x", sha256.Sum256(loaded)),
		Role:               id.Role,
		StartedAt:          now(),
	}
	if err := writeProxyPIDRecordAtomic(pidPath, rec); err != nil {
		px.Stop()
		return nil, fmt.Errorf("sbx: 写入 mihomo PID 身份记录失败：%w", err)
	}
	return px, nil
}

func clashPIDPath(browserDir string) string { return filepath.Join(browserDir, "host-clash.pid") }

// proxyVersion 问控制口它是谁。两个内核的控制口形状一样，连 meta 都一起回（sing-box
// 的 clash-api 也报 meta:true），只有 version 串能分清："sing-box …" 还是 "1.19.x"。
func proxyVersion(ports Ports, secret string) (version string, ok bool) {
	request, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/version", ports.ClashAPI), nil)
	if err != nil {
		return "", false
	}
	if secret != "" {
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	client := controllerClient(3 * time.Second)
	resp, err := client.Do(request)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// 401/403 means the control plane did not authenticate the request and
		// must never be treated as a healthy proxy. A non-2xx status is likewise
		// an explicit failure rather than an unknown-but-ok version.
		return "", false
	}
	var reply struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
		return "", false
	}
	if strings.TrimSpace(reply.Version) == "" {
		return "", false
	}
	return reply.Version, true
}

// isSingboxVersion 认 sing-box 的版本串（"sing-box unknown" / "sing-box 1.13.19"）。
func isSingboxVersion(version string) bool {
	return strings.Contains(strings.ToLower(version), "sing-box")
}

// proxyIs 判断沙箱要的那个内核是不是已经在跑。端口开着不算：两个内核共用同一套
// 端口，上一个内核还占着时端口照样连得上，只有控制口报的版本能说明是谁。
func (s *Service) proxyIs(ports Ports, sb *Sandbox, kernel string) bool {
	if !s.proxyIdentityMatches(ports, sb, kernel) {
		return false
	}
	// Older sing-box deployments exposed a controller without authentication.
	// Only the explicit start/repair path may replace such an instance.
	if kernel == KernelSingbox {
		if _, open := proxyVersion(ports, ""); open {
			return false
		}
	}
	version, ok := proxyVersion(ports, clashSecret(sb))
	if !ok || strings.TrimSpace(version) == "" {
		// 401、空版本、连接失败和非 2xx 都不能证明目标代理健康；调用方会
		// fail-closed 地停止并重建，而不是默认复用或直连。
		return false
	}
	if kernel == KernelClash && isSingboxVersion(version) {
		return false
	}
	if kernel == KernelSingbox && !isSingboxVersion(version) {
		return false
	}
	return true
}

// Both kernels expose a local control API. Never forward a sandbox credential
// on a redirect, through a system proxy, or over a previous process's socket.
func controllerClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// clashDo 调控制口。secret 是 mihomo 的 secret，走 Bearer 头。刚起来的 mihomo
// 控制口可能还差一拍，连不上就重试几秒，别把一次点击判死。
func clashDo(ports Ports, secret, method, path string, body any, reply any) error {
	var payload []byte
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = data
	}
	build := func() (*http.Request, error) {
		var reader *bytes.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		} else {
			reader = bytes.NewReader(nil)
		}
		request, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", ports.ClashAPI, path), reader)
		if err != nil {
			return nil, err
		}
		if payload != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if secret != "" {
			request.Header.Set("Authorization", "Bearer "+secret)
		}
		return request, nil
	}
	client := controllerClient(8 * time.Second)
	deadline := time.Now().Add(5 * time.Second)
	var (
		resp *http.Response
		err  error
	)
	for {
		request, err := build()
		if err != nil {
			return err
		}
		resp, err = client.Do(request)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusBadRequest {
			// 400 基本只有一种：要选的节点不在内核当前那份配置里（线路池改过还没重启）。
			return fmt.Errorf("sbx: 内核里没有这个节点，请重启一次沙箱让代理读新线路池")
		}
		return fmt.Errorf("sbx: mihomo 控制口返回 %d", resp.StatusCode)
	}
	if reply == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(reply)
}

// ClashSelect 把 selector 指到某个节点上。mihomo 会把这个选择记进 cache.db，
// 下次启动还是它（profile.store-selected）。
func ClashSelect(ports Ports, secret, node string) error {
	path := "/proxies/" + url.PathEscape(clashGroup)
	// Read back the selection: a 2xx response alone does not prove the
	// selector actually points at the requested node.
	deadline := time.Now().Add(2 * time.Second)
	var lastErr error
	for {
		if err := clashDo(ports, secret, http.MethodPut, path, map[string]string{"name": node}, nil); err != nil {
			return err
		}
		now, serr := ClashSelected(ports, secret)
		if serr == nil && now == node {
			return nil
		}
		if serr != nil {
			lastErr = serr
		} else {
			lastErr = fmt.Errorf("选择器回读为 %q，期望 %q", now, node)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sbx: 节点选择未生效：%w", lastErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// ClashSelected 读 selector 当前指着谁。
func ClashSelected(ports Ports, secret string) (string, error) {
	var reply struct {
		Now string `json:"now"`
	}
	if err := clashDo(ports, secret, http.MethodGet, "/proxies/"+url.PathEscape(clashGroup), nil, &reply); err != nil {
		return "", err
	}
	return reply.Now, nil
}

// ClashSelectorHasNode reports whether the running selector's option list
// contains node. A selector rebuilt without the restored egress fails this
// check before any switch is attempted.
func ClashSelectorHasNode(ports Ports, secret, group, node string) (bool, error) {
	var reply struct {
		All []string `json:"all"`
	}
	if err := clashDo(ports, secret, http.MethodGet, "/proxies/"+url.PathEscape(group), nil, &reply); err != nil {
		return false, err
	}
	for _, n := range reply.All {
		if n == node {
			return true, nil
		}
	}
	return false, nil
}

// ClashDelay uses the loopback controller; callers that need cancellation
// use clashDelayContext directly.
func ClashDelay(ports Ports, secret, node string, budget time.Duration) int {
	d, _ := clashDelayContext(context.Background(), ports, secret, node, budget)
	return d
}

// Nodes 列出线路池里的节点。跑着 mihomo 时以控制口为准：真正的当前节点是它说了算。
func (s *Service) Nodes(id string) (NodesReport, error) {
	return s.nodesReport(id, true)
}

func (s *Service) nodesReport(id string, verify bool) (NodesReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return NodesReport{}, err
	}
	kernel := s.kernel(sb)
	pool, err := s.poolEgresses(sb)
	if err != nil {
		return NodesReport{}, err
	}
	proxies, names, nameByID, skipped := clashNodes(pool)
	report := NodesReport{
		SandboxID:  sb.ID,
		RouteState: reportRouteState(sb.Status, false),
		Kernel:     kernel,
		Group:      clashGroup,
		Running:    sb.Status == StatusRunning,
		Nodes:      make([]Node, 0, len(proxies)),
	}
	idsByName := make(map[string]string, len(nameByID))
	for id, name := range nameByID {
		idsByName[name] = id
	}
	display := nodeDisplayNames(pool, nameByID)
	for i, proxy := range proxies {
		id := idsByName[names[i]]
		node := Node{Name: display[id], selectorName: names[i], EgressID: id, Delay: -1}
		if typ, ok := proxy["type"].(string); ok {
			node.Type = typ
		}
		if server, ok := proxy["server"].(string); ok {
			node.Server = server
		}
		report.Nodes = append(report.Nodes, node)
	}
	report.Selected = display[sb.CustomEgressID]
	if verify && report.Running && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") {
		if ports, err := s.Paths.LookupPorts(sb.ID); err == nil {
			selected, e := s.inspectLaunchRoute(sb, ports, kernel)
			if selected != "" {
				report.Selected = display[idsByName[selected]]
			}
			report.RouteState = reportRouteState(sb.Status, e == nil && (kernel != KernelClash || idsByName[selected] == sb.CustomEgressID))
		}
	} else if kernel == KernelClash && report.Running {
		if ports, err := s.Paths.LookupPorts(sb.ID); err == nil && s.proxyIdentityMatches(ports, sb, KernelClash) {
			if now, err := ClashSelected(ports, clashSecret(sb)); err == nil && now != "" {
				report.Selected = display[idsByName[now]]
			}
		}
	}
	for i := range report.Nodes {
		report.Nodes[i].Active = report.Nodes[i].Name == report.Selected
	}
	if kernel == KernelSingbox {
		report.Message = "当前是 sing-box 内核：一次只走一条线路，换线路会重启代理。切到 mihomo 就能在一个进程里挑节点。"
	}
	if len(skipped) > 0 {
		report.Message = strings.Join(skipped, "；")
	}
	// 停止态附带待验证内核选择；运行态的 pending 已在验证提交时清除，
	// 正常启动未走 SetKernel 时也不在运行报告里宣称“待启动”。
	if !report.Running {
		report.PendingKernel = s.PendingKernel(sb.ID)
	}
	return report, nil
}

// SelectNode 切节点。mihomo 内核下只改选择不重启；sing-box 内核下退回换线路。
func (s *Service) SelectNode(ctx context.Context, id, name string, log func(string)) (NodesReport, error) {
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.get(id)
	if err != nil {
		return NodesReport{}, err
	}
	pool, err := s.poolEgresses(sb)
	if err != nil {
		return NodesReport{}, err
	}
	egressID := nodeChoiceID(pool, name, s.kernel(sb) == KernelSingbox)
	if egressID == "" {
		return NodesReport{}, fmt.Errorf("%w: 线路池中没有这个可用节点，请刷新列表后重试", ErrInvalid)
	}
	// 统一走 SelectLine：先检查是否仍在线路池内、未过期/禁用，再应用运行时
	// 选择并验证，成功后才一次性写入数据库；失败不会先改记录或绕过校验。
	selection, err := s.SelectLine(ctx, sb.ID, egressID, log)
	if err != nil {
		return NodesReport{}, err
	}
	// The selector transaction has released its locks. Read the current
	// selector exactly once rather than certifying a stored fallback label.
	report, err := s.Nodes(sb.ID)
	if err == nil {
		report.Verification = selection.Verification
	}
	return report, err
}

// Node labels include disambiguating suffixes and reserved names. Resolve the
// displayed label before the legacy sing-box ID fallback, exactly as Nodes does.
func nodeChoiceID(pool []*Egress, name string, allowID bool) string {
	_, _, byID, _ := clashNodes(pool)
	for id, label := range nodeDisplayNames(pool, byID) {
		if name == label {
			return id
		}
	}
	if allowID && byID[name] != "" {
		return name
	}
	return ""
}

// poolEgresses 取线路池里的出口，按 position 顺序；池子空的时候退化到当前出口。
func (s *Service) poolEgresses(sb *Sandbox) ([]*Egress, error) {
	ids, err := s.Store.listLineIDs(sb.ID)
	if err != nil {
		return nil, err
	}
	pool := make([]*Egress, 0, len(ids))
	for _, id := range ids {
		if egress, err := s.Store.GetEgress(id); err == nil && egress != nil {
			pool = append(pool, egress)
		}
	}
	if len(pool) == 0 && sb.CustomEgressID != "" {
		if egress, err := s.Store.GetEgress(sb.CustomEgressID); err == nil && egress != nil {
			pool = append(pool, egress)
		}
	}
	return pool, nil
}

func egressNameByID(pool []*Egress, id string) string {
	for _, egress := range pool {
		if egress.ID == id {
			if egress.Name != "" {
				return egress.Name
			}
			return egress.ID
		}
	}
	return ""
}
