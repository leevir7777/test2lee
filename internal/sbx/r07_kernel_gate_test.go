package sbx

// R07/N16 运行态严格 Guest 双数据面闸门与独立恢复 ctx 的测试。
// 不依赖 WSL：Guest 探针通过 guestDataPlaneProbeHook 注入，浏览器 SOCKS
// 通过 r07BrowserDataPlaneHook 注入；真实本地代理/TLS 分类在 r07_proxy_test.go。

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// init 把浏览器数据面测试钩子默认置为“已验证”，避免旧的内核切换单测
// 依赖真实浏览器 SOCKS 端口。需要模拟浏览器失败的用例用
// setR07BrowserHook 临时覆盖并在结束后还原。
func init() {
	r07BrowserDataPlaneHook = func(_ context.Context, _ *Sandbox, _ Ports) GuestDataPlaneResult {
		return r07VerifiedBrowserResult()
	}
}

func r07VerifiedBrowserResult() GuestDataPlaneResult {
	return GuestDataPlaneResult{
		Status:          GuestDataPlaneOK,
		ResponseMatched: true,
		ProxyURL:        "socks5://127.0.0.1:0",
		Detail:          "r07 test browser socks verified",
	}
}

func r07VerifiedGuestResult(spec GuestProxySpec) GuestDataPlaneResult {
	dp := GuestDataPlaneResult{
		Status:             GuestDataPlaneOK,
		ProxyURL:           spec.SanitizedURL(),
		ResponseMatched:    true,
		AnonymousRejected:  true,
		WrongCredsRejected: true,
	}
	dp.SetWrongCredsProbed()
	return dp
}

func setR07BrowserHook(t *testing.T, fn func(context.Context, *Sandbox, Ports) GuestDataPlaneResult) {
	t.Helper()
	old := r07BrowserDataPlaneHook
	r07BrowserDataPlaneHook = fn
	t.Cleanup(func() { r07BrowserDataPlaneHook = old })
}

// 候选控制面 OK 但 Guest 数据面为 failed/cancelled/timeout/unavailable：
// 默认严格模式一律不提交，恢复旧内核、旧代理进程与 Guest 环境。
func TestR07SetKernelGuestBadStatusesBlockAndRecover(t *testing.T) {
	cases := []struct {
		name      string
		status    string
		class     string
		wantSub   string
		wantStart int
	}{
		{"failed", GuestDataPlaneFailed, ErrClassAuth, "guest 数据面验证失败", 2},
		{"cancelled", GuestDataPlaneCancelled, ErrClassCancelled, "guest 数据面验证失败", 2},
		{"timeout", GuestDataPlaneTimeout, ErrClassTimeout, "guest 数据面验证失败", 2},
		{"unavailable_strict", GuestDataPlaneUnavailable, ErrClassUnavailable, "无法验证", 2},
		{"skipped_strict", GuestDataPlaneSkipped, ErrClassUnavailable, "无法验证", 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("LEE_SANDBOX_KERNEL_GUEST_STRICT", "") // 显式默认严格
			svc, sb := p001KernelService(t)
			var started []string
			svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
				started = append(started, kernel)
				return nil
			}
			svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
				return GuestDataPlaneResult{Status: c.status, ErrorClass: c.class, Detail: "r07 " + c.name}
			}
			installs := p001InstallHook(svc)

			_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
			if err == nil {
				t.Fatal("strict gate must block non-verified guest plane")
			}
			if !strings.Contains(err.Error(), c.wantSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), c.wantSub)
			}
			if !strings.Contains(err.Error(), "已恢复旧内核代理") {
				t.Fatalf("error must report old kernel restored: %v", err)
			}
			if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelClash {
				t.Fatalf("persisted kernel = %q, want clash", got)
			}
			if len(started) != c.wantStart || started[0] != KernelSingbox || started[1] != KernelClash {
				t.Fatalf("start seq = %v, want [singbox clash]", started)
			}
			if len(*installs) == 0 {
				t.Fatal("guest env must be rewritten during recovery")
			}
			if last := (*installs)[len(*installs)-1]; last.Kernel != KernelClash {
				t.Fatalf("recovery install spec kernel = %q, want clash", last.Kernel)
			}
		})
	}
}

// 浏览器 SOCKS 数据面失败同样阻断并恢复，即使 Guest 已 verified。
func TestR07SetKernelBrowserFailureBlocksAndRecovers(t *testing.T) {
	svc, sb := p001KernelService(t)
	var started []string
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		started = append(started, kernel)
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		return r07VerifiedGuestResult(spec)
	}
	setR07BrowserHook(t, func(_ context.Context, _ *Sandbox, _ Ports) GuestDataPlaneResult {
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassTLS, Detail: "bad cert"}
	})
	p001InstallHook(svc)

	_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err == nil || !strings.Contains(err.Error(), "browser 数据面验证失败") {
		t.Fatalf("expected browser gate failure, got %v", err)
	}
	if !strings.Contains(err.Error(), "已恢复旧内核代理") {
		t.Fatalf("expected rollback, got %v", err)
	}
	if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelClash {
		t.Fatalf("persisted = %q, want clash", got)
	}
	if len(started) != 2 || started[1] != KernelClash {
		t.Fatalf("start seq = %v", started)
	}
}

// 请求 ctx 在探测阶段已取消：恢复 ctx 必须独立（WithoutCancel + 新超时），
// 旧内核启动与 Guest 环境重写仍完成。
func TestR07SetKernelCanceledRequestRecoveryIndependentCtx(t *testing.T) {
	svc, sb := p001KernelService(t)
	var mu sync.Mutex
	var oldCtxErr error
	var oldDeadline time.Time
	svc.startKernelProxyHook = func(ctx context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		if kernel == KernelClash {
			mu.Lock()
			defer mu.Unlock()
			oldCtxErr = ctx.Err()
			if dl, ok := ctx.Deadline(); ok {
				oldDeadline = dl
			}
		}
		return nil
	}
	svc.guestDataPlaneProbeHook = func(ctx context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
		// 模拟请求已取消：探针返回 cancelled。
		<-ctx.Done()
		return GuestDataPlaneResult{Status: GuestDataPlaneCancelled, ErrorClass: ErrClassCancelled}
	}
	installs := p001InstallHook(svc)

	reqCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := svc.SetKernel(reqCtx, sb.ID, KernelSingbox, nil)
	if err == nil || !strings.Contains(err.Error(), "已恢复旧内核代理") {
		t.Fatalf("recovery must complete despite canceled request ctx: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if oldCtxErr != nil {
		t.Fatalf("recovery ctx must not inherit request cancellation: %v", oldCtxErr)
	}
	if oldDeadline.IsZero() {
		t.Fatal("recovery ctx should carry a finite deadline")
	}
	if len(*installs) == 0 {
		t.Fatal("guest env rewrite must run under independent recovery ctx")
	}
}

// 探测耗时较长（接近/超过请求预算）后失败：恢复预算必须在“实际进入 recover”
// 时刻重新计算，而不是被候选探测消耗。这里把恢复预算缩短并在探针中 sleep，
// 断言旧内核启动时仍有接近完整的预算。
func TestR07SetKernelLongProbeFailureStillFullRecoverBudget(t *testing.T) {
	oldTimeout := kernelRecoverTimeout
	kernelRecoverTimeout = 3 * time.Second
	t.Cleanup(func() { kernelRecoverTimeout = oldTimeout })

	svc, sb := p001KernelService(t)
	var remaining time.Duration
	var mu sync.Mutex
	svc.startKernelProxyHook = func(ctx context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		if kernel == KernelClash {
			mu.Lock()
			defer mu.Unlock()
			if dl, ok := ctx.Deadline(); ok {
				remaining = time.Until(dl)
			}
		}
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
		time.Sleep(300 * time.Millisecond)
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassTimeout}
	}
	p001InstallHook(svc)

	start := time.Now()
	_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err == nil || !strings.Contains(err.Error(), "已恢复旧内核代理") {
		t.Fatalf("expected recovery after slow probe, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("test took too long; recovery likely used probe-consumed budget: %v", time.Since(start))
	}
	mu.Lock()
	defer mu.Unlock()
	if remaining < 2*time.Second {
		t.Fatalf("recover budget remaining at old-kernel start = %v, want ~3s (not consumed by probe)", remaining)
	}
}

// 旧内核恢复失败：明确 degraded，且不伪装成切换成功。
func TestR07SetKernelOldRecoveryFailureDegraded(t *testing.T) {
	svc, sb := p001KernelService(t)
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		if kernel == KernelClash {
			return errors.New("old proxy crash")
		}
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassTLS}
	}

	_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err == nil || !strings.Contains(err.Error(), "degraded") {
		t.Fatalf("expected degraded error, got %v", err)
	}
	got, gerr := svc.get(sb.ID)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if got.Status != StatusError {
		t.Fatalf("status = %q, want error", got.Status)
	}
}

// 非严格显式关闭（LEE_SANDBOX_KERNEL_GUEST_STRICT=0）时，unavailable 可
// best-effort 提交；但确定性 failed/timeout/cancelled 仍然阻断。
func TestR07SetKernelExplicitNonStrictPolicy(t *testing.T) {
	t.Run("unavailable_commits_best_effort", func(t *testing.T) {
		t.Setenv("LEE_SANDBOX_KERNEL_GUEST_STRICT", "0")
		svc, sb := p001KernelService(t)
		var starts []string
		svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
			starts = append(starts, kernel)
			return nil
		}
		svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
			return GuestDataPlaneResult{Status: GuestDataPlaneUnavailable, ErrorClass: ErrClassUnavailable}
		}
		p001InstallHook(svc)

		report, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
		if err != nil {
			t.Fatalf("non-strict unavailable should commit: %v", err)
		}
		if report.GuestDataPlane == nil || report.GuestDataPlane.Status != GuestDataPlaneUnavailable {
			t.Fatalf("report must carry unavailable evidence: %+v", report.GuestDataPlane)
		}
		if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelSingbox {
			t.Fatalf("persisted = %q, want singbox", got)
		}
		if len(starts) != 1 {
			t.Fatalf("start seq = %v, want [singbox]", starts)
		}
	})

	t.Run("failed_still_blocks", func(t *testing.T) {
		t.Setenv("LEE_SANDBOX_KERNEL_GUEST_STRICT", "0")
		svc, sb := p001KernelService(t)
		svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, _ string, _ func(string)) error { return nil }
		svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
			return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassAuth}
		}
		p001InstallHook(svc)

		_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
		if err == nil || !strings.Contains(err.Error(), "已恢复旧内核代理") {
			t.Fatalf("deterministic failure must still roll back even in non-strict: %v", err)
		}
	})
}

// 停止态：只保存配置并标记 PendingValidation/NextStart，不启动、不报运行成功。
func TestR07SetKernelStoppedPendingValidation(t *testing.T) {
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, false)
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	starts := 0
	svc.startKernelProxyHook = func(context.Context, *Sandbox, string, func(string)) error {
		starts++
		return nil
	}

	report, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err != nil {
		t.Fatalf("stopped save should succeed: %v", err)
	}
	if starts != 0 {
		t.Fatalf("stopped sandbox must not start proxy, starts=%d", starts)
	}
	if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelSingbox {
		t.Fatalf("saved setting = %q, want singbox", got)
	}
	if report.PendingKernel == nil {
		t.Fatal("report must carry PendingKernel")
	}
	if report.PendingKernel.Status != PendingKernelStatusValidation || !report.PendingKernel.NextStart {
		t.Fatalf("pending info wrong: %+v", report.PendingKernel)
	}
	if !strings.Contains(report.Message, "未运行") || strings.Contains(report.Message, "已切换成功") {
		t.Fatalf("stopped message must not claim running success: %q", report.Message)
	}
	// PendingKernel 读取路径一致。
	if pk := svc.PendingKernel(sb.ID); pk == nil || pk.Kernel != KernelSingbox {
		t.Fatalf("PendingKernel readback wrong: %+v", pk)
	}
}

// 运行态双数据面 verified：提交、清 pending、按新契约重写 Guest 环境。
func TestR07SetKernelVerifiedCommitsAndRewrites(t *testing.T) {
	svc, sb := p001KernelService(t)
	var starts []string
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		starts = append(starts, kernel)
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		return r07VerifiedGuestResult(spec)
	}
	installs := p001InstallHook(svc)
	// 预置 pending，提交后应清除。
	if err := svc.markPendingKernel(sb.ID, KernelSingbox, "test"); err != nil {
		t.Fatal(err)
	}

	report, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err != nil {
		t.Fatalf("verified switch should commit: %v", err)
	}
	if report.GuestDataPlane == nil || !report.GuestDataPlane.Verified() {
		t.Fatalf("report guest evidence missing: %+v", report.GuestDataPlane)
	}
	if report.BrowserDataPlane == nil || !report.BrowserDataPlane.ResponseMatched {
		t.Fatalf("report browser evidence missing: %+v", report.BrowserDataPlane)
	}
	if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelSingbox {
		t.Fatalf("persisted = %q", got)
	}
	if svc.PendingKernel(sb.ID) != nil {
		t.Fatal("pending marker must be cleared after verified commit")
	}
	if len(starts) != 1 || starts[0] != KernelSingbox {
		t.Fatalf("start seq = %v", starts)
	}
	if len(*installs) != 1 || (*installs)[0].Kernel != KernelSingbox {
		t.Fatalf("expected one singbox env rewrite, got %+v", *installs)
	}
}

// dataPlaneVerified 纯函数：缺证据的 ok 必须判失败。
func TestR07DataPlaneVerifiedEvidence(t *testing.T) {
	good := r07VerifiedGuestResult(GuestProxySpec{Host: "h", Port: 1})
	browser := r07VerifiedBrowserResult()
	if ok, why := dataPlaneVerified(good, &browser); !ok {
		t.Fatalf("full evidence should verify: %s", why)
	}
	bare := GuestDataPlaneResult{Status: GuestDataPlaneOK}
	if ok, _ := dataPlaneVerified(bare, &browser); ok {
		t.Fatal("status-only guest result must not verify")
	}
	if ok, _ := dataPlaneVerified(good, nil); ok {
		t.Fatal("missing browser result must not verify")
	}
}
