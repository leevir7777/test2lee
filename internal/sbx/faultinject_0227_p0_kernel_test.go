package sbx

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func faultKernelSandbox(t *testing.T, svc *Service, running bool) *Sandbox {
	t.Helper()
	eg := faultInjectCreateEgress(t, svc, "kernel-eg", "trojan://k@example.com:443#k", "")
	return faultDeletePoolSandbox(t, svc, "sbx_kern_01", eg.ID, []string{eg.ID}, LineModeAuto, running)
}

func faultKernelSetting(t *testing.T, svc *Service, id string) string {
	t.Helper()
	v, err := svc.Store.Setting(kernelSettingKey(id))
	if err != nil {
		t.Fatalf("read kernel setting: %v", err)
	}
	return v
}

// Candidate kernel fails to start on a running sandbox: the old kernel must
// be restarted and the persisted setting must stay the old value.
func TestFaultInject0227SetKernelCandidateFailureRestoresOld(t *testing.T) {
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, true)
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	var started []string
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		started = append(started, kernel)
		if kernel == KernelSingbox {
			return errors.New("injected candidate start failure")
		}
		return nil
	}
	p001InstallHook(svc)

	_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err == nil {
		t.Fatal("expected candidate failure")
	}
	if !strings.Contains(err.Error(), "已恢复旧内核代理") {
		t.Fatalf("error should mention old proxy restored: %v", err)
	}
	if got := faultKernelSetting(t, svc, sb.ID); got != KernelClash {
		t.Fatalf("persisted kernel = %q, want %q", got, KernelClash)
	}
	if len(started) != 2 || started[0] != KernelSingbox || started[1] != KernelClash {
		t.Fatalf("start sequence = %v, want [singbox clash]", started)
	}
}

// Candidate starts but persisting the new setting fails: the runtime and the
// stored value must roll back to the old kernel.
func TestFaultInject0227SetKernelDBWriteFailureRestoresOld(t *testing.T) {
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, true)
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	var started []string
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		started = append(started, kernel)
		return nil
	}
	svc.writeKernelSettingHook = func(key, value string) error {
		if value == KernelSingbox {
			return errors.New("injected settings DB failure")
		}
		return svc.Store.SetSetting(key, value)
	}
	// 数据面必须先通过，才会走到写库失败分支；浏览器钩子由测试包默认提供。
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		return r07VerifiedGuestResult(spec)
	}
	p001InstallHook(svc)

	_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err == nil || !strings.Contains(err.Error(), "已恢复旧内核代理") {
		t.Fatalf("expected DB failure + restore, got %v", err)
	}
	if got := faultKernelSetting(t, svc, sb.ID); got != KernelClash {
		t.Fatalf("kernel after DB rollback = %q, want clash", got)
	}
	if len(started) != 2 || started[0] != KernelSingbox || started[1] != KernelClash {
		t.Fatalf("start sequence = %v, want [singbox clash]", started)
	}
}

// Both candidate and old-kernel recovery fail: the error must be explicit
// degraded and the sandbox marked error instead of silently succeeding.
func TestFaultInject0227SetKernelOldRecoveryFailureReportsDegraded(t *testing.T) {
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, true)
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		return errors.New("injected start failure for " + kernel)
	}

	_, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil)
	if err == nil {
		t.Fatal("expected degraded error")
	}
	if !strings.Contains(err.Error(), "degraded") {
		t.Fatalf("error must explicitly say degraded: %v", err)
	}
	got, gerr := svc.get(sb.ID)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if got.Status != StatusError {
		t.Fatalf("sandbox status = %q, want error", got.Status)
	}
}

// Healthy candidate + successful DB commit: only the new kernel is started
// and persisted.
func TestFaultInject0227SetKernelSuccessCommitsAfterHealthyStart(t *testing.T) {
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, true)
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	var started []string
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		started = append(started, kernel)
		return nil
	}
	var written []string
	svc.writeKernelSettingHook = func(key, value string) error {
		written = append(written, value)
		return svc.Store.SetSetting(key, value)
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		return r07VerifiedGuestResult(spec)
	}
	p001InstallHook(svc)

	if _, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil); err != nil {
		t.Fatalf("SetKernel: %v", err)
	}
	if len(started) != 1 || started[0] != KernelSingbox {
		t.Fatalf("start sequence = %v, want [singbox]", started)
	}
	if len(written) != 1 || written[0] != KernelSingbox {
		t.Fatalf("written values = %v, want [singbox]", written)
	}
	if got := faultKernelSetting(t, svc, sb.ID); got != KernelSingbox {
		t.Fatalf("persisted kernel = %q, want sing-box", got)
	}
}

// A stopped sandbox only changes the setting; it must not start a proxy.
func TestFaultInject0227SetKernelStoppedPersistsWithoutStart(t *testing.T) {
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, false)
	started := 0
	svc.startKernelProxyHook = func(context.Context, *Sandbox, string, func(string)) error {
		started++
		return nil
	}

	if _, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil); err != nil {
		t.Fatalf("SetKernel stopped: %v", err)
	}
	if started != 0 {
		t.Fatalf("stopped sandbox must not start proxy, got %d starts", started)
	}
	if got := faultKernelSetting(t, svc, sb.ID); got != KernelSingbox {
		t.Fatalf("persisted kernel = %q, want sing-box", got)
	}
}
