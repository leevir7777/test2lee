package sbx

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Synthetic ports and a temporary database. No WSL command, proxy process,
// browser or upstream network is used by these kernel-transition tests.
func gateway24Fixture(t *testing.T, gateway func() (string, error)) (*Service, *Sandbox, *[]string, *[]GuestProxySpec) {
	t.Helper()
	s, sb := p001KernelService(t)
	s.Paths.Roaming = t.TempDir()
	s.runtime = &Runtime{
		Paths:              s.Paths,
		runningFn:          func(string) (bool, error) { return true, nil },
		ensureGuestAgentFn: func(*Sandbox, ...int) error { return nil },
		guestContextFn: func(ctx context.Context, _ *Sandbox, account, script string) (string, error) {
			if _, ok := ctx.Deadline(); !ok || account != "root" || !strings.Contains(script, "wslinfo") {
				t.Fatal("unexpected guest operation")
			}
			return gateway()
		},
	}
	if err := s.Paths.savePorts(sb.ID, Ports{SSH: 32222, VMSocks: 31111, BrowserSocks: 31222, ClashAPI: 31888}); err != nil {
		t.Fatal(err)
	}
	var started []string
	s.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		started = append(started, kernel)
		return nil
	}
	s.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		return r07VerifiedGuestResult(spec)
	}
	setR07BrowserHook(t, func(context.Context, *Sandbox, Ports) GuestDataPlaneResult { return r07VerifiedBrowserResult() })
	return s, sb, &started, p001InstallHook(s)
}

func TestGateway24NoDefaultOnFailure(t *testing.T) {
	for _, strict := range []string{"1", "0"} {
		t.Run("strict-"+strict, func(t *testing.T) {
			t.Setenv("LEE_SANDBOX_KERNEL_GUEST_STRICT", strict)
			s, sb, started, writes := gateway24Fixture(t, func() (string, error) {
				return "mode=mirrored\ngateway=\n", context.DeadlineExceeded
			})
			if spec, err := s.guestProxySpec(sb, KernelSingbox); !errors.Is(err, context.DeadlineExceeded) || spec.Host != "" {
				t.Error("timed-out gateway silently became a usable contract")
			}
			if err := s.rewriteGuestProxyEnv(t.Context(), sb, KernelClash, nil); !errors.Is(err, context.DeadlineExceeded) || len(*writes) != 0 {
				t.Error("failed gateway query rewrote the profile")
			}
			if _, err := s.SetKernel(t.Context(), sb.ID, KernelSingbox, nil); !errors.Is(err, context.DeadlineExceeded) || len(*started) != 0 || len(*writes) != 0 {
				t.Errorf("running kernel changed on gateway timeout: %v", err)
			}
			if faultKernelSetting(t, s, sb.ID) != KernelClash {
				t.Fatal("unverified kernel was committed")
			}
		})
	}
}

func TestGateway24PendingFailureAndRecovery(t *testing.T) {
	t.Setenv("LEE_SANDBOX_KERNEL_GUEST_STRICT", "0")
	n := 0
	s, sb, _, writes := gateway24Fixture(t, func() (string, error) {
		n++
		if n == 1 {
			return "", context.DeadlineExceeded
		}
		return "mode=nat\ngateway=172.20.0.1\n", nil
	})
	if err := s.markPendingKernel(sb.ID, KernelSingbox, "offline", KernelClash); err != nil {
		t.Fatal(err)
	}
	handled, err := s.startPendingKernelOnStart(t.Context(), sb, nil)
	if !handled || !errors.Is(err, context.DeadlineExceeded) || s.ActivePendingKernel(sb.ID) != nil {
		t.Fatalf("pending gateway failure not propagated: %v", err)
	}
	if len(*writes) != 1 || (*writes)[0].Kernel != KernelClash || (*writes)[0].Host != "172.20.0.1" || faultKernelSetting(t, s, sb.ID) != KernelClash {
		t.Fatal("recovery must use the freshly confirmed original gateway")
	}
}

func TestGateway24RejectDifferentCommitAddress(t *testing.T) {
	n := 0
	s, sb, _, writes := gateway24Fixture(t, func() (string, error) {
		n++
		if n == 1 {
			return "mode=nat\ngateway=172.20.0.1\n", nil
		}
		return "mode=nat\ngateway=172.20.0.2\n", nil
	})
	_, err := s.SetKernel(t.Context(), sb.ID, KernelSingbox, nil)
	if err == nil || len(*writes) != 1 || (*writes)[0].Kernel != KernelClash || (*writes)[0].Host != "172.20.0.2" || faultKernelSetting(t, s, sb.ID) != KernelClash {
		t.Fatalf("changed address committed without verification: %v", err)
	}
}

func TestGateway24MirroredLoopback(t *testing.T) {
	s, sb, _, writes := gateway24Fixture(t, func() (string, error) {
		return "mode=mirrored\ngateway=192.168.0.1\n", nil
	})
	if _, err := s.SetKernel(t.Context(), sb.ID, KernelSingbox, nil); err != nil || len(*writes) != 1 || (*writes)[0].Kernel != KernelSingbox || (*writes)[0].Host != "127.0.0.1" {
		t.Fatalf("confirmed mirrored networking rejected: %v", err)
	}
}

func TestGateway24UseCredentialInstalledAtStartup(t *testing.T) {
	s, sb, _, writes := gateway24Fixture(t, func() (string, error) {
		return "mode=mirrored\ngateway=\n", nil
	})
	s.startKernelProxyHook = func(_ context.Context, box *Sandbox, _ string, _ func(string)) error {
		box.GuestProxyPassword = "temporary-credential-24"
		return nil
	}
	s.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		if spec.Password != "temporary-credential-24" {
			t.Fatal("probe used legacy credentials after startup")
		}
		return r07VerifiedGuestResult(spec)
	}
	if _, err := s.SetKernel(t.Context(), sb.ID, KernelSingbox, nil); err != nil || len(*writes) != 1 || (*writes)[0].Password != "temporary-credential-24" {
		t.Fatal("new listener credentials were not carried into the verified profile")
	}
}

func TestGateway24RecoveryNeedsGatewayEvidence(t *testing.T) {
	n := 0
	s, sb, _, writes := gateway24Fixture(t, func() (string, error) {
		n++
		if n > 1 {
			return "", context.DeadlineExceeded
		}
		return "mode=mirrored\ngateway=\n", nil
	})
	s.guestDataPlaneProbeHook = func(context.Context, *Sandbox, GuestProxySpec) GuestDataPlaneResult {
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassAuth}
	}
	_, err := s.SetKernel(t.Context(), sb.ID, KernelSingbox, nil)
	after, readErr := s.Store.GetSandbox(sb.ID)
	if err == nil || !strings.Contains(err.Error(), "degraded") || readErr != nil || after.Status != StatusError || len(*writes) != 0 {
		t.Fatal("reported recovery despite an unavailable gateway")
	}
	if good, _ := s.Store.Setting(kernelLastGoodSettingKey(sb.ID)); good != "" {
		t.Fatal("failed recovery updated the last known good kernel")
	}
}
