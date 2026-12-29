package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// seedDeleteFixture creates a business row plus the host artifacts a delete
// must protect: both ports.json copies, the lease sidecar + legacy lock files,
// and a marker file under the browser/runtime directories.
func seedDeleteFixture(t *testing.T, svc *Service, gen string) (*Sandbox, Ports) {
	t.Helper()
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 24101, VMSocks: 24102, BrowserSocks: 24103}
	if err := svc.Paths.savePorts(sb.ID, ports); err != nil {
		t.Fatal(err)
	}
	if err := svc.acquireSandboxLeases(sb.ID, gen, ports); err != nil {
		t.Fatal(err)
	}
	for _, p := range ports.list() {
		if p == 0 {
			continue
		}
		lock := filepath.Join(svc.Paths.PortsDir(), strconv.Itoa(p)+".lock")
		if err := os.WriteFile(lock, []byte("owner"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(svc.Paths.BrowserDir(sb.ID), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svc.Paths.BrowserDir(sb.ID), "marker.txt"), []byte("browser-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(svc.Paths.RuntimeDir(sb.ID), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svc.Paths.RuntimeDir(sb.ID), "marker.txt"), []byte("runtime-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	return sb, ports
}

func assertDeleteArtifactsRetained(t *testing.T, svc *Service, sb *Sandbox, ports Ports) {
	t.Helper()
	if _, err := svc.Store.GetSandbox(sb.ID); err != nil {
		t.Fatalf("business row must be retained, got %v", err)
	}
	if _, err := os.Stat(svc.Paths.portsPath(sb.ID)); err != nil {
		t.Fatalf("profile ports.json must be retained: %v", err)
	}
	if _, err := os.Stat(svc.Paths.portsMirrorPath(sb.ID)); err != nil {
		t.Fatalf("mirror ports.json must be retained: %v", err)
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.BrowserDir(sb.ID), "marker.txt")); err != nil {
		t.Fatalf("browser data must not be removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.RuntimeDir(sb.ID), "marker.txt")); err != nil {
		t.Fatalf("runtime data must not be removed: %v", err)
	}
	for _, p := range ports.list() {
		if p == 0 {
			continue
		}
		if _, err := svc.portLeaseManager().lease(p); err != nil {
			t.Fatalf("lease for port %d must be retained: %v", p, err)
		}
		if _, err := os.Stat(filepath.Join(svc.Paths.PortsDir(), strconv.Itoa(p)+".lock")); err != nil {
			t.Fatalf("port lock %d must be retained: %v", p, err)
		}
	}
}

func installDeleteBackupSeam(t *testing.T, _ *Service) *int32 {
	t.Helper()
	var calls int32
	orig := deleteBackupWorkspace
	deleteBackupWorkspace = func(_ *Service, _ *Sandbox) (*BackupInfo, error) {
		atomic.AddInt32(&calls, 1)
		return &BackupInfo{ID: "bk-test", Bytes: 42}, nil
	}
	t.Cleanup(func() { deleteBackupWorkspace = orig })
	return &calls
}

// N09: first observation succeeds, but the stop-time runtime query fails.
// Delete must abort before unregister/dir cleanup/port release/row removal.
func TestR01DeleteStopQueryFailureKeepsEverything(t *testing.T) {
	svc := newFeatureService(t)
	var runningCalls int32
	rt := p107Runtime(svc,
		func(string) (bool, error) { return true, nil },
		func(string) (bool, error) {
			n := atomic.AddInt32(&runningCalls, 1)
			if n >= 2 {
				return false, errors.New("wsl query failed during stop")
			}
			return false, nil
		},
		nil)
	sb, ports := seedDeleteFixture(t, svc, "gen-stop-fail")
	bk := installDeleteBackupSeam(t, svc)

	err := svc.DeleteWithOptions(context.Background(), sb.ID, DeleteOptions{}, func(string) {})
	if err == nil {
		t.Fatal("delete must fail when stop observation errors")
	}
	if !strings.Contains(err.Error(), "停止运行时失败") && !strings.Contains(err.Error(), "无法确认") {
		t.Fatalf("unexpected delete error: %v", err)
	}
	if atomic.LoadInt32(bk) != 1 {
		t.Fatalf("backup should have run once for an installed distro, calls=%d", *bk)
	}
	assertDeleteArtifactsRetained(t, svc, sb, ports)
	_ = rt
}

// N09: registration query fails before the backup decision. The delete must be
// refused and must not silently skip the mandatory backup.
func TestR01DeleteUnknownRuntimeRefusesBeforeBackup(t *testing.T) {
	svc := newFeatureService(t)
	p107Runtime(svc,
		func(string) (bool, error) { return false, errors.New("wsl down") },
		nil, nil)
	sb, ports := seedDeleteFixture(t, svc, "gen-unknown")
	bk := installDeleteBackupSeam(t, svc)

	err := svc.DeleteWithOptions(context.Background(), sb.ID, DeleteOptions{}, func(string) {})
	if err == nil {
		t.Fatal("unknown runtime must block delete")
	}
	if atomic.LoadInt32(bk) != 0 {
		t.Fatal("backup must not be skipped/run when state is unknown")
	}
	assertDeleteArtifactsRetained(t, svc, sb, ports)
}

// N09: unregister succeeded (delete hook), but the post-delete gone re-check
// fails. The row, ports and directories stay; no release/DB delete.
func TestR01DeleteGoneRecheckFailureKeepsRecord(t *testing.T) {
	svc := newFeatureService(t)
	var installedCalls int32
	p107Runtime(svc,
		func(string) (bool, error) {
			n := atomic.AddInt32(&installedCalls, 1)
			if n <= 2 {
				return true, nil
			}
			return false, errors.New("wsl query failed after unregister")
		},
		func(string) (bool, error) { return false, nil },
		func(*Sandbox, bool) error { return nil })
	sb, ports := seedDeleteFixture(t, svc, "gen-gone-fail")
	installDeleteBackupSeam(t, svc)

	err := svc.DeleteWithOptions(context.Background(), sb.ID, DeleteOptions{}, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "删除后状态确认失败") {
		t.Fatalf("expected gone-confirmation failure, got %v", err)
	}
	assertDeleteArtifactsRetained(t, svc, sb, ports)
}

// N10: a proxy PID record whose identity cannot be confirmed makes
// StopProxyAt fail; delete must not remove dirs/ports/row.
func TestR01DeleteProxyStopFailureKeepsArtifacts(t *testing.T) {
	svc := newFeatureService(t)
	p107Runtime(svc,
		func(string) (bool, error) { return false, nil },
		func(string) (bool, error) { return false, nil },
		nil)
	sb, ports := seedDeleteFixture(t, svc, "gen-proxy-fail")
	// Garbage proxy PID file: unparseable identity is retained and StopProxyAt
	// returns ErrProxyIdentityUnknown instead of killing/deleting.
	proxyPid := filepath.Join(svc.Paths.BrowserDir(sb.ID), "host-singbox.pid")
	if err := os.WriteFile(proxyPid, []byte("not-a-valid-record"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := svc.DeleteWithOptions(context.Background(), sb.ID, DeleteOptions{}, func(string) {})
	if err == nil {
		t.Fatal("delete must propagate proxy stop failure")
	}
	if !strings.Contains(err.Error(), "代理停止未确认") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Stat(proxyPid); err != nil {
		t.Fatalf("unknown proxy PID record must be retained: %v", err)
	}
	assertDeleteArtifactsRetained(t, svc, sb, ports)
}

// Normal delete with a successful backup and a confirmed-gone runtime still
// completes: backup called, ports/locks/leases removed and DB row deleted.
func TestR01DeleteBackupSuccessPathCompletes(t *testing.T) {
	svc := newFeatureService(t)
	var installedCalls int32
	rt := p107Runtime(svc,
		func(string) (bool, error) {
			n := atomic.AddInt32(&installedCalls, 1)
			if n <= 2 {
				return true, nil
			}
			return false, nil
		},
		func(string) (bool, error) { return false, nil },
		nil)
	// With an Absent post-delete query, DeleteRuntimeEx must not touch WSL
	// unregister; it removes host dirs only after the gone Observe.
	sb, ports := seedDeleteFixture(t, svc, "gen-ok-delete")
	bk := installDeleteBackupSeam(t, svc)

	err := svc.DeleteWithOptions(context.Background(), sb.ID, DeleteOptions{}, func(string) {})
	if err != nil {
		t.Fatalf("normal delete should succeed: %v", err)
	}
	if atomic.LoadInt32(bk) != 1 {
		t.Fatalf("backup should be invoked for installed distro, calls=%d", *bk)
	}
	if _, err := svc.Store.GetSandbox(sb.ID); err == nil {
		t.Fatal("business row should be deleted after confirmed cleanup")
	}
	if _, err := os.Stat(svc.Paths.portsPath(sb.ID)); !os.IsNotExist(err) {
		t.Fatal("profile ports.json should be removed")
	}
	if _, err := os.Stat(svc.Paths.portsMirrorPath(sb.ID)); !os.IsNotExist(err) {
		t.Fatal("mirror ports.json should be removed")
	}
	for _, p := range ports.list() {
		if p == 0 {
			continue
		}
		if _, err := svc.portLeaseManager().lease(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lease %d should be removed, got %v", p, err)
		}
		if _, err := os.Stat(filepath.Join(svc.Paths.PortsDir(), strconv.Itoa(p)+".lock")); !os.IsNotExist(err) {
			t.Fatalf("lock %d should be removed", p)
		}
	}
	_ = rt
}

// DeleteRuntimeEx itself must refuse to remove directories when the initial
// registration query fails (no terminate/unregister/RemoveAll).
func TestR01DeleteRuntimeExQueryErrorNoCleanup(t *testing.T) {
	svc := newFeatureService(t)
	rt := &Runtime{
		Paths:             svc.Paths,
		installedDistroFn: func(string) (bool, error) { return false, errors.New("boom") },
	}
	sb := newFeatureSandbox(t, svc, "")
	if err := os.MkdirAll(svc.Paths.RuntimeDir(sb.ID), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(svc.Paths.RuntimeDir(sb.ID), "keep")
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := rt.DeleteRuntimeEx(sb, true, false)
	if res.QueryError == nil || res.DeleteError == nil {
		t.Fatalf("query failure must populate errors: %+v", res)
	}
	if res.GoneUnconfirmed {
		t.Fatal("GoneUnconfirmed should not be set on initial query failure")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("directory must not be removed on unknown query: %v", err)
	}
}
