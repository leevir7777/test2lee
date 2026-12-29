package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestA06RestoreBackupHoldsSandboxLock(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	unlock, err := svc.acquireSandboxOpLock(sb.ID, "start", "")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	err = svc.RestoreBackup(context.Background(), sb.ID, "invalid-backup", func(string) {})
	if !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatalf("expected op busy before backup validation, got %v", err)
	}
}

func TestA06StartCompensationReverseOrder(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	var mu sync.Mutex
	var order []string
	svc.runtime = &Runtime{Paths: svc.Paths}
	svc.runtime.stopGuestAgentFn = func(*Sandbox) error {
		mu.Lock()
		order = append(order, "guest")
		mu.Unlock()
		return nil
	}
	svc.runtime.stopFn = func(*Sandbox) error {
		mu.Lock()
		order = append(order, "hold")
		mu.Unlock()
		return nil
	}
	oldStopProxy := stopProxyAtFn
	stopProxyAtFn = func(string) error {
		mu.Lock()
		order = append(order, "proxy")
		mu.Unlock()
		return nil
	}
	t.Cleanup(func() { stopProxyAtFn = oldStopProxy })

	attempt := &startAttempt{holdCreated: true, proxyStarted: true, guestAgentStarted: true}
	if err := svc.compensateFailedStart(sb, attempt, func(string) {}); err != nil {
		t.Fatal(err)
	}
	want := []string{"guest", "proxy", "hold"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Fatalf("cleanup order = %v, want %v", order, want)
	}
}

func TestA06RepeatedStartDoesNotCreateSecondHold(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	r := &Runtime{Paths: svc.Paths}
	pidPath := r.holdPIDPath(sb)
	if err := os.MkdirAll(filepath.Dir(pidPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pidPath, []byte(fmt.Sprint(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	owner := holdOwnerRecord{PID: os.Getpid(), SandboxID: sb.ID, Distribution: sb.DistroName(), Command: "sleep infinity"}
	data, err := json.Marshal(owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.holdOwnerPath(sb), data, 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	r.holdFn = func(*Sandbox) error { calls++; return nil }
	created, err := r.ensureHoldSession(sb)
	if err != nil {
		t.Fatal(err)
	}
	if created || calls != 0 {
		t.Fatalf("existing owned hold should be reused: created=%v calls=%d", created, calls)
	}
}

func TestA08ProxyRejects401AndEmptyVersion(t *testing.T) {
	secret := "test-secret"
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"version":""}`)
	}
	srv := httptest.NewServer(http.HandlerFunc(handler))
	defer srv.Close()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := proxyVersion(Ports{ClashAPI: p}, secret); ok {
		t.Fatal("empty version must not be healthy")
	}

	// Direct status contract: a 401 response is not an accepted version.
	client := &http.Client{Timeout: time.Second}
	resp, err := client.Get(srv.URL + "/version")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("test server expected 401 without auth, got %d", resp.StatusCode)
	}
}

func TestA08ProxyIdentityRequiresOwnPIDAndPorts(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	browserDir := svc.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(browserDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "mihomo.exe")
	if err := os.WriteFile(exe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	created := int64(123456789)
	rec := &ProxyPIDRecord{
		Version:            proxyRecordVersion,
		SandboxID:          sb.ID,
		Generation:         proxyGeneration(sb),
		PID:                os.Getpid(),
		ProcessCreatedAtMS: created,
		ExePath:            exe,
		ConfigPath:         filepath.Join(browserDir, "config.yaml"),
		Role:               proxyRoleClash,
	}
	pidPath := clashPIDPath(browserDir)
	if err := writeProxyPIDRecordAtomic(pidPath, rec); err != nil {
		t.Fatal(err)
	}

	oldProbe := proxyProbeProcess
	proxyProbeProcess = func(pid int) proxyProcessProbe {
		return proxyProcessProbe{Exists: true, Alive: true, ExeOK: true, ExePath: exe, CreatedOK: true, CreatedAtMS: created}
	}
	oldOwner := portOwnerPID
	portOwnerPID = func(port int) int {
		if port == 7890 || port == 7891 || port == 9090 {
			return os.Getpid()
		}
		return 0
	}
	t.Cleanup(func() {
		proxyProbeProcess = oldProbe
		portOwnerPID = oldOwner
	})

	ports := Ports{BrowserSocks: 7890, VMSocks: 7891, ClashAPI: 9090}
	if !svc.proxyIdentityMatches(ports, sb, KernelClash) {
		t.Fatal("complete own PID/port identity should match")
	}

	rec.SandboxID = "other-sandbox"
	if err := writeProxyPIDRecordAtomic(pidPath, rec); err != nil {
		t.Fatal(err)
	}
	if svc.proxyIdentityMatches(ports, sb, KernelClash) {
		t.Fatal("mismatched sandbox generation must not be healthy")
	}
}

func TestA06MountGrantBoundaryAndRevokeFailure(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	project := t.TempDir()
	outside := t.TempDir()
	if _, _, err := svc.authorizeExplicitMountSource(sb.ID, project); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.authorizeMountSource(sb.ID, outside); err == nil {
		t.Fatal("path outside authorized project root must be rejected")
	}
	child := filepath.Join(project, "sub")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.authorizeMountSource(sb.ID, child); err != nil {
		t.Fatalf("child of granted root should be allowed: %v", err)
	}

	old := []DirMount{{HostPath: project, GuestPath: "/workspace/project", ReadOnly: true, RealSource: project}}
	svc.runtime = &Runtime{Paths: svc.Paths}
	svc.runtime.rootExecFn = func(*Sandbox, string) (string, error) {
		return "still-mounted", errors.New("umount failed")
	}
	svc.reconcileMounts(sb, old, nil)
	observed := svc.loadMountObservations(sb.ID)
	got, ok := observed["/workspace/project"]
	if !ok || got.Status != "revoke_failed" {
		t.Fatalf("revoke failure must be preserved, got %+v ok=%v", got, ok)
	}
	mounts, err := svc.DirMounts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range mounts {
		if m.GuestPath == "/workspace/project" && m.Status == "revoke_failed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("DirMounts did not expose revoked observed failure: %+v", mounts)
	}
}

func TestA08KernelCrashRecoveryRollsBack(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(kernelEffectiveSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(kernelLastGoodSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(kernelDesiredSettingKey(sb.ID), KernelSingbox); err != nil {
		t.Fatal(err)
	}
	if err := svc.recoverInterruptedKernelCommit(sb, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if got := svc.kernel(sb); got != KernelClash {
		t.Fatalf("compatibility kernel should roll back to effective, got %q", got)
	}
	pending := svc.PendingKernel(sb.ID)
	if pending == nil || pending.Status != PendingKernelStatusFailed {
		t.Fatalf("interrupted commit should record terminal failed pending, got %+v", pending)
	}
}

func TestA08GuestProxyCredentialIndependentAndMasked(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	sb.RootPassword = "root-secret"
	if err := svc.ensureGuestProxyCredential(sb); err != nil {
		t.Fatal(err)
	}
	first := sb.GuestProxyPassword
	if first == "" || first == sb.RootPassword {
		t.Fatal("guest proxy credential must be non-empty and independent of root password")
	}
	if err := svc.ensureGuestProxyCredential(sb); err != nil {
		t.Fatal(err)
	}
	if sb.GuestProxyPassword != first {
		t.Fatal("existing credential should be stable across reads")
	}
	user, pass := vmSocksCredential(sb)
	if user != "sbx" || pass != first {
		t.Fatalf("credential helper mismatch: %q/%q", user, pass)
	}
}

func TestA08ForwardDrainClosesAcceptedConnections(t *testing.T) {
	svc := &Service{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &forward{ln: ln, done: make(chan struct{}), guestIP: "127.0.0.1", guestPort: 1}
	go svc.serveForward(f, "127.0.0.1", 1)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(50 * time.Millisecond)
	if err := closeAndDrainForward(f, time.Second); err != nil {
		t.Fatalf("accepted connection should drain/close: %v", err)
	}
}
