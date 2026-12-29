package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeBrowserPIDFile(t *testing.T, svc *Service, id string, pid int) {
	t.Helper()
	dir := svc.Paths.BrowserDir(id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, browserPIDFile),
		[]byte(strconv.Itoa(pid)+" 1700000000"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func overrideBrowserIdentity(t *testing.T, state int) {
	t.Helper()
	old := browserProfileStateAt
	browserProfileStateAt = func(int, string, int64) int { return state }
	t.Cleanup(func() { browserProfileStateAt = old })
}

func newSecondService(t *testing.T, svc *Service) *Service {
	t.Helper()
	store, err := OpenStore(svc.Paths.StateDB())
	if err != nil {
		t.Fatalf("reopen store for second instance: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return &Service{Paths: svc.Paths, Store: store}
}

// N21: an unattributable/unknown close persists a Pending record; a restarted
// Service instance reads the same phase and refuses destructive browser ops.
func TestBrowserCloseUnknownPersistsPendingAcrossRestart(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	writeBrowserPIDFile(t, svc, sb.ID, 12345)
	overrideBrowserIdentity(t, -1)

	err := svc.CloseBrowser(context.Background(), sb.ID)
	if err == nil {
		t.Fatal("close must fail when identity is unknown")
	}

	statePath := browserStatePath(svc.Paths.BrowserDir(sb.ID))
	raw, rerr := os.ReadFile(statePath)
	if rerr != nil {
		t.Fatalf("durable close state must be written: %v", rerr)
	}
	st, lerr := loadBrowserCloseState(svc.Paths.BrowserDir(sb.ID))
	if lerr != nil {
		t.Fatal(lerr)
	}
	if st.Phase != BrowserPhasePending {
		t.Fatalf("want pending phase, got %q (raw=%s)", st.Phase, raw)
	}
	if st.OperationID == "" || st.Revision < 1 || st.PID != 12345 {
		t.Fatalf("state must carry operation/revision/pid: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.BrowserDir(sb.ID), browserPIDFile)); err != nil {
		t.Fatalf("browser.pid must be retained: %v", err)
	}

	// Same process status exposes Pending/Unknown.
	cur, err := svc.BrowserStatusFor(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !cur.Pending || cur.Phase != BrowserPhasePending || cur.OperationID != st.OperationID {
		t.Fatalf("status must expose persisted pending: %+v", cur)
	}
	if _, err := svc.ClearBrowserData(sb.ID, "cache", false); err == nil {
		t.Fatal("clear data must be refused while pending")
	}
	if _, err := svc.ImportBookmarks(context.Background(), sb.ID, "<DL><p></DL>"); err == nil {
		t.Fatal("bookmark import must be refused while pending")
	}

	// A fresh Service instance (new process/CLI) shares the same files and DB.
	svc2 := newSecondService(t, svc)
	cur2, err := svc2.BrowserStatusFor(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !cur2.Pending || cur2.Phase != BrowserPhasePending {
		t.Fatalf("restarted instance must read pending state, got %+v", cur2)
	}
	if _, err := svc2.ClearBrowserData(sb.ID, "reset", true); err == nil {
		t.Fatal("restarted instance must still refuse destructive reset")
	}
	if _, err := svc2.ImportBookmarks(context.Background(), sb.ID, "<DL><p></DL>"); err == nil {
		t.Fatal("restarted instance must still refuse bookmark import")
	}
}

// N21: a cancelled request context is not a confirmed exit; the pending state
// and PID must survive the cancellation.
func TestBrowserCloseContextCancelKeepsPending(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	writeBrowserPIDFile(t, svc, sb.ID, 23456)
	overrideBrowserIdentity(t, 1) // own process still alive
	oldKill := killBrowserProcess
	killBrowserProcess = func(int) error { return nil }
	t.Cleanup(func() { killBrowserProcess = oldKill })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := svc.CloseBrowser(ctx, sb.ID)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	st, lerr := loadBrowserCloseState(svc.Paths.BrowserDir(sb.ID))
	if lerr != nil {
		t.Fatal(lerr)
	}
	if st.Phase != BrowserPhasePending {
		t.Fatalf("cancellation must persist pending, got %q", st.Phase)
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.BrowserDir(sb.ID), browserPIDFile)); err != nil {
		t.Fatal("pid record must survive request cancellation")
	}
}

// N21: after the process is confirmed gone, a fresh instance reconciles the
// durable record to Closed and removes the PID/state files.
func TestBrowserPendingReconcilesToClosedAfterExit(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	writeBrowserPIDFile(t, svc, sb.ID, 34567)
	overrideBrowserIdentity(t, -1)

	if err := svc.CloseBrowser(context.Background(), sb.ID); err == nil {
		t.Fatal("expected initial unknown close failure")
	}
	svc2 := newSecondService(t, svc)

	// Process now confirmed exited (identity probe says absent).
	overrideBrowserIdentity(t, 0)
	// GET/status is read-only; the authorized reconcile worker performs
	// the CAS cleanup after positive exit confirmation.
	st, err := svc2.ReconcileBrowserCloseState(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Closed || st.Phase != BrowserPhaseClosed {
		t.Fatalf("expected reconciled Closed, got %+v", st)
	}
	if _, err := os.Stat(browserStatePath(svc.Paths.BrowserDir(sb.ID))); !os.IsNotExist(err) {
		t.Fatal("close state file should be cleared after confirmed exit")
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.BrowserDir(sb.ID), browserPIDFile)); !os.IsNotExist(err) {
		t.Fatal("browser.pid should be removed after confirmed exit")
	}
}

// A corrupt durable state file is reported Unknown and never silently removed.
func TestBrowserCorruptStateIsUnknownAndRetained(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	dir := svc.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(browserStatePath(dir), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := svc.BrowserStatusFor(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Unknown {
		t.Fatalf("corrupt state must be Unknown, got %+v", st)
	}
	if _, err := os.Stat(browserStatePath(dir)); err != nil {
		t.Fatalf("corrupt state must be retained, got %v", err)
	}
}

// The unified mutation guard blocks every active close phase.
func TestBrowserMutationBlockedPhases(t *testing.T) {
	for _, phase := range []string{BrowserPhaseClosing, BrowserPhasePending, BrowserPhaseFailed} {
		st := BrowserStatus{Phase: phase, Pending: true}
		if err := browserMutationBlocked(st); err == nil {
			t.Fatalf("phase %s must block mutation", phase)
		}
	}
	if err := browserMutationBlocked(BrowserStatus{Open: true}); err == nil {
		t.Fatal("open browser must block mutation")
	}
	if err := browserMutationBlocked(BrowserStatus{Unknown: true}); err == nil {
		t.Fatal("unknown browser must block mutation")
	}
	if err := browserMutationBlocked(BrowserStatus{Phase: BrowserPhaseClosed}); err != nil {
		t.Fatalf("closed browser should allow mutation, got %v", err)
	}
}

// R2-P2-3: when a Pending/Failed close state cannot be persisted, the returned
// error must retain the business cause AND explicitly say the state was not
// persisted; the operation must not be reported as a clean success. The
// in-process status must carry the persistence diagnostic for retry/query.
func TestBrowserClosePersistWriteFailureSurfaced(t *testing.T) {
	cases := []struct {
		name     string
		identity int
		cancel   bool
		wait     time.Duration
		wantBiz  string
		wantCtx  bool
	}{
		{name: "unknown_pending", identity: -1, wantBiz: "无法确认"},
		{name: "context_cancel_pending", identity: 1, cancel: true, wantBiz: "取消", wantCtx: true},
		{name: "still_alive_failed", identity: 1, wait: 10 * time.Millisecond, wantBiz: "仍在运行"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := newFeatureService(t)
			svc.Paths.Roaming = svc.Paths.Local
			sb := newFeatureSandbox(t, svc, "")
			writeBrowserPIDFile(t, svc, sb.ID, 45678)
			overrideBrowserIdentity(t, tc.identity)

			oldKill := killBrowserProcess
			killBrowserProcess = func(int) error { return nil }
			t.Cleanup(func() { killBrowserProcess = oldKill })
			if tc.wait > 0 {
				oldWait := browserCloseWait
				browserCloseWait = tc.wait
				t.Cleanup(func() { browserCloseWait = oldWait })
			}

			// 模拟磁盘满/目录只读：所有关闭状态写入（Closing/Pending/Failed）失败。
			oldSave := saveBrowserCloseStateFn
			saveBrowserCloseStateFn = func(string, *BrowserCloseState) error {
				return errors.New("injected disk full")
			}
			t.Cleanup(func() { saveBrowserCloseStateFn = oldSave })

			ctx := context.Background()
			if tc.cancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := svc.CloseBrowser(ctx, sb.ID)
			if err == nil {
				t.Fatal("close must return an error when the business outcome is unconfirmed/failed")
			}
			if !errors.Is(err, ErrBrowserStatePersist) {
				t.Fatalf("error must wrap ErrBrowserStatePersist, got: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantBiz) {
				t.Fatalf("error must retain business text %q, got: %v", tc.wantBiz, err)
			}
			if !strings.Contains(err.Error(), "未能持久化") {
				t.Fatalf("error must explicitly say state was not persisted, got: %v", err)
			}
			if tc.wantCtx && !errors.Is(err, context.Canceled) {
				t.Fatalf("context.Canceled must remain joined, got: %v", err)
			}

			// 不误报成功：PID 记录保留，状态仍是阻塞性 Pending/Open，且带持久化诊断。
			if _, statErr := os.Stat(filepath.Join(svc.Paths.BrowserDir(sb.ID), browserPIDFile)); statErr != nil {
				t.Fatalf("browser.pid must be retained, got: %v", statErr)
			}
			cur, stErr := svc.BrowserStatusFor(sb.ID)
			if stErr != nil {
				t.Fatal(stErr)
			}
			if cur.Closed {
				t.Fatalf("must not report Closed when persistence failed: %+v", cur)
			}
			if !cur.Pending && !cur.Open && !cur.Unknown {
				t.Fatalf("status must remain blocking after failed close write: %+v", cur)
			}
			if cur.StatePersistError == "" {
				t.Fatalf("BrowserStatus must expose the persistence diagnostic: %+v", cur)
			}
			if _, err := svc.ClearBrowserData(sb.ID, "cache", false); err == nil {
				t.Fatal("destructive clear must still be refused after a failed close")
			}
		})
	}
}

// R2-P2-3: reconcile that confirms exit but cannot clear the durable state must
// not claim Closed; the query keeps the active phase and surfaces the clear
// failure so a retry/manual cleanup can converge.
func TestBrowserReconcileClearFailureRetainsDiagnostic(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	dir := svc.Paths.BrowserDir(sb.ID)
	writeBrowserPIDFile(t, svc, sb.ID, 56789)
	if err := saveBrowserCloseState(dir, &BrowserCloseState{
		SandboxID:   sb.ID,
		Phase:       BrowserPhasePending,
		OperationID: "op-reconcile-fail",
		Revision:    2,
	}); err != nil {
		t.Fatal(err)
	}
	overrideBrowserIdentity(t, 0) // 进程确认已退出

	oldClear := clearBrowserCloseStateFn
	clearBrowserCloseStateFn = func(string) error {
		return errors.New("injected permission denied")
	}
	t.Cleanup(func() { clearBrowserCloseStateFn = oldClear })

	st, err := svc.ReconcileBrowserCloseState(sb.ID)
	if err == nil {
		t.Fatal("reconcile must return the evidence-clear failure")
	}
	if st.Closed || st.Phase == BrowserPhaseClosed {
		t.Fatalf("must not claim Closed when state clear fails: %+v", st)
	}
	if !st.Pending || st.Phase != BrowserPhasePending {
		t.Fatalf("active pending phase must be retained: %+v", st)
	}
	if st.StatePersistError == "" || !strings.Contains(st.StatePersistError, "关闭状态文件删除失败") {
		t.Fatalf("clear failure must be diagnosable via StatePersistError, got: %+v", st)
	}
	if _, err := svc.ClearBrowserData(sb.ID, "reset", true); err == nil {
		t.Fatal("destructive reset must remain refused while state cleanup is incomplete")
	}
}
