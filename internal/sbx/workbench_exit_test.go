package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func TestWorkbenchExitDesktop61(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("managed desktop is Windows only")
	}
	svc := newFeatureService(t)
	box := newFeatureSandbox(t, svc, "")
	svc.runtime = &Runtime{Paths: svc.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) { return nil, nil }}
	srv := NewServer(svc)
	sess := &DesktopSession{State: DesktopStateRunning}
	svc.desktops = map[string]*DesktopSession{box.ID: sess}
	check := func(want string) {
		t.Helper()
		err := srv.ExitWorkbench(t.Context())
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), box.Name) ||
			strings.Contains(err.Error(), "删除") || strings.Contains(err.Error(), "Deletion") || srv.workbenchExiting.Load() {
			t.Fatal("missing exit advice or unable to retry", err)
		}
	}
	check("从系统托盘")
	if sess.State != DesktopStateRunning {
		t.Fatal("exit tried to stop managed desktop")
	}
	delete(svc.desktops, box.ID)
	svc.desktops["unrelated"] = sess
	if err := svc.Store.SetSetting(prefsKey, `{"language":"en-US"}`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(desktopStartKey(box.ID), "{"); err != nil {
		t.Fatal(err)
	}
	check("system tray")
	if err := svc.Store.SetSetting(desktopStartKey(box.ID), ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(sandboxFeaturesPrefix+box.ID, `["terminal"]`); err != nil {
		t.Fatal(err)
	}
	if err := srv.ExitWorkbench(t.Context()); err != nil || sess.State != DesktopStateRunning {
		t.Fatal("unrelated desktop blocked exit or was touched", err)
	}
}

func TestWorkbenchExitUnregistered61(t *testing.T) {
	svc := newFeatureService(t)
	box := newFeatureSandbox(t, svc, "")
	regErr := os.ErrNotExist
	rt := &Runtime{Paths: svc.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) { return nil, regErr }}
	svc.runtime = rt
	rt.runningFn = func(string) (bool, error) {
		t.Fatal("standalone browser must not invoke WSL")
		return false, nil
	}
	if err := svc.stopWorkbenchSessions(t.Context()); err != nil {
		t.Fatal("no Lxss key", err)
	}
	regErr = os.ErrPermission
	if _, err := svc.workbenchSessions(t.Context()); !errors.Is(err, os.ErrPermission) {
		t.Fatal("unreadable registry treated as absent", err)
	}
	regErr = os.ErrNotExist
	if err := os.MkdirAll(filepath.Dir(rt.holdPIDPath(box)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rt.holdPIDPath(box), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.workbenchSessions(t.Context()); err == nil {
		t.Fatal("ignored live hold")
	}
	if err := os.Remove(rt.holdPIDPath(box)); err != nil {
		t.Fatal(err)
	}
	box.Status = StatusRunning
	if err := svc.Store.SaveSandbox(box); err != nil {
		t.Fatal(err)
	}
	rt.runningFn = func(string) (bool, error) { return true, nil }
	if _, err := svc.workbenchSessions(t.Context()); err == nil {
		t.Fatal("ignored live unregistered guest")
	}
}

func TestWorkbenchExit61(t *testing.T) {
	svc := newFeatureService(t)
	if err := svc.Store.SetSetting(prefsKey, `{"close_behavior":"exit"}`); err != nil {
		t.Fatal(err)
	}
	if svc.Prefs().CloseBehavior != "ask" {
		t.Fatal("pre-tray preferences must not silently stop running sandboxes")
	}
	for _, mode := range []string{"tray", "exit", "ask"} {
		current := svc.Prefs()
		current.CloseBehavior = mode
		if _, err := svc.UpdatePrefs(current); err != nil {
			t.Fatal(err)
		}
		if svc.Prefs().CloseBehavior != mode {
			t.Fatal("choice not remembered")
		}
	}
	srv := NewServer(svc)
	srv.workbenchWrites.RLock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
	defer cancel()
	err := srv.ExitWorkbench(ctx)
	srv.workbenchWrites.RUnlock()
	if err == nil || srv.workbenchExiting.Load() {
		t.Fatal("exit while mutating", err)
	}
	op := svc.BeginOp("test", "", "test")
	if err := srv.ExitWorkbench(context.Background()); err == nil || srv.workbenchExiting.Load() {
		t.Fatal("exit with live operation", err)
	}
	svc.FinishOp(op, nil, "")
	if err := srv.ExitWorkbench(context.Background()); err != nil || !srv.workbenchExiting.Load() {
		t.Fatal("idle exit", err)
	}
	if err := srv.ExitWorkbench(context.Background()); err == nil {
		t.Fatal("duplicate exit")
	}
}

func TestWorkbenchExitProgress(t *testing.T) {
	for _, tc := range []struct {
		lang  string
		steps []string
	}{
		{"zh-CN", []string{"等待当前操作", "正在检查", "清理「A B」的网络连接", "正在确认"}},
		{"en-US", []string{"Waiting", "Checking", "network connections for “A B”", "Verifying"}},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			svc := newFeatureService(t)
			if err := svc.Store.SetSetting(prefsKey, `{"language":"`+tc.lang+`"}`); err != nil {
				t.Fatal(err)
			}
			box := newFeatureSandbox(t, svc, "")
			box.Name = "A\r\n\x00\u202e B"
			if err := svc.Store.SaveSandbox(box); err != nil {
				t.Fatal(err)
			}
			var inspections int
			svc.runtime = &Runtime{Paths: svc.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) {
				inspections++
				return nil, nil
			}}
			srv := NewServer(svc)
			var steps []string
			srv.workbenchWrites.RLock()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err := srv.ExitWorkbenchWithProgress(ctx, func(line string) {
				steps = append(steps, line)
				if len(steps) == 1 {
					srv.workbenchWrites.RUnlock()
				}
			})
			if err != nil || inspections != 2 || len(steps) != len(tc.steps) {
				t.Fatal(err, inspections, steps)
			}
			for i, text := range tc.steps {
				if !strings.Contains(steps[i], text) {
					t.Errorf("missing progress %q in %q", text, steps[i])
				}
			}
		})
	}
}

func TestWorkbenchExitProgressBlocked(t *testing.T) {
	svc := newFeatureService(t)
	newFeatureSandbox(t, svc, "")
	svc.runtime = &Runtime{Paths: svc.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) {
		return nil, os.ErrPermission
	}}
	srv := NewServer(svc)
	var steps []string
	err := srv.ExitWorkbenchWithProgress(t.Context(), func(line string) { steps = append(steps, line) })
	if !errors.Is(err, os.ErrPermission) || len(steps) != 1 || !strings.Contains(steps[0], "检查") || srv.workbenchExiting.Load() {
		t.Fatal("reported unattempted steps or prevented a retry", err, steps)
	}
	if got := exitDisplayName(&Sandbox{Name: strings.Repeat("界", 70)}); len([]rune(got)) != 48 || !strings.HasSuffix(got, "…") {
		t.Fatal("unsafe display length")
	}
}
