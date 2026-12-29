//go:build windows

package sbx

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func buildFaultInjectExe(t *testing.T, exeName string, immediateExit bool) string {
	t.Helper()
	return buildFaultFixture(t, exeName, immediateExit, false)
}

func buildFaultFixture(t *testing.T, exeName string, immediateExit, gui bool) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	exitCode := ""
	if immediateExit {
		exitCode = `os.Exit(7)`
	} else {
		exitCode = `time.Sleep(30 * time.Second)`
	}
	content := fmt.Sprintf(`package main

import (
	"os"
	"strconv"
	"time"
)

func main() {
	if f := os.Getenv("FAKE_PID_FILE"); f != "" {
		_ = os.WriteFile(f, []byte(strconv.Itoa(os.Getpid())), 0o644)
		go func() {
			for {
				if _, err := os.Stat(f+".finished"); err == nil { os.Exit(0) }
				time.Sleep(50*time.Millisecond)
			}
		}()
	}
	_ = time.Second
	%s
}
`, exitCode)
	if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, exeName)
	args := []string{"build", "-o", exe}
	if gui {
		// A recovery process outlives the PowerShell host that launches it.
		// Do not attach an extra console while the host is shutting down.
		args = append(args, "-ldflags=-H=windowsgui")
	}
	cmd := exec.Command("go", append(args, src)...)
	cmd.Env = os.Environ()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake browser: %v\n%s", err, out)
	}
	return exe
}

func startFaultInjectBrowser(t *testing.T, svc *Service, sbID, profile string, exe string, extraArgs ...string) (int, func()) {
	t.Helper()
	workDir := svc.Paths.BrowserDir(sbID)
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"--user-data-dir=" + profile, "--profile-directory=Default"}, extraArgs...)
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = hideWindow()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake browser: %v", err)
	}
	pid := cmd.Process.Pid
	created := processCreationUnix(pid)
	pidFile := filepath.Join(workDir, browserPIDFile)
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(pid)+" "+strconv.FormatInt(created, 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		_ = killPID(pid)
		_ = cmd.Wait()
	}
	t.Cleanup(cleanup)
	return pid, cleanup
}

func waitFaultInjectBrowserStatus(t *testing.T, svc *Service, id string, want func(BrowserStatus) bool) BrowserStatus {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var st BrowserStatus
	for time.Now().Before(deadline) {
		var err error
		st, err = svc.BrowserStatusFor(id)
		if err == nil && want(st) {
			return st
		}
		time.Sleep(150 * time.Millisecond)
	}
	debugPID := 0
	if b, err := os.ReadFile(filepath.Join(svc.Paths.BrowserDir(id), browserPIDFile)); err == nil {
		if fields := strings.Fields(string(b)); len(fields) > 0 {
			debugPID, _ = strconv.Atoi(fields[0])
		}
	}
	t.Fatalf("browser status did not reach expected state: %+v; pidfile=%q alive=%v", st, func() string {
		b, err := os.ReadFile(filepath.Join(svc.Paths.BrowserDir(id), browserPIDFile))
		if err != nil {
			return "<missing>"
		}
		return strings.TrimSpace(string(b))
	}(), processAlive(debugPID))
	return st
}

func TestFaultInject0227BrowserLiveWithoutDebugPortBlocksDataAndImport(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := newFeatureSandbox(t, svc, "")
	profile := browserProfileDir(svc.Paths, sb.ID)
	if err := os.MkdirAll(profile, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := buildFaultInjectExe(t, "chrome.exe", false)
	pid, _ := startFaultInjectBrowser(t, svc, sb.ID, profile, exe)
	writeFaultInjectPorts(t, svc, sb.ID, 0, 0)

	st := waitFaultInjectBrowserStatus(t, svc, sb.ID, func(s BrowserStatus) bool {
		return s.Open && s.PID == pid
	})
	if st.Ready || st.Unknown {
		t.Fatalf("live browser without debug port should be open/not ready: %+v", st)
	}

	if _, err := svc.ClearBrowserData(sb.ID, "cache", false); err == nil {
		t.Fatal("running browser must block cache cleanup")
	}
	if _, err := svc.ImportBookmarks(context.Background(), sb.ID, `<DL><p><DT><A HREF="https://example.com/">x</A></DL><p>`); err == nil {
		t.Fatal("running browser must block bookmark import")
	}

	// Force-kill injection makes the recorded process remain alive through
	// the close wait. The close operation must not report success.
	oldKill := killBrowserProcess
	oldWait := browserCloseWait
	killBrowserProcess = func(int) error { return fmt.Errorf("injected kill failure") }
	browserCloseWait = 250 * time.Millisecond
	t.Cleanup(func() {
		killBrowserProcess = oldKill
		browserCloseWait = oldWait
	})
	err := svc.CloseBrowser(context.Background(), sb.ID)
	if err == nil {
		t.Fatal("close must fail while process remains alive")
	}
	if !processAlive(pid) {
		t.Fatal("test process unexpectedly exited after injected kill failure")
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.BrowserDir(sb.ID), browserPIDFile)); err != nil {
		t.Fatalf("PID record should be retained on failed close: %v", err)
	}
}

func TestFaultInject0227BrowserRecordedForeignImageIsUnknownAndBlocksMutation(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := newFeatureSandbox(t, svc, "")
	targetProfile := browserProfileDir(svc.Paths, sb.ID)
	if err := os.MkdirAll(targetProfile, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := buildFaultInjectExe(t, "chrome.exe", false)
	// The recorded image is a browser executable, but its command line does not
	// carry this sandbox's profile. It cannot be proven owned by this profile.
	pid, _ := startFaultInjectBrowser(t, svc, sb.ID, filepath.Join(t.TempDir(), "other-profile"), exe)
	if pid <= 0 {
		t.Fatal("foreign browser process did not start")
	}

	st := waitFaultInjectBrowserStatus(t, svc, sb.ID, func(s BrowserStatus) bool {
		return s.Unknown
	})
	if st.Open || !st.Unknown {
		t.Fatalf("unknown foreign browser state should not be open: %+v", st)
	}
	if _, err := svc.ClearBrowserData(sb.ID, "reset", true); err == nil {
		t.Fatal("unknown browser ownership must block profile reset")
	}
	if _, err := svc.ImportBookmarks(context.Background(), sb.ID, `<DL><p><DT><A HREF="https://example.com/">x</A></DL><p>`); err == nil {
		t.Fatal("unknown browser ownership must block bookmark import")
	}
	if err := svc.CloseBrowser(context.Background(), sb.ID); err == nil {
		t.Fatal("close must not report success for an unattributable live browser")
	}
	if !processAlive(pid) {
		t.Fatal("close must not kill or claim a foreign/unattributable browser")
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.BrowserDir(sb.ID), browserPIDFile)); err != nil {
		t.Fatalf("unknown PID record must be retained for manual resolution: %v", err)
	}
}
