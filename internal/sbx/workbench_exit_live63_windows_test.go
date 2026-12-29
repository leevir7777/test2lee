//go:build windows

package sbx

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"golang.org/x/sys/windows"
)

// Opt in with LEE_QA_EXIT63_LIVE=1 and an absolute LEE_TEST_DESKTOP_MSIX.
// Never import the host's inventory, desktop profiles, routes or WSL guests.
func TestLiveWorkbenchExit63(t *testing.T) {
	if os.Getenv("LEE_QA_EXIT63_LIVE") != "1" {
		t.Skip("requires two disposable signed Desktop instances")
	}
	msix := os.Getenv("LEE_TEST_DESKTOP_MSIX")
	if !filepath.IsAbs(msix) || filepath.Base(msix) != "Claude-20.3155.1.0-x64.msix" {
		t.Fatal("supply the pinned offline MSIX fixture")
	}
	s := newFeatureService(t)
	t.Setenv("LEE_SANDBOX_LOCAL", s.Paths.Local)
	t.Setenv("LEE_SANDBOX_ROAMING", s.Paths.Roaming)
	s.runtime = &Runtime{Paths: s.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) { return nil, nil },
		runningFn: func(string) (bool, error) { t.Fatal("unexpected guest lookup"); return false, nil }}
	box := NewSandbox("exit63")
	box.Status = StatusStopped
	box.Timezone = "Asia/Shanghai"
	r34must(t, s.Store.CreateSandbox(box))
	_, err := claudeinject.ImportManagedMSIX(msix)
	r34must(t, err)
	install, err := claudeinject.Locate()
	r34must(t, err)
	if !install.SignedOnly() || install.Version != "20.3155.1" || !strings.HasPrefix(install.Exe, filepath.Join(s.Paths.Local, "official-clients")+string(filepath.Separator)) {
		t.Fatal("refuse non-fixture image")
	}
	unlock, err := install.HoldOfficialFiles()
	r34must(t, err)
	t.Cleanup(unlock)
	start := func(id string) (int, int64, int, string) {
		t.Helper()
		profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(id)), "user-data")
		if _, err := os.Lstat(profile); !os.IsNotExist(err) || !strings.HasPrefix(profile, s.Paths.Local+string(filepath.Separator)) {
			t.Fatal("refuse existing or non-fixture profile")
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		r34must(t, err)
		t.Cleanup(func() { ln.Close() })
		port := ln.Addr().(*net.TCPAddr).Port
		seen := make(chan struct{}, 1)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				// No authentication method accepted, no upstream sockets.
				_ = c.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = c.Write([]byte{5, 255})
				c.Close()
				select {
				case seen <- struct{}{}:
				default:
				}
			}
		}()
		cmd, err := claudeinject.SignedDesktopCommand(install, profile, port, "en-US", claudeinject.DesktopLocaleSettings{TZ: box.Timezone, Lang: "en_US.UTF-8"})
		r34must(t, err)
		if cmd.Path != install.Exe || !desktopDeleteProfileMatch(windows.ComposeCommandLine(cmd.Args), profile) {
			t.Fatal("launch identity")
		}
		pid, handle := startExit63Job(t, cmd.Args, cmd.Env)
		created := processCreationMS(pid)
		if !ownsDesktopProcess(pid, created, profile, install.Exe) {
			t.Fatal("fixture owner mismatch")
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			switch desktopWindowState(pid, created) {
			case "exited":
				var code uint32
				r34must(t, windows.GetExitCodeProcess(handle, &code))
				t.Fatalf("fixture exited early, code %#x, proxy contacts %d", code, len(seen))
			case "visible", "hidden", "minimized":
				select {
				case <-seen:
					marker := filepath.Join(profile, "exit63.marker")
					r34must(t, os.WriteFile(marker, []byte(id), 0600))
					return pid, created, port, marker
				default:
				}
			}
			time.Sleep(150 * time.Millisecond)
		}
		t.Fatalf("fixture not ready: state=%s, proxy contacts=%d, live=%v", desktopWindowState(pid, created), len(seen), liveDesktopStartMS(pid) == created)
		return 0, 0, 0, ""
	}
	otherID := NewSandbox("control").ID
	control, stamp, _, otherFile := start(otherID)
	pid, created, port, marker := start(box.ID)
	r34must(t, s.rememberDesktopStart(box.ID, &desktopLaunchSettings{lang: "en-US", timezone: box.Timezone, socks: port}, pid, created))
	checkControl := func() {
		t.Helper()
		if liveDesktopStartMS(control) != stamp || !ownsDesktopProcess(control, stamp, filepath.Dir(otherFile), install.Exe) {
			t.Fatal("control instance disturbed")
		}
		for path, want := range map[string]string{marker: box.ID, otherFile: otherID} {
			if b, err := os.ReadFile(path); err != nil || string(b) != want {
				t.Fatal("profile marker changed", err)
			}
		}
	}
	guest := fakeShutdownGuest64(t, s, box, func() {
		if liveDesktopStartMS(pid) != 0 {
			t.Fatal("guest stopped before desktop")
		}
		checkControl()
		t.Log("isolated WSL fixture stopped after signed client")
	})
	srv := NewServer(s)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	report := func(message string) { t.Log(message) }
	// Try declining escalation. Some versions exit normally on the first request.
	forced := false
	err = srv.ExitWorkbenchWithDesktop(ctx, report, func(name string) bool {
		if name != box.Name {
			t.Fatal("unexpected confirmation target")
		}
		forced = true
		return false
	})
	checkControl()
	if forced {
		if !*guest || !errors.Is(err, ErrWorkbenchExitCancelled) || srv.workbenchExiting.Load() ||
			liveDesktopStartMS(pid) != created || !ownsDesktopProcess(pid, created, filepath.Dir(marker), install.Exe) {
			t.Fatal("decline did not preserve retry", err)
		}
		t.Log("declined force, verified both clients and retrying")
		err = srv.ExitWorkbenchWithDesktop(ctx, report, func(name string) bool {
			return name == box.Name && ownsDesktopProcess(pid, created, filepath.Dir(marker), install.Exe)
		})
	}
	r34must(t, err)
	// The job fixture holds the original process handle through cleanup.
	// GetProcessTimes alone can still succeed on this exited process.
	if *guest || liveDesktopStartMS(pid) != 0 || s.requireDesktopIdle(ctx, box) != nil {
		t.Fatal("target still active")
	}
	checkControl()
	t.Log("signed Desktop", install.Version, "closed only the recorded temporary instance, both profiles preserved")
}

// Assign while suspended so no descendant can escape cleanup between Start
// and job assignment. Only handles returned by CreateProcess are used here.
func startExit63Job(t *testing.T, args, env []string) (int, windows.Handle) {
	t.Helper()
	job, err := windows.CreateJobObject(nil, nil)
	r34must(t, err)
	t.Cleanup(func() { windows.CloseHandle(job) })
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	r34must(t, err)
	// Keep only the explicitly selected proxy, locale and Windows runtime.
	windir := os.Getenv("SystemRoot")
	home := t.TempDir()
	for _, name := range []string{"Roaming", "Local", "LocalLow"} {
		r34must(t, os.MkdirAll(filepath.Join(home, "AppData", name), 0700))
	}
	tmp := t.TempDir()
	entries := []string{
		"HOME=" + home, "USERPROFILE=" + home, "TEMP=" + tmp, "TMP=" + tmp,
		"PATH=" + filepath.Join(windir, "System32") + ";" + windir, "USERNAME=ExitFixture",
		"HOMEDRIVE=" + filepath.VolumeName(home), "HOMEPATH=" + strings.TrimPrefix(home, filepath.VolumeName(home)),
	}
	for _, pair := range env {
		key, _, _ := strings.Cut(pair, "=")
		switch strings.ToUpper(key) {
		case "SYSTEMROOT", "WINDIR", "COMSPEC", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS",
			"LOCALAPPDATA", "APPDATA", "LANG", "TZ", "LC_ALL", "ALL_PROXY", "NO_PROXY", "PROGRAMFILES",
			"PROGRAMFILES(X86)", "PROGRAMW6432", "PROGRAMDATA", "PATHEXT", "SYSTEMDRIVE",
			"COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "PUBLIC", "SESSIONNAME":
			entries = append(entries, pair)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return strings.ToUpper(entries[i]) < strings.ToUpper(entries[j]) })
	var block []uint16
	for _, e := range entries {
		block = append(block, windows.StringToUTF16(e)...)
	}
	block = append(block, 0)
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	r34must(t, windows.CreateProcess(windows.StringToUTF16Ptr(args[0]), windows.StringToUTF16Ptr(windows.ComposeCommandLine(args)), nil, nil, false, windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT, &block[0], windows.StringToUTF16Ptr(filepath.Dir(args[0])), &si, &pi))
	defer windows.CloseHandle(pi.Thread)
	t.Cleanup(func() {
		_ = windows.TerminateJobObject(job, 1)
		if state, err := windows.WaitForSingleObject(pi.Process, 5000); err != nil || state != windows.WAIT_OBJECT_0 {
			t.Error("temporary client cleanup", err)
		}
		windows.CloseHandle(pi.Process)
	})
	if err = windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		t.Fatal(err)
	}
	_, err = windows.ResumeThread(pi.Thread)
	r34must(t, err)
	return int(pi.ProcessId), pi.Process
}
