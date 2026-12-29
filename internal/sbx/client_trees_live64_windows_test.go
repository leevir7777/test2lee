//go:build windows

package sbx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"golang.org/x/sys/windows"
)

// Offline fixtures only. Retain a cleanup handle for each job we created,
// including on early failure. A job must be empty before cleanup to pass.
func startTree64(t *testing.T, cmd *exec.Cmd, profile string) int {
	t.Helper()
	r34must(t, startManagedClient(cmd, profile))
	pid := cmd.Process.Pid
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	ids, err := clientJobMembers(profile)
	r34must(t, err)
	if !slices.Contains(ids, pid) {
		t.Fatal("root missing from fixture job")
	}
	name := clientJobName(profile)
	raw, _, e := openClientJob.Call(8, 0, uintptr(unsafe.Pointer(name)))
	if raw == 0 {
		t.Fatal(e)
	}
	job := windows.Handle(raw)
	t.Cleanup(func() {
		defer windows.CloseHandle(job)
		_ = windows.TerminateJobObject(job, 1)
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Error("fixture cleanup timeout")
		}
	})
	return pid
}

func treeEvidence64(t *testing.T, profile string) terminalGroup {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for {
		ids, err := clientJobMembers(profile)
		r34must(t, err)
		group := terminalGroup{}
		types := map[string]int{}
		noProfile := 0
		for _, pid := range ids {
			born := processCreationMS(pid)
			if born == 0 {
				continue
			}
			group[terminalPID{pid, born}] = true
			cmd, err := winprocess.ByPID(t.Context(), pid)
			if err != nil {
				continue
			}
			if !strings.Contains(cmd.CommandLine, "--user-data-dir=") {
				noProfile++
			}
			for _, typ := range []string{"renderer", "utility", "gpu-process", "crashpad-handler"} {
				if strings.Contains(cmd.CommandLine, "--type="+typ) {
					types[typ]++
				}
			}
		}
		if types["renderer"] > 0 && types["utility"] > 0 && types["gpu-process"] > 0 {
			t.Logf("observed %d processes, roles %v, without explicit profile %d", len(group), types, noProfile)
			return group
		}
		if len(ids) == 1 && time.Until(deadline) < 5*time.Second {
			t.Log("window", desktopWindowState(ids[0], processCreationMS(ids[0])))
		}
		if time.Now().After(deadline) {
			t.Fatalf("incomplete fixture %v, %d job members", types, len(ids))
		}
		time.Sleep(240 * time.Millisecond)
	}
}

func TestLiveClientTrees64(t *testing.T) {
	if os.Getenv("LEE_QA_TREES64") != "1" {
		t.Skip("requires offline Chromium and signed MSIX fixtures")
	}
	msix, exe := os.Getenv("LEE_TEST_DESKTOP_MSIX"), os.Getenv("LEE_QA_TREE_BROWSER")
	if !filepath.IsAbs(msix) || filepath.Base(msix) != "Claude-20.3155.1.0-x64.msix" || !filepath.IsAbs(exe) || filepath.Base(exe) != "chrome.exe" || !strings.HasPrefix(filepath.Base(filepath.Dir(exe)), "ungoogled-chromium_") {
		t.Fatal("refusing non-fixture binaries")
	}
	s := newFeatureService(t)
	t.Setenv("LEE_SANDBOX_LOCAL", s.Paths.Local)
	t.Setenv("LEE_SANDBOX_ROAMING", s.Paths.Roaming)
	s.runtime = &Runtime{Paths: s.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) { return nil, nil }, runningFn: func(string) (bool, error) { t.Fatal("unexpected guest"); return false, nil }}
	box := NewSandbox("tree64")
	box.Status = StatusStopped
	box.Timezone = "Asia/Shanghai"
	r34must(t, s.Store.CreateSandbox(box))
	_, err := claudeinject.ImportManagedMSIX(msix)
	r34must(t, err)
	install, err := claudeinject.Locate()
	r34must(t, err)
	if !install.SignedOnly() || !strings.HasPrefix(install.Exe, filepath.Join(s.Paths.Local, "official-clients")+string(filepath.Separator)) {
		t.Fatal("not fixture")
	}
	unlock, err := install.HoldOfficialFiles()
	r34must(t, err)
	t.Cleanup(unlock)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, err)
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = c.Write([]byte{5, 255})
			c.Close()
		}
	}()
	env := []string{}
	for _, key := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "PROGRAMDATA", "PATHEXT", "SYSTEMDRIVE", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "PUBLIC", "SESSIONNAME"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	browser := func(profile string) *exec.Cmd {
		cmd := exec.Command(exe, "--user-data-dir="+profile, "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-sync", "--disable-background-mode", fmt.Sprintf("--proxy-server=socks5://127.0.0.1:%d", port), "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "about:blank")
		cmd.Env = append(slices.Clone(env), "APPDATA="+t.TempDir(), "LOCALAPPDATA="+t.TempDir())
		return cmd
	}
	desktop := func(profile string) *exec.Cmd {
		cmd, err := claudeinject.SignedDesktopCommand(install, profile, port, "en-US", claudeinject.DesktopLocaleSettings{TZ: box.Timezone, Lang: "en_US.UTF-8"})
		r34must(t, err)
		keep := slices.Clone(env)
		for _, pair := range cmd.Env {
			key, _, _ := strings.Cut(pair, "=")
			if slices.Contains([]string{"APPDATA", "LOCALAPPDATA", "ALL_PROXY", "NO_PROXY", "LANG", "TZ", "LC_ALL"}, strings.ToUpper(key)) {
				keep = append(keep, pair)
			}
		}
		cmd.Env = keep
		return cmd
	}
	isolated := func(cmd *exec.Cmd) *exec.Cmd {
		home, tmp := t.TempDir(), t.TempDir()
		for _, sub := range []string{"Local", "LocalLow", "Roaming"} {
			r34must(t, os.MkdirAll(filepath.Join(home, "AppData", sub), 0700))
		}
		cmd.Env = append(cmd.Env, "HOME="+home, "USERPROFILE="+home, "TEMP="+tmp, "TMP="+tmp, "USERNAME=ExitFixture", "PATH="+filepath.Join(os.Getenv("SystemRoot"), "System32"), "HOMEDRIVE="+filepath.VolumeName(home), "HOMEPATH="+strings.TrimPrefix(home, filepath.VolumeName(home)))
		slices.Sort(cmd.Env)
		return cmd
	}
	controlChrome, controlDesktop := t.TempDir(), filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(NewID())), "user-data")
	bc, dc := browser(controlChrome), desktop(controlDesktop)
	bp, _ := startExit63Job(t, bc.Args, bc.Env)
	dp, _ := startExit63Job(t, dc.Args, dc.Env)
	checkControls := func() {
		if processProfileState(bp, controlChrome) != 1 || !ownsDesktopProcess(dp, processCreationMS(dp), controlDesktop, install.Exe) {
			t.Fatal("control client disturbed")
		}
	}
	report := func(m string) { t.Log(m) }
	for _, action := range []string{"Stop", "Exit"} {
		t.Log(action)
		if action == "Exit" {
			box = NewSandbox("tree64-exit")
			box.Status = StatusStopped
			box.Timezone = "Asia/Shanghai"
			r34must(t, s.Store.CreateSandbox(box))
		}
		work := s.Paths.BrowserDir(box.ID)
		r34must(t, os.MkdirAll(work, 0700))
		pid := startTree64(t, isolated(browser(browserProfileDir(s.Paths, box.ID))), work)
		r34must(t, writeFileAtomic(filepath.Join(work, browserPIDFile), []byte(fmt.Sprintf("%d\n%d\n", pid, processCreationUnix(pid))), 0600))
		targets := map[string]terminalGroup{work: treeEvidence64(t, work)}
		if action == "Exit" {
			profile := filepath.Join(claudeinject.DefaultManagedDir(work), "user-data")
			d := isolated(desktop(profile))
			stdin, e := d.StdinPipe()
			r34must(t, e)
			t.Cleanup(func() { stdin.Close() })
			pid := startTree64(t, d, profile)
			r34must(t, s.rememberDesktopStart(box.ID, &desktopLaunchSettings{lang: "en-US", timezone: box.Timezone, socks: port}, pid, processCreationMS(pid)))
			targets[profile] = treeEvidence64(t, profile)
		}
		checkControls()
		ctx, cancel := context.WithTimeout(t.Context(), 55*time.Second)
		if action == "Stop" {
			err = s.Stop(ctx, box.ID, report)
		} else {
			err = NewServer(s).ExitWorkbenchWithDesktop(ctx, report, func(name string) bool { return name == box.Name })
		}
		cancel()
		r34must(t, err)
		for profile, members := range targets {
			ids, err := clientJobMembers(profile)
			r34must(t, err)
			if len(ids) != 0 {
				t.Fatalf("remaining %d job members", len(ids))
			}
			for member := range members {
				if !member.exited() {
					t.Fatal("surviving tree member")
				}
			}
		}
		checkControls()
		t.Log("all targets exited, controls intact")
	}
}

// Simulate a utility that lacks a profile flag and does not follow its root
// on shutdown. Real Chromium in the offline fixture normally exits promptly.
func init() {
	if os.Getenv("LEE_QA_UTILITY64") != "fixture" || len(os.Args) != 2 {
		return
	}
	exe, e := os.Executable()
	if e != nil || filepath.Base(exe) != "chrome.exe" {
		return
	}
	if os.Args[1] == "--type=utility" {
		time.Sleep(90 * time.Second)
		os.Exit(0)
	}
	if !strings.HasPrefix(os.Args[1], "--user-data-dir=") {
		return
	}
	child := exec.Command(exe, "--type=utility")
	if child.Start() != nil {
		os.Exit(1)
	}
	time.Sleep(90 * time.Second)
	os.Exit(0)
}

func TestBrowserShutdownUtility64(t *testing.T) {
	if os.Getenv("LEE_QA_TREES64") != "1" {
		t.Skip("requires disposable helper processes")
	}
	self, err := os.Executable()
	r34must(t, err)
	data, err := os.ReadFile(self)
	r34must(t, err)
	exe := filepath.Join(t.TempDir(), "chrome.exe")
	r34must(t, os.WriteFile(exe, data, 0700))
	for _, orphan := range []bool{false, true} {
		t.Run(fmt.Sprintf("orphan-%v", orphan), func(t *testing.T) {
			s := newFeatureService(t)
			box := NewSandbox("utility64")
			box.Status = StatusStopped
			r34must(t, s.Store.CreateSandbox(box))
			s.runtime = &Runtime{Paths: s.Paths, wslRegistrationsFn: func() ([]wsl2.Distro, error) { return nil, nil }, runningFn: func(string) (bool, error) { t.Fatal("unexpected guest"); return false, nil }}
			dir := s.Paths.BrowserDir(box.ID)
			profile := browserProfileDir(s.Paths, box.ID)
			r34must(t, os.MkdirAll(profile, 0700))
			cmd := exec.Command(exe, "--user-data-dir="+profile)
			cmd.Env = append(os.Environ(), "LEE_QA_UTILITY64=fixture")
			pid := startTree64(t, cmd, dir)
			r34must(t, writeFileAtomic(filepath.Join(dir, browserPIDFile), []byte(fmt.Sprintf("%d\n%d\n", pid, processCreationUnix(pid))), 0600))
			deadline := time.Now().Add(8 * time.Second)
			for {
				ids, err := clientJobMembers(dir)
				r34must(t, err)
				if len(ids) == 2 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("missing utility")
				}
				time.Sleep(60 * time.Millisecond)
			}
			if orphan {
				r34must(t, cmd.Process.Kill())
				for liveDesktopStartMS(pid) != 0 {
					if time.Now().After(deadline) {
						t.Fatal("fixture root alive")
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
			srv := NewServer(s)
			for _, consent := range []bool{false, true} {
				asked := 0
				err := srv.ExitWorkbenchWithClients(t.Context(), nil, nil, func(name string) bool {
					if name != box.Name {
						t.Fatal("wrong confirmation")
					}
					asked++
					return consent
				})
				ids, e := clientJobMembers(dir)
				r34must(t, e)
				if asked != 1 {
					t.Fatal("unexpected confirmation count", asked, err)
				}
				if !consent {
					if !errors.Is(err, ErrWorkbenchExitCancelled) || len(ids) == 0 {
						t.Fatal("decline did not preserve utility", err)
					}
				} else if err != nil || len(ids) != 0 {
					t.Fatal("utility did not exit", err)
				}
			}
		})
	}
}
