//go:build windows

package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const browserFixture21 = "http://lee-check.invalid/route?page="

func TestBrowserLaunchPlan21(t *testing.T) {
	ports := Ports{BrowserSocks: 35235, Debug: 9222}
	dir := t.TempDir()
	args := buildFingerprintArgs(dir, filepath.Join(dir, "fingerprint-profile"), ports.Debug, rc7WantProxy, rc7WantSeed, &Engine{}, "ja-JP", "ja-JP,ja", "Asia/Tokyo")
	blank, req, err := prepareBrowserLaunch(args, ports, dir)
	if err != nil || len(req.Pages) != len(LaunchURLs) || blank[len(blank)-1] != "about:blank" {
		t.Fatalf("startup routing: %v %+v", err, req)
	}
	for _, item := range blank[:len(blank)-1] {
		if !strings.HasPrefix(item, "--") {
			t.Fatal("page escaped into browser process arguments")
		}
	}
	for _, unsafe := range []string{"javascript:alert(1)", "file:///C:/", "data:text/html,x", "http://localhost:65536/", "https://test:pass@foo.test", "https://foo.test\\@evil.test/", "https:///abc", "--", "https://host.test/\n"} {
		if _, _, err := prepareBrowserLaunch(append(args, unsafe), ports, dir); err == nil {
			t.Errorf("accepted unsafe launch input %q", unsafe)
		}
	}
	for _, conflict := range []string{"--proxy-server=" + rc7WantProxy, "--no-proxy-server", "--proxy-pac-url=http://fake.invalid/", "--app=http://fake.invalid/", "--restore-last-session", "--USER-DATA-DIR=other"} {
		if _, _, err := prepareBrowserLaunch(append(args, conflict), ports, dir); err == nil {
			t.Errorf("accepted conflicting switch %s", conflict)
		}
	}
	if _, _, err := prepareBrowserLaunch(args, ports, filepath.Join(dir, "other")); err == nil {
		t.Fatal("foreign profile accepted")
	}

}

func TestBrowserWorkerInstall21(t *testing.T) {
	source := os.Getenv("LEE_QA_BROWSER21_INSTALL")
	if source == "" {
		t.Skip("set LEE_QA_BROWSER21_INSTALL to a temporary offline build of both application binaries")
	}
	dir := t.TempDir()
	manifest := updateReleaseManifest{Schema: 1, Version: BuildVersion, GitCommit: BuildCommit}
	for _, name := range []string{"sandbox.exe", "LeeSandbox.exe"} {
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(dir, name)
		if err := os.WriteFile(dst, data, 0700); err != nil {
			t.Fatal(err)
		}
		sum, n, err := hashFileWithSize(dst)
		if err != nil {
			t.Fatal(err)
		}
		manifest.Files = append(manifest.Files, updateManifestFile{Path: name, SHA256: sum, Size: n})
	}
	write := func(m updateReleaseManifest) {
		t.Helper()
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, updateManifestName), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cli, gui := filepath.Join(dir, "sandbox.exe"), filepath.Join(dir, "LeeSandbox.exe")
	if sameBrowserWorkerInstall(cli, gui) {
		t.Fatal("accepted missing manifest")
	}
	write(manifest)
	if !sameBrowserWorkerInstall(cli, gui) || !sameBrowserWorkerInstall(gui, cli) {
		t.Fatal("installed GUI and CLI could not recognize each other")
	}
	if sameBrowserWorkerInstall(cli, filepath.Join(source, "LeeSandbox.exe")) || sameBrowserWorkerInstall(cli, filepath.Join(dir, "unrelated.exe")) {
		t.Fatal("accepted another installation or a foreign launcher")
	}
	bad := manifest
	bad.GitCommit = "different"
	write(bad)
	if sameBrowserWorkerInstall(cli, gui) {
		t.Fatal("accepted conflicting build identity")
	}
	bad = manifest
	bad.Files = append(bad.Files, bad.Files[0])
	write(bad)
	if sameBrowserWorkerInstall(gui, cli) {
		t.Fatal("accepted an ambiguous manifest")
	}
	write(manifest)
	file, err := os.OpenFile(gui, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteAt([]byte{0}, 0)
	_ = file.Close()
	if err != nil || sameBrowserWorkerInstall(cli, gui) || sameBrowserWorkerInstall(gui, cli) {
		t.Fatal("same-size file modification was not rejected in both directions")
	}
	t.Log("same installation GUI/CLI accepted both ways; foreign install, missing/duplicate manifest, mismatched commit and modified file rejected")
}

type browserLaunchFixture21 struct {
	Dir   string
	Mode  string
	Ports Ports
}

// This subprocess exits with its browser still open, simulating a crash.
func TestBrowserLauncherChild21(t *testing.T) {
	if os.Getenv("LEE_QA_BROWSER21_CHILD") != "1" {
		t.Skip("started only by TestBrowserLaunchLifecycle21")
	}
	var fixture browserLaunchFixture21
	if json.NewDecoder(os.Stdin).Decode(&fixture) != nil {
		t.Fatal("missing temporary fixture")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || browserBinary(engine.Exe) == "" || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") {
		t.Fatal("only independent Lee-Chromium allowed")
	}
	dir := fixture.Dir
	profile := filepath.Join(dir, "fingerprint-profile")
	if err := ensureBrowserPreferences(profile, filepath.Join(dir, "Downloads"), "ja-JP,ja"); err != nil {
		t.Fatal(err)
	}
	if fixture.Mode == "extensions" {
		cfg := guardRuntimeConfigFor(rc7WantSeed, "ja_JP.UTF-8", "Asia/Tokyo", fingerprintDeviceForSeed(rc7WantSeed))
		if InstallExtensions(dir) != nil || writeGuardRuntimeConfig(filepath.Join(dir, "fingerprint-guard-extension"), cfg) != nil {
			t.Fatal("cannot install temporary extensions")
		}
	}
	args := []string{"--headless=new", "--disable-gpu"}
	for _, arg := range buildFingerprintArgs(dir, profile, fixture.Ports.Debug, fmt.Sprintf("socks5://127.0.0.1:%d", fixture.Ports.BrowserSocks), rc7WantSeed, engine, "ja-JP", "ja-JP,ja", "Asia/Tokyo") {
		if !strings.HasPrefix(arg, "--") || fixture.Mode == "native" && (strings.HasPrefix(arg, "--load-extension=") || strings.HasPrefix(arg, "--disable-extensions-except=")) {
			continue
		}
		args = append(args, arg)
	}
	args = append(args, browserFixture21+"1", browserFixture21+"2")
	b, err := LaunchBrowser(t.Context(), engine, args, fixture.Ports, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !browserLocaleReady(dir, b.cmd.Process.Pid, fixture.Ports.Debug) {
		b.Stop()
		t.Fatal("missing verified browser at startup")
	}
	pid := b.cmd.Process.Pid
	ports, dbg := fixture.Ports, fixture.Ports.Debug
	self, err := os.Executable()
	r34must(t, err)
	line := rc7ProcessCommandLine(pid)
	if strings.Contains(line, "lee-check.invalid") || strings.Contains(line, "https://ip.me/") || !strings.Contains(line, "about:blank") {
		t.Fatal("unexpected initial navigation on browser process")
	}
	q := browserLocaleRequest{PID: pid, Created: processCreationMS(pid), Debug: dbg, Exe: processExecutablePath(pid), Want: expectedBrowserLaunch(&Sandbox{Locale: "ja-JP", Timezone: "Asia/Tokyo", FingerprintSeed: rc7WantSeed}, profile, ports)}
	if err := q.verify(); err != nil {
		t.Fatal(err)
	}
	for label, change := range map[string]func(*browserLocaleRequest){
		"wrong creation":  func(x *browserLocaleRequest) { x.Created++ },
		"foreign port":    func(x *browserLocaleRequest) { x.Debug = ports.BrowserSocks },
		"foreign profile": func(x *browserLocaleRequest) { x.Want.ProfileDir = filepath.Join(dir, "other", "fingerprint-profile") },
		"wrong proxy":     func(x *browserLocaleRequest) { x.Want.ProxyURL = "socks5://127.0.0.1:1" },
		"wrong engine":    func(x *browserLocaleRequest) { x.Exe = self },
	} {
		wrong := q
		change(&wrong)
		if wrong.verify() == nil {
			t.Fatalf("identity check accepted %s", label)
		}
	}
	if browserLocaleReady(dir, pid+1, dbg) || browserLocaleReady(dir, pid, dbg+1) {
		t.Fatal("accepted stale worker")
	}

	const want = "Asia/Tokyo|-540|ja-JP|ja-JP|ja-JP,ja"
	const snapshot = "[Intl.DateTimeFormat().resolvedOptions().timeZone, new Date('2024-01-15T12:00:00Z').getTimezoneOffset(),Intl.DateTimeFormat().resolvedOptions().locale,navigator.language,navigator.languages.join(',')].join('|')"
	box := workflowBox42{cdp: b.control.session}
	for _, suffix := range []string{"1", "2", "3"} {
		target := browserFixture21 + suffix
		if suffix == "3" {
			var newTab struct{ TargetID string }
			r34must(t, json.Unmarshal(box.cdp.send("Target.createTarget", map[string]any{"url": "about:blank"}), &newTab))
			id, err := box.cdp.prepareBlankPage(newTab.TargetID)
			r34must(t, err)
			if box.cdp.sendSession(id, "Page.navigate", map[string]any{"url": target}) == nil {
				t.Fatal("navigation failed")
			}
		}
		var session string
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && session == ""; time.Sleep(40 * time.Millisecond) {
			var list struct{ TargetInfos []checkTab }
			r34must(t, json.Unmarshal(box.cdp.send("Target.getTargets", nil), &list))
			for _, tab := range list.TargetInfos {
				if tab.URL == target {
					session = box.attach(t, tab.TargetID)
				}
			}
		}
		if session == "" || box.read(t, session, "window.firstSnapshot") != want || box.read(t, session, snapshot) != want {
			t.Fatalf("wrong locale/timezone on tab %s", suffix)
		}
	}
	// Deliberately leave the pipe open until process exit. The parent verifies
	// that there is no surviving orphaned browser or TCP control surface.

}

func TestBrowserLaunchLifecycle21(t *testing.T) {
	if os.Getenv("LEE_QA_BROWSER21") != "1" {
		t.Skip("opt in with LEE_QA_BROWSER21=1")
	}
	for _, mode := range []string{"native", "extensions"} {
		t.Run(mode, func(t *testing.T) {
			svc := rc7TestService(t)
			sb := rc7RunningSandbox(t, svc, "locale-lifecycle21")
			sb.Locale, sb.Timezone, sb.FingerprintSeed = "ja_JP.UTF-8", "Asia/Tokyo", rc7WantSeed
			if err := svc.Store.SaveSandbox(sb); err != nil {
				t.Fatal(err)
			}
			svc.runtime.rootExecFn = func(*Sandbox, string) (string, error) { return "", nil }
			dir := svc.Paths.BrowserDir(sb.ID)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			profile := filepath.Join(dir, "fingerprint-profile")
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			const snapshot = "[Intl.DateTimeFormat().resolvedOptions().timeZone, new Date('2024-01-15T12:00:00Z').getTimezoneOffset(),Intl.DateTimeFormat().resolvedOptions().locale,navigator.language,navigator.languages.join(',')].join('|')"
			proxy := &routeObserver{site: "<script>window.firstSnapshot=" + snapshot + "</script>"}
			go func() {
				for {
					c, e := ln.Accept()
					if e != nil {
						return
					}
					go proxy.accept(c)
				}
			}()
			dbg, err := FreePort()
			if err != nil {
				t.Fatal(err)
			}
			ports := Ports{SSH: 2222, Debug: dbg, BrowserSocks: ln.Addr().(*net.TCPAddr).Port}
			portsJSON, _ := json.Marshal(ports)
			if err := os.WriteFile(svc.Paths.portsPath(sb.ID), portsJSON, 0600); err != nil {
				t.Fatal(err)
			}
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(browserLaunchFixture21{Dir: dir, Mode: mode, Ports: ports})
			ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestBrowserLauncherChild21$")
			cmd.Stdin = bytes.NewReader(payload)
			cmd.Env = append(os.Environ(), "LEE_QA_BROWSER21_CHILD=1")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			pid, created := browserRecord(dir)
			if pid > 0 && created > 0 {
				defer func() {
					if processMatchesProfileAt(pid, profile, created) {
						if p, e := os.FindProcess(pid); e == nil {
							_ = p.Kill()
							_ = p.Release()
						}
					}
				}()
			}
			if err != nil {
				t.Fatalf("launcher failed: %v: %s", err, out)
			}
			if !cmd.ProcessState.Exited() || pid <= 0 || created <= 0 || browserLocaleReady(dir, pid, dbg) || portsOpen(dbg) {
				t.Fatal("a foreign process inherited access to the launcher's browser")
			}
			for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(80 * time.Millisecond) {
				if !processAlive(pid) {
					t.Log("private pipe closed with launcher and Chromium exited")
					return
				}
			}
			t.Fatal("Chromium remained alive after loss of its private pipe")
		})
	}
}
