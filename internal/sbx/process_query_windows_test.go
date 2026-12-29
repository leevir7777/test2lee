//go:build windows

package sbx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
)

func TestNativeProcessBrowserProxy(t *testing.T) {
	pid := os.Getpid()
	line, supported, err := probeProxyCommandLine(pid)
	if err != nil || !supported || line == "" || rc7ProcessCommandLine(pid) != strings.TrimSpace(line) {
		t.Fatal("unable to verify actual process arguments")
	}
	if processProfileState(pid, t.TempDir()) != 0 {
		t.Error("non-browser test process accepted as browser")
	}
	if rc7ProcessCommandLine(-1) != "" || processMatchesProfile(0, t.TempDir()) {
		t.Error("invalid PID accepted")
	}
	if _, supported, err := probeProxyCommandLine(-1); !supported || err == nil {
		t.Error("invalid PID should give unknown identity")
	}
}

func TestNativeProcessDesktopScope(t *testing.T) {
	const exe = `C:\Lee Sandbox\Claude.exe`
	const profile = `C:\测试 配置\user-data`
	const flags = ` --lang=en-US --proxy-server=socks5://127.0.0.1:8001`
	row := winprocess.Command{ProcessId: 19, ExecutablePath: exe, CommandLine: `"C:\Lee Sandbox\Claude.exe" "--user-data-dir=` + profile + `"` + flags}
	helper := row
	helper.ProcessId++
	helper.CommandLine += " --type=renderer"
	other := row
	other.ProcessId += 2
	other.CommandLine = strings.ReplaceAll(row.CommandLine, profile, profile+"2")
	foreign := row
	foreign.ExecutablePath = `C:\other\Claude.exe`
	extras := []winprocess.Command{helper, other, foreign}
	if ev := selectDesktopRoot(extras, exe, profile, 8001); ev.Running || ev.Conflict {
		t.Fatal("accepted helper or foreign process")
	}
	rows := append(extras, row)
	if ev := selectDesktopRoot(rows, exe, profile, 8001); !ev.Running || ev.Conflict || ev.Locale != "en-US" || ev.MainPID != 19 {
		t.Fatal("did not identify the expected Desktop")
	}
	if !selectDesktopRoot(rows, exe, profile, 8002).Conflict {
		t.Fatal("wrong proxy port accepted")
	}
	if !selectDesktopRoot(append(rows, row), exe, profile, 8001).Conflict {
		t.Fatal("ambiguous Desktop accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !findDesktopRoot(ctx, exe, profile, 8001).Unavailable {
		t.Fatal("failed query counted as exited")
	}
}

// Explicitly opt in on a host with already running Lee sessions. No startup,
// stop, service worker, config changes, network, profile contents or login.
func TestLocalProcessOwnershipWindows(t *testing.T) {
	if os.Getenv("LEE_QA_VERIFY_LOCAL_OWNERS") != "1" {
		t.Skip("requires running Lee Desktop, browser and proxy")
	}
	paths, err := DefaultPaths()
	if err != nil {
		t.Fatal("local paths unavailable")
	}
	entries, err := os.ReadDir(paths.BrowsersDir())
	if err != nil {
		t.Fatal("local sandbox directory unavailable")
	}
	inst, err := claudeinject.Locate()
	if err != nil {
		t.Fatal("installed Desktop unavailable")
	}
	images, err := winprocess.ClaudeImages(t.Context())
	if err != nil || len(images) == 0 {
		t.Fatal("Desktop repair precheck failed")
	}
	var browsers, desktops, proxies int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id := entry.Name()
		p, err := paths.LookupPorts(id)
		if err != nil {
			continue
		}
		root := paths.BrowserDir(id)
		if pid, born := browserRecord(root); pid > 0 && processAlive(pid) {
			profile := browserProfileDir(paths, id)
			if !processMatchesProfileAt(pid, profile, born) || processMatchesProfile(pid, profile+"-foreign") {
				t.Error("live browser profile check failed")
			} else {
				browsers++
			}
		}
		profile := filepath.Join(claudeinject.DefaultManagedDir(root), "user-data")
		ev := findDesktopRoot(t.Context(), inst.Exe, profile, p.BrowserSocks)
		if ev.Unavailable || ev.Conflict {
			t.Error("live Desktop ownership uncertain")
		} else if ev.Running {
			if ownsDesktopProcess(ev.MainPID, ev.MainStarted, profile+"-foreign", inst.Exe) ||
				ownsDesktopProcess(ev.MainPID, ev.MainStarted+1, profile, inst.Exe) {
				t.Fatal("live Desktop foreign profile or stale creation time accepted")
			}
			desktops++
		}
		for _, name := range []string{"host-clash.pid", "host-xray-1.pid", "host-singbox.pid"} {
			path := filepath.Join(root, name)
			rec, err := readProxyPIDRecord(path)
			if err != nil || rec == nil || !processAlive(rec.PID) {
				continue
			}
			if state, _ := classifyProxyPID(rec, path); state != proxyStateOwn {
				t.Error("live proxy identity uncertain")
			} else {
				proxies++
			}
		}
	}
	t.Logf("verified running browser=%d Desktop=%d proxy=%d", browsers, desktops, proxies)
	if browsers == 0 || desktops == 0 || proxies == 0 {
		t.Fatal("missing live sessions")
	}
}
