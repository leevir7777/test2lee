//go:build windows

package sbx

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

func TestDesktop57StandardAppData(t *testing.T) {
	s := newV030Service(t)
	dir := t.TempDir()
	for _, missing := range []*windows.KNOWNFOLDERID{nil, windows.FOLDERID_RoamingAppData, windows.FOLDERID_LocalAppData} {
		err := s.checkDesktopFolderPaths(func(id *windows.KNOWNFOLDERID) (string, error) {
			if id == missing {
				return "", windows.ERROR_PATH_NOT_FOUND
			}
			return dir, nil
		})
		if (err != nil) != (missing != nil) {
			t.Fatal("folder validation", err)
		}
	}
	if s.checkDesktopFolderPaths(func(*windows.KNOWNFOLDERID) (string, error) { return filepath.Join(dir, "absent"), nil }) == nil {
		t.Fatal("missing profile accepted")
	}
}

func restartRows57(t *testing.T) (restartMain, desktopStartRecord, winprocess.Command, winprocess.Command) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "two words")
	p := restartMain{pid: 372, exe: filepath.Join(base, "app", "Claude.exe"), profile: filepath.Join(base, "sandboxA", "claude-desktop-managed", "user-data")}
	rec := desktopStartRecord{PID: p.pid, CreatedMS: 314, SOCKS: 23451, Language: "en-US"}
	args := []string{p.exe, "--user-data-dir=" + p.profile, "--proxy-server=socks5://127.0.0.1:23451", "--disable-quic", "--webrtc-ip-handling-policy=disable_non_proxied_udp", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--lang=en-US", "--accept-lang=en-US,en"}
	root := winprocess.Command{ProcessId: uint32(p.pid), ExecutablePath: p.exe, CommandLine: windows.ComposeCommandLine(args)}
	child := winprocess.Command{ProcessId: 374, ExecutablePath: p.exe, CommandLine: windows.ComposeCommandLine([]string{p.exe, "--type=renderer", args[1]})}
	return p, rec, root, child
}

func TestDesktopRestart57Ownership(t *testing.T) {
	p, rec, root, child := restartRows57(t)
	other := root
	other.ProcessId++
	other.CommandLine = strings.ReplaceAll(other.CommandLine, "sandboxA", "sandboxB")
	if !p.uniqueRoot([]winprocess.Command{other, child, root}, rec) {
		t.Fatal("original launch rejected")
	}
	second := root
	second.ProcessId += 10
	if p.uniqueRoot([]winprocess.Command{other, child}, rec) || p.uniqueRoot([]winprocess.Command{root, second}, rec) {
		t.Fatal("missing or ambiguous main accepted")
	}
	second.ExecutablePath = filepath.Join(filepath.Dir(p.exe), "old", "Claude.exe")
	if p.uniqueRoot([]winprocess.Command{root, second}, rec) {
		t.Fatal("other installation sharing profile accepted")
	}
	for _, tc := range []struct{ name, old, next string }{
		{"profile", "sandboxA", "sandboxB"},
		{"near-profile", "sandboxA", "sandboxA2"},
		{"old-port", "23451", "23452"},
		{"locale", "en-US", "ja-JP"},
		{"policy", "disable_non_proxied_udp", "default"},
		{"argv0", "Claude.exe", "other.exe"},
		{"child", "--disable-quic", "--type=gpu-process"},
		{"two-profiles", "--disable-quic", "--disable-quic --user-data-dir=C:\\other"},
		{"ambiguous", "--disable-quic", "--disable-quic /user-data-dir=C:\\other"},
		{"proxy", "--disable-quic", "--disable-quic --proxy-bypass-list=*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := root
			bad.CommandLine = strings.ReplaceAll(root.CommandLine, tc.old, tc.next)
			if p.uniqueRoot([]winprocess.Command{bad}, rec) {
				t.Fatal("conflicting command authorized")
			}
		})
	}
}

func TestDesktopRestart57Helpers(t *testing.T) {
	p, _, root, child := restartRows57(t)
	for _, mode := range []string{"drain", "respawn", "cancel", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				err := waitDesktopProfileIdle(ctx, p.profile, func(_ context.Context, id string) ([]winprocess.Command, error) {
					calls++
					if id != p.profile {
						t.Fatal("wrong scan scope")
					}
					switch mode {
					case "cancel":
						cancel()
					case "unavailable":
						return nil, errors.New("fixture error")
					case "respawn":
						return []winprocess.Command{root}, nil
					case "drain":
						if calls == 1 || calls == 3 {
							return []winprocess.Command{child}, nil
						}
					}
					return nil, nil
				})
				switch mode {
				case "drain":
					if err != nil || calls != 5 {
						t.Fatal("did not require two consecutive empty samples", err, calls)
					}
				case "cancel":
					if !errors.Is(err, context.Canceled) {
						t.Fatal(err)
					}
				default:
					if !errors.Is(err, errDesktopStillBusy) {
						t.Fatal("profile absence not verified", err)
					}
				}
			})
		})
	}
}

// The opt-in fixture starts this test binary twice, never a desktop client.
// Only the process created by this test can have a termination-capable handle.
func TestDesktopRestart57Pinned(t *testing.T) {
	if os.Getenv("LEE_QA_DESKTOP57_PINNED") != "1" {
		t.Skip("opt-in native handle fixture")
	}
	if os.Getenv("LEE_QA_DESKTOP57_CHILD") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	if sid, ok := processSessionID(os.Getpid()); !ok || sid == 0 {
		t.Skip("an interactive session is required")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spawn := func(force bool) restartMain {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, self, "-test.run=^TestDesktopRestart57Pinned$")
		cmd.Env = append(os.Environ(), "LEE_QA_DESKTOP57_CHILD=1")
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = in.Close()
			err := cmd.Wait()
			if !force && err != nil {
				t.Error("control child failed", err)
			}
		})
		pid := cmd.Process.Pid
		rights := uint32(windows.SYNCHRONIZE | windows.PROCESS_QUERY_LIMITED_INFORMATION)
		if force {
			rights |= windows.PROCESS_TERMINATE
		}
		h, err := windows.OpenProcess(rights, false, uint32(pid))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(h) })
		p := restartMain{h: h, pid: pid, exe: processExecutablePath(pid), started: processCreationMS(pid)}
		own, e1 := os.Stat(self)
		got, e2 := os.Stat(p.exe)
		if e1 != nil || e2 != nil || !os.SameFile(own, got) || !p.matchesHandle() {
			t.Fatal("test process did not match this binary")
		}
		return p
	}
	target, control := spawn(true), spawn(false)
	for _, tc := range []string{"age", "image", "pid", "cancel"} {
		ctx, cancel := context.WithCancel(t.Context())
		copy := target
		switch tc {
		case "age":
			copy.started++
		case "image":
			copy.exe += ".invalid"
		case "pid":
			copy.pid = control.pid
		case "cancel":
			cancel()
		}
		err := copy.terminatePinned(ctx)
		cancel()
		if err == nil || !target.matchesHandle() || !control.matchesHandle() {
			t.Fatal("incorrect stop", tc)
		}
	}
	if err = target.terminatePinned(t.Context()); err != nil {
		t.Fatal(err)
	}
	if target.matchesHandle() || !control.matchesHandle() {
		t.Fatal("wrong process exit")
	}
	// Keep the signaled handle open, as a previous workbench or an
	// observer can. Creation time alone still identifies the dead target.
	if processCreationMS(target.pid) != target.started || liveDesktopStartMS(target.pid) != 0 ||
		liveDesktopStartMS(control.pid) != control.started || liveDesktopStartMS(-1) >= 0 {
		t.Fatal("retained process object or living peer was misclassified")
	}
	t.Log("Exited process creation time still readable. Signaled process rejected as live. Control peer retained.")
}
