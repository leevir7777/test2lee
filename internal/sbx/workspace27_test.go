package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

func TestWorkspace27LateHeartbeat(t *testing.T) {
	s := rc7TestService(t)
	s.Paths.Roaming = t.TempDir()
	sb := rc7RunningSandbox(t, s, "offline-27")
	p, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewGuestConfig(sb, p, "192.0.2.1")
	state := sbxguest.NewState(cfg, "boot-a", 25)
	s.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) {
		if strings.Contains(script, "cat "+GuestRuntimeConfigPath) {
			data, e := cfg.JSON()
			return string(data), e
		}
		time.Sleep(35 * time.Millisecond)
		return "boot-a\n25\n" + string(sbxguest.RenderState(state)), nil
	}
	if err := s.runtime.WaitGuestAgent(sb, 10*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("late heartbeat accepted or deadline hidden: %v", err)
	}
}

func TestWorkspace27StaleRuntimeCannotStartUNC(t *testing.T) {
	s := rc7TestService(t)
	s.Paths.Roaming = t.TempDir()
	sb := rc7RunningSandbox(t, s, "offline-unc")
	calls := 0
	s.runtime.runningFn = func(string) (bool, error) { return false, nil }
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		calls++
		return "/workspace\n", nil
	}
	if p, err := s.HostPathFor(t.Context(), sb.ID, "/workspace"); err == nil || p != "" || calls != 0 {
		t.Fatal("UNC lookup executed a guest script after the distro stopped")
	}
}

func TestWorkspace27ProjectCreationStillAllowsNewPath(t *testing.T) {
	s := rc7TestService(t)
	sb := &Sandbox{ID: "offline-new", Status: StatusRunning}
	s.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
		if !strings.Contains(script, "realpath -m") {
			t.Fatal("project creation cannot require an existing directory")
		}
		return "/workspace/new project\n", nil
	}
	if err := s.validateGuestCwdReal(sb, "/workspace/new project"); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspace27DirectoryAndFileSelection(t *testing.T) {
	s := rc7TestService(t)
	s.Paths.Roaming = t.TempDir()
	sb := rc7RunningSandbox(t, s, "open-path-27")
	s.runtime.scriptFn = nil
	ok := "/workspace/中文 folder"
	s.runtime.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
		if _, has := ctx.Deadline(); !has || user != WorkspaceUser {
			t.Fatal("wrong user or unlimited query")
		}
		switch {
		case strings.Contains(script, "builtin cd -P -e") && strings.Contains(script, "case \"$PWD\" in"):
			if strings.Contains(script, shQuote(ok)) {
				return "", nil
			}
		case strings.Contains(script, "realpath -e -- "+shQuote(ok+"/text.txt")):
			return ok + "/text.txt\n", nil
		default:
			t.Fatal("invalid or missing path check")
		}
		return "", errors.New("missing directory")
	}
	if err := s.requireWorkspaceDirectory(t.Context(), sb, ok); err != nil {
		t.Fatal(err)
	}
	if err := s.requireWorkspaceDirectory(t.Context(), sb, ok+"/text.txt"); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted an ordinary file as a terminal directory")
	}
	if p, err := s.hostPathFor(t.Context(), sb.ID, ok+"/text.txt", true); err != nil || !strings.HasSuffix(p, "text.txt") {
		t.Fatalf("failed file path for editor: %v", err)
	}
	for _, bad := range []string{"/workspace/../other", "/workspace/x\\y", "/workspace/file:stream"} {
		if p, err := s.hostPathFor(t.Context(), sb.ID, bad, true); p != "" || !errors.Is(err, ErrInvalid) {
			t.Fatal("non-portable UNC path accepted")
		}
	}
}

func TestWorkspace27StoppedProjectIsNotOpened(t *testing.T) {
	s := rc7TestService(t)
	s.Paths.Roaming = t.TempDir()
	sb := rc7RunningSandbox(t, s, "stale-project-27")
	p := Project{ID: "p27", GuestPath: "/workspace/project", SandboxID: sb.ID, LastOpenedAt: "earlier"}
	if err := s.saveProjects([]Project{p}); err != nil {
		t.Fatal(err)
	}
	s.runtime.runningFn = func(string) (bool, error) { return false, nil }
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		t.Fatal("stopped project started a guest command")
		return "", ErrInvalid
	}
	if _, err := s.OpenProject(t.Context(), p.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected stopped project error, got %v", err)
	}
	if after := s.loadProjects(); len(after) != 1 || after[0].LastOpenedAt != "earlier" {
		t.Fatal("last-opened timestamp changed on a failed launch")
	}
}

func TestWorkspace27CancelFileReads(t *testing.T) {
	for _, op := range []string{"list", "read"} {
		t.Run(op, func(t *testing.T) {
			s := rc7TestService(t)
			s.Paths.Roaming = t.TempDir()
			sb := rc7RunningSandbox(t, s, "abort-read-27")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s.runtime.scriptFn = nil
			s.runtime.guestContextFn = func(check context.Context, _ *Sandbox, user, script string) (string, error) {
				if _, ok := check.Deadline(); !ok || user != WorkspaceUser {
					t.Fatal("unbounded or privileged read")
				}
				if strings.Contains(script, "realpath -m") || strings.Contains(script, "builtin cd") {
					return "/workspace/demo\n", nil
				}
				cancel()
				<-check.Done()
				return "partial", nil
			}
			if op == "list" {
				if files, err := s.ListGuestFiles(ctx, sb.ID, "/workspace/demo"); files != nil || !errors.Is(err, context.Canceled) {
					t.Fatal("accepted cancelled list")
				}
			} else if data, err := s.ReadGuestFile(ctx, sb.ID, "/workspace/demo"); data != "" || !errors.Is(err, context.Canceled) {
				t.Fatal("accepted cancelled file data")
			}
		})
	}
}

func TestWorkspace27GuestHealthDeadline(t *testing.T) {
	s := rc7TestService(t)
	sb := rc7RunningSandbox(t, s, "wait-27")
	s.runtime.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
		if user != "root" || !strings.Contains(script, "cat "+GuestRuntimeConfigPath) {
			t.Fatal("unexpected guest command")
		}
		<-ctx.Done()
		return "private-placeholder", nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := s.runtime.waitGuestAgentContext(ctx, sb, time.Second)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 400*time.Millisecond || strings.Contains(err.Error(), "private-placeholder") {
		t.Fatalf("caller timeout did not cancel the underlying query: %v", err)
	}
}

func TestWorkspace27GuestRestartRecovers(t *testing.T) {
	s := rc7TestService(t)
	sb := rc7RunningSandbox(t, s, "restart-27")
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewGuestConfig(sb, ports, "192.0.2.12")
	n := 0
	s.runtime.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
		if _, ok := ctx.Deadline(); !ok || user != "root" {
			t.Fatal("unbounded query")
		}
		if strings.Contains(script, "cat "+GuestRuntimeConfigPath) {
			data, e := cfg.JSON()
			return string(data), e
		}
		n++
		pid := 30
		if n == 1 {
			pid = 29
		}
		state := sbxguest.NewState(cfg, "current", pid)
		return "current\n30\n" + string(sbxguest.RenderState(state)), nil
	}
	if err := s.runtime.WaitGuestAgent(sb, 3*time.Second); err != nil || n != 2 {
		t.Fatalf("expected stale PID rejection followed by current PID acceptance: %d %v", n, err)
	}
}

func TestWorkspace27GuestCleanOutput(t *testing.T) {
	if os.Getenv("LEE_TEST27_COMMAND_CHILD") == "1" {
		fmt.Fprintln(os.Stdout, "file content")
		fmt.Fprintln(os.Stderr, "startup warning")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestWorkspace27GuestCleanOutput$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "LEE_TEST27_COMMAND_CHILD=1")
	out, err := runGuestCommand(ctx, cmd)
	if err != nil || !strings.Contains(out, "file content") || strings.Contains(out, "startup warning") {
		t.Fatalf("diagnostics polluted successful file content: %v", err)
	}
}
