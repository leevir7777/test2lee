package wsl2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLimaCancelOwnShellTree(t *testing.T) {
	// Use only a local, finite child and a second, unrelated command. A
	// subprocess retaining the shell's pipes reproduces limactl + ssh.
	other := exec.Command("/bin/sleep", "20")
	if e := other.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	if err := cancelLimaShell(other.Process); !errors.Is(err, os.ErrProcessDone) {
		t.Fatal("would cancel an unrelated child")
	}
	for _, how := range []string{"cancel", "deadline"} {
		t.Run(how, func(t *testing.T) {
			d := 10 * time.Second
			if how == "deadline" {
				d = 1500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), d)
			defer cancel()
			pidFile := filepath.Join(t.TempDir(), "child.pid")
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `/bin/sleep 15 & child=$!; echo "$child" > "$1"; wait "$child"`, "probe", pidFile)
			boundLimaShell(cmd)
			if cmd.WaitDelay <= 0 || cmd.WaitDelay > 2*time.Second {
				t.Fatal("missing pipe deadline")
			}
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			var child int
			for until := time.Now().Add(time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
				b, _ := os.ReadFile(pidFile)
				child, _ = strconv.Atoi(strings.TrimSpace(string(b)))
				if child > 1 {
					break
				}
			}
			if child <= 1 {
				t.Fatal("child not ready")
			}
			if sid, e := unix.Getsid(child); e != nil || sid != cmd.Process.Pid {
				t.Fatal("child outside private session")
			}
			if pg, e := unix.Getpgid(child); e != nil || pg != cmd.Process.Pid {
				t.Fatal("child outside private group")
			}
			if how == "cancel" {
				cancel()
			}
			select {
			case err := <-done:
				if err == nil || ctx.Err() == nil {
					t.Fatal("command completed without cancellation")
				}
			case <-time.After(d + 3*time.Second):
				t.Fatal("pipes blocked Wait after cancellation")
			}
			if !errors.Is(cmd.Cancel(), os.ErrProcessDone) {
				t.Fatal("post-Wait cancellation accepted")
			}
			for until := time.Now().Add(2 * time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
				if errors.Is(unix.Kill(child, 0), unix.ESRCH) {
					break
				}
			}
			if !errors.Is(unix.Kill(child, 0), unix.ESRCH) {
				t.Fatal("child still alive after cancellation")
			}
			if err := other.Process.Signal(unix.Signal(0)); err != nil {
				t.Fatal("unrelated command stopped")
			}
		})
	}
}

func TestLimaBoundedShellNormalExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/cat")
	boundLimaShell(cmd)
	cmd.Stdin = strings.NewReader("ok\n")
	out, err := cmd.Output()
	if err != nil || string(out) != "ok\n" {
		t.Fatal("ordinary shell output changed", err)
	}
	if !errors.Is(cmd.Cancel(), os.ErrProcessDone) {
		t.Fatal("finished command remained eligible")
	}
}
