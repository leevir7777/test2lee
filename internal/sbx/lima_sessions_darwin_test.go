package sbx

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

func TestLimaTerminalKernelPeer(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := macTerminalAddress("../other"); err == nil {
		t.Fatal("accepted invalid ticket")
	}
	dir, err := os.MkdirTemp("/tmp", "lee-session-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	addr := &net.UnixAddr{Net: "unix", Name: filepath.Join(dir, "ticket.sock")}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if resolved, e := filepath.EvalSymlinks(exe); e == nil {
		exe = resolved
	}
	link := filepath.Join(dir, "app")
	if err := os.Symlink(filepath.Dir(exe), link); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(link)
	alias := filepath.Join(link, filepath.Base(exe))
	if !macTerminalSameImage(alias, exe) {
		t.Fatal("rejected an alias of the bundle's directory")
	}
	for _, conn := range []*net.UnixConn{client, server} {
		pid, born, err := macTerminalPeer(conn, alias, nil)
		if err != nil || pid != os.Getpid() || born != macStart(pid) {
			t.Fatal("kernel peer did not match", pid, born, err)
		}
		if _, _, err = macTerminalPeer(conn, "/usr/bin/ssh", nil); err == nil {
			t.Fatal("accepted another executable")
		}
		if _, _, err = macTerminalPeer(conn, exe, []string{"__lee-terminal", "wrong"}); err == nil {
			t.Fatal("accepted another ticket")
		}
	}
}

// Exercise the actual foreground job, terminal input, control stream and
// shutdown on native macOS without an interactive login, VZ or a GUI.
func TestLimaTerminalPTY(t *testing.T) {
	if socket := os.Getenv("LEE_TEST_TERMINAL_PTY"); socket != "" {
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Net: "unix", Name: socket})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		err = runLimaTerminalPTY(conn, macTerminalLaunch{
			Tool: "/bin/sh", Args: []string{"-c", `read -r msg && printf 'reply-%s\n' "$msg" && exec /bin/cat`},
		})
		if err != nil {
			t.Fatal(err)
		}
		if fg, e := unix.IoctlGetInt(0, unix.TIOCGPGRP); e != nil || fg != os.Getpid() {
			t.Fatal("foreground not returned to helper", fg, e)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "lee-pty-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	addr := &net.UnixAddr{Net: "unix", Name: filepath.Join(dir, "session.sock")}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	end, _ := ctx.Deadline()
	if err = listener.SetDeadline(end); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestLimaTerminalPTY$")
	cmd.Env = append(os.Environ(), "LEE_TEST_TERMINAL_PTY="+addr.Name)
	master, err := pty.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	// Darwin can wait for output to be drained before reaping a session
	// leader. Keep draining after the expected response, and close the PTY
	// before any error-path wait. No blocking Cmd.Wait on the test thread.
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		_ = master.Close()
		cancel()
	}()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(end); err != nil {
		t.Fatal(err)
	}
	var ack [1]byte
	if _, err = io.ReadFull(conn, ack[:]); err != nil || ack[0] != '1' {
		t.Fatal("no tty ready acknowledgement", err)
	}
	pid, start, err := macTerminalPeer(conn, exe, nil)
	if err != nil || pid != cmd.Process.Pid {
		t.Fatal("unexpected terminal process", err)
	}
	id := clientWindowID{kind: "terminal", box: "fixture", created: "born", pid: pid, born: start}
	s := new(Service)
	if err = s.registerLimaTerminal(id, conn); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(master, "test\n"); err != nil {
		t.Fatal(err)
	}
	reply := make(chan bool, 1)
	go func() {
		lines := bufio.NewScanner(master)
		for lines.Scan() {
			if strings.TrimSpace(lines.Text()) == "reply-test" {
				reply <- true
				_, _ = io.Copy(io.Discard, master)
				return
			}
		}
		reply <- false
	}()
	select {
	case ok := <-reply:
		if !ok {
			t.Fatal("no reply from foreground process")
		}
	case <-ctx.Done():
		t.Fatal("TTY read timed out")
	}
	if err = s.controlLimaTerminal(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-exited:
		if err != nil {
			t.Fatal("private terminal helper did not exit cleanly", err)
		}
	case <-ctx.Done():
		t.Fatal("private terminal helper did not exit within the deadline")
	}
}
