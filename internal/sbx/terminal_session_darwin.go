package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"golang.org/x/sys/unix"
)

type macTerminalLaunch struct {
	Tool string
	Args []string
	Env  []string
}

func macTerminalAddress(ticket string) (*net.UnixAddr, error) {
	if !validDesktopRestartToken(ticket) {
		return nil, ErrInvalid
	}
	home, err := wsl2.LimaHome()
	if err != nil {
		return nil, err
	}
	// 128 random bits fit even on a long macOS home with a short Lima path.
	return &net.UnixAddr{Net: "unix", Name: filepath.Join(home, "_t-"+ticket[:32]+".sock")}, nil
}

// Home and the app's parent directory can be aliases, e.g. /var and
// /private/var. Compare the actual files, never just basenames. A symlink
// in place of either bundled executable is not an accepted substitute.
func macTerminalSameImage(a, b string) bool {
	if !filepath.IsAbs(a) || !filepath.IsAbs(b) {
		return false
	}
	x, xe := os.Lstat(a)
	y, ye := os.Lstat(b)
	return xe == nil && ye == nil && x.Mode().IsRegular() && y.Mode().IsRegular() && os.SameFile(x, y)
}

// Both peers verify the kernel-reported PID, account, start time and actual
// sibling executable. A ticket alone cannot make the helper run a command.
func macTerminalPeer(conn *net.UnixConn, want string, args []string) (int, int64, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	pid := 0
	if e := raw.Control(func(fd uintptr) { pid, err = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID) }); e != nil {
		return 0, 0, e
	}
	if err != nil {
		return 0, 0, err
	}
	start := macStart(pid)
	exe, argv, e := macArgs(pid)
	if e != nil || start <= 0 || !macTerminalSameImage(exe, want) || len(argv) < 1 || args != nil && !slices.Equal(argv[1:], args) || start != macStart(pid) {
		return 0, 0, errClientWindowChanged
	}
	return pid, start, nil
}

func (s *Service) openLimaTerminal(sb *Sandbox, tool string, args, env []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	helper := filepath.Join(filepath.Dir(exe), "sandbox")
	ticket := newAPIToken()
	addr, err := macTerminalAddress(ticket)
	if err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(addr.Name, 0600); err != nil {
		return err
	}
	argv := []string{"__lee-terminal", ticket}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	script, err := limaTerminalScript(helper, argv, []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", "TERM=xterm-256color"})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "Lee-Sandbox-*.command")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(script); err == nil {
		err = f.Chmod(0700)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	end, _ := ctx.Deadline()
	if err = listener.SetDeadline(end); err != nil {
		return err
	}
	if err = exec.CommandContext(ctx, "/usr/bin/open", "-b", "com.apple.Terminal", f.Name()).Run(); err != nil {
		return errors.New("未能打开 macOS 终端")
	}
	conn, err := listener.AcceptUnix()
	if err != nil {
		return errors.New("终端未连接工作台，请重试")
	}
	registered := false
	defer func() {
		if !registered {
			_ = conn.Close()
		}
	}()
	if err = conn.SetDeadline(end); err != nil {
		return err
	}
	pid, start, err := macTerminalPeer(conn, helper, argv)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(conn).Encode(macTerminalLaunch{tool, args, env}); err != nil {
		return err
	}
	var ack [1]byte
	if _, err = io.ReadFull(conn, ack[:]); err != nil || ack[0] != '1' || macStart(pid) != start {
		return errors.New("未能确认隔离终端已启动")
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	id := clientWindowID{box: sb.ID, created: sb.CreatedAt, kind: "terminal", pid: pid, born: start}
	if err = s.registerLimaTerminal(id, conn); err != nil {
		return err
	}
	registered = true
	return nil
}

// Invoked only by the bundled CLI's __lee-terminal entry. The private stream
// doubles as a lifetime lease: a crashed workbench closes only its own tabs.
func runLimaTerminalSession(ticket string) error {
	addr, err := macTerminalAddress(ticket)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return errors.New("该终端会话已过期，请从工作台重新打开")
	}
	defer conn.Close()
	if _, _, err = macTerminalPeer(conn, filepath.Join(filepath.Dir(self), "LeeSandbox"), nil); err != nil {
		return err
	}
	if err = conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return err
	}
	var launch macTerminalLaunch
	if err = json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&launch); err != nil {
		return err
	}
	if launch.Tool != "/usr/bin/ssh" {
		tool, e := wsl2.LimaExecutable()
		if e != nil || !macTerminalSameImage(tool, launch.Tool) || len(launch.Args) < 6 || launch.Args[0] != "shell" || launch.Args[1] != "--start=false" {
			return ErrInvalid
		}
		launch.Tool = tool
	}
	return runLimaTerminalPTY(conn, launch)
}

func runLimaTerminalPTY(conn *net.UnixConn, launch macTerminalLaunch) error {
	foreground, err := unix.IoctlGetInt(0, unix.TIOCGPGRP)
	if err != nil || foreground <= 1 || foreground != syscall.Getpgrp() {
		return errors.New("终端前台会话无法确认")
	}
	cmd := exec.Command(launch.Tool, launch.Args...)
	cmd.Env = append([]string{"TERM=xterm-256color"}, launch.Env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Place only this launch and the SSH subprocess spawned by limactl in
	// a fresh foreground group. Never signal Terminal.app or its other tabs.
	cmd.SysProcAttr = &syscall.SysProcAttr{Foreground: true, Ctty: 0}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGHUP, syscall.SIGTERM)
	defer signal.Stop(stop)
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	start := macStart(pid)
	// The helper owns this TTY. Giving the child the foreground does not
	// automatically give it back on exit. A background TIOCSPGRP would
	// suspend the helper with SIGTTOU, so ignore it only while restoring.
	defer func() {
		current, e := unix.IoctlGetInt(0, unix.TIOCGPGRP)
		// Darwin may report NO_PID (-1 in the 32-bit pid_t field) once
		// the final member of the foreground group has exited.
		if e != nil || current != pid && current != 0 && int32(current) != -1 || syscall.Getpgrp() != foreground {
			return
		}
		if !signal.Ignored(syscall.SIGTTOU) {
			signal.Ignore(syscall.SIGTTOU)
			defer signal.Reset(syscall.SIGTTOU)
		}
		_ = unix.IoctlSetPointerInt(0, unix.TIOCSPGRP, foreground)
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	disconnected := make(chan struct{})
	go func() {
		defer close(disconnected)
		if _, err := conn.Write([]byte{'1'}); err != nil {
			return
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return
		}
		var b [1]byte
		_, _ = conn.Read(b[:])
	}()
	select {
	case err := <-done:
		return err
	case <-stop:
	case <-disconnected:
	}
	// Recheck ownership before each signal and never target a PID supplied
	// by the UI or an inherited Terminal.app process group.
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGTERM, syscall.SIGKILL} {
		group, e := syscall.Getpgid(pid)
		if e == nil && group == pid && pid > 1 && start > 0 && macStart(pid) == start {
			_ = syscall.Kill(-group, sig)
		} else {
			_ = cmd.Process.Signal(sig)
		}
		select {
		case <-done:
			return nil
		case <-time.After(time.Second):
		}
	}
	<-done
	return nil
}
