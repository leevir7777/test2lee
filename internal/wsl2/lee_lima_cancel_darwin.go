package wsl2

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// limactl shell runs a separate ssh process inheriting all three streams.
// Killing just limactl can leave ssh running with the pipe descriptors open.
// A new session prevents unrelated commands from joining the shell's group.
// Neither a running VM nor the existing SSH master belongs to this session.
func boundLimaShell(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		return cancelLimaShell(cmd.Process)
	}
}

func limaLeaderStart(pid int) (int64, error) {
	i, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || i == nil || int(i.Proc.P_pid) != pid || int(i.Eproc.Ppid) != os.Getpid() ||
		int(i.Eproc.Pgid) != pid || i.Eproc.Ucred.Uid != uint32(os.Geteuid()) {
		return 0, os.ErrProcessDone
	}
	return i.Proc.P_starttime.Sec*1_000_000 + int64(i.Proc.P_starttime.Usec), nil
}

func cancelLimaShell(p *os.Process) error {
	if p == nil || p.Pid <= 1 || p.Pid == os.Getpid() || p.Pid == unix.Getpgrp() {
		return os.ErrProcessDone
	}
	pid := p.Pid
	start, err := limaLeaderStart(pid)
	if err != nil || start <= 0 {
		return os.ErrProcessDone
	}
	// Check both the session and kernel generation, then the original Go
	// process handle. Never signal a saved PID after Wait, retry by PID, or
	// send a delayed signal to a process group whose leader might be gone.
	sid, err := unix.Getsid(pid)
	if err != nil || sid != pid {
		return os.ErrProcessDone
	}
	again, err := limaLeaderStart(pid)
	if err != nil || again != start || p.Signal(syscall.Signal(0)) != nil {
		return os.ErrProcessDone
	}
	err = unix.Kill(-pid, unix.SIGKILL)
	if errors.Is(err, unix.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}
