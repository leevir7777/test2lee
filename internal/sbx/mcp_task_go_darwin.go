package sbx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func mcpTaskStandardUser() bool { return os.Getuid() != 0 && os.Getuid() == os.Geteuid() }

// Only an administrator-owned system Go installation. Do not search PATH or
// use a toolchain from the project, Homebrew cellar or the writable home.
func macGoExecutable() (string, error) {
	const exe = "/usr/local/go/bin/go"
	for item := exe; item != "/"; item = filepath.Dir(item) {
		info, e := os.Lstat(item)
		if e != nil {
			return "", errors.New("请安装官方 macOS Go 工具链")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || (item == exe && (!info.Mode().IsRegular() || info.Mode()&0111 == 0)) {
			return "", os.ErrPermission
		}
	}
	return exe, nil
}

func (p *mcpTaskProcess) start(ctx context.Context, mounts []DirMount) error {
	if !mcpTaskStandardUser() {
		return os.ErrPermission
	}
	root, e := mcpTaskResolve(mounts, p.root.guest)
	if e != nil || root != p.root {
		return errTaskRoot
	}
	args, e := mcpGoArgs(p.task)
	if e != nil {
		return e
	}
	if p.task != "go_version" {
		project, e := mcpOpenProject(DirMount{HostPath: root.host})
		if e != nil {
			return errTaskRoot
		}
		defer project.root.Close()
		mod, info, e := project.open("go.mod")
		if e != nil {
			return errors.New("请先选择包含 go.mod 的项目目录")
		}
		defer mod.Close()
		if !info.Mode().IsRegular() {
			return errTaskRoot
		}
	}
	exe, e := macGoExecutable()
	if e != nil {
		return e
	}
	tmp, e := os.MkdirTemp("", "lee-go-task-")
	if e != nil {
		return e
	}
	started := false
	defer func() {
		if !started {
			_ = os.RemoveAll(tmp)
		}
	}()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = root.host
	cmd.Env = []string{"PATH=/usr/local/go/bin:/usr/bin:/bin", "GOROOT=/usr/local/go", "GOPATH=" + filepath.Join(tmp, "go"), "GOCACHE=" + filepath.Join(tmp, "cache"), "TMPDIR=" + tmp, "HOME=" + tmp, "GOMAXPROCS=2", "GOENV=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOVCS=*:off", "GOTELEMETRY=off"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		// Only descendants of the command created by this session.
		if cmd.Process == nil || cmd.Process.Pid <= 1 {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.Stdout, cmd.Stderr = p, p
	if id, e := mountDirectoryID(root.host); e != nil || id != root.identity {
		return errTaskRoot
	}
	if e := cmd.Start(); e != nil {
		return e
	}
	started = true
	go func() {
		e := cmd.Wait()
		state := "succeeded"
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			state = "timeout"
		case ctx.Err() != nil:
			state = "cancelled"
		case e != nil:
			state = "failed"
		}
		p.cancel()
		_ = os.RemoveAll(tmp)
		code := -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		p.mu.Lock()
		p.state = state
		p.exitCode = &code
		p.mu.Unlock()
		close(p.done)
	}()
	return nil
}
