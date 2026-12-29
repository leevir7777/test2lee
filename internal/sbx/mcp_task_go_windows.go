//go:build windows

package sbx

import (
	"context"
	"debug/buildinfo"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Only consider the standard Program Files install or an absolute Go\bin
// directory registered in the machine PATH. Never consult PATH from a
// caller, project, user profile, task argument, script or shell.
func mcpSystemGo(mounts []DirMount) (string, error) {
	var bins []string
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil {
		bins = append(bins, filepath.Join(dir, "Go", "bin"))
	}
	reg, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, registry.QUERY_VALUE)
	if err == nil {
		machine, _, _ := reg.GetStringValue("Path")
		reg.Close()
		bins = append(bins, filepath.SplitList(machine)...)
	}
	for _, dir := range bins {
		dir = filepath.Clean(dir)
		if !mcpTaskLocalPath(dir) || !strings.EqualFold(filepath.Base(dir), "bin") {
			continue
		}
		root := filepath.Dir(dir)
		if !strings.EqualFold(filepath.Base(root), "Go") {
			continue
		}
		overlaps := false
		for _, m := range mounts {
			if pathWithin(m.HostPath, root) || pathWithin(root, m.HostPath) {
				overlaps = true
				break
			}
		}
		if overlaps {
			continue
		}
		if _, _, e := checkedMountDirectory(dir); e != nil {
			continue
		}
		exe := filepath.Join(dir, "go.exe")
		if link, e := isReparsePoint(exe); e != nil || link {
			continue
		}
		info, e := buildinfo.ReadFile(exe)
		if e == nil && info.Path == "cmd/go" {
			return exe, nil
		}
	}
	return "", errors.New("未找到系统安装的 Go，请先在 Windows 安装 Go")
}

func mcpGoEnv(exe, temp, win string) []string {
	return []string{
		"SystemRoot=" + win, "WINDIR=" + win, "PATH=" + filepath.Dir(exe),
		"GOROOT=" + filepath.Dir(filepath.Dir(exe)), "GOPATH=" + filepath.Join(temp, "go"),
		"TEMP=" + temp, "TMP=" + temp, "USERPROFILE=" + temp, "LOCALAPPDATA=" + temp, "APPDATA=" + temp,
		"GOCACHE=" + filepath.Join(temp, "cache"), "GOMAXPROCS=2", "CGO_ENABLED=0",
		"GOWORK=off", "GOENV=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOVCS=*:off", "GOTELEMETRY=off",
	}
}

func (p *mcpTaskProcess) start(ctx context.Context, mounts []DirMount) (err error) {
	args, err := mcpGoArgs(p.task)
	if err != nil {
		return err
	}
	if p.task != "go_version" {
		// Apply the same no-link and final-handle checks as host file reads.
		project, e := mcpOpenProject(DirMount{HostPath: p.root.host})
		if e != nil {
			return errTaskRoot
		}
		defer project.root.Close()
		mod, info, e := project.open("go.mod")
		if e == nil {
			defer mod.Close()
		}
		if e != nil || !info.Mode().IsRegular() {
			return errors.New("请选择包含 go.mod 的项目根目录")
		}
	}
	exe, err := mcpSystemGo(mounts)
	if err != nil {
		return err
	}
	win, err := windows.GetWindowsDirectory()
	if err != nil {
		return err
	}
	temp, err := os.MkdirTemp("", "lee-go-task-")
	if err != nil {
		return errors.New("无法创建任务临时目录")
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(temp)
		}
	}()
	// Keep the local Go tool's settings and telemetry state inside this
	// disposable job directory, including on the very first invocation.
	telemetryDir := filepath.Join(temp, "go", "telemetry")
	if err = os.MkdirAll(telemetryDir, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(telemetryDir, "mode"), []byte("off"), 0600); err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	cmd.Dir = p.root.host
	cmd.Env = mcpGoEnv(exe, temp, win)
	cmd.Stdout, cmd.Stderr = p, p
	cmd.WaitDelay = 2 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	release := sync.OnceFunc(func() { _ = windows.CloseHandle(job) })
	defer func() {
		if err != nil {
			release()
		}
	}()
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if id, e := mountDirectoryID(cmd.Dir); e != nil || id != p.root.identity {
		return errTaskRoot
	}
	if err = cmd.Start(); err != nil {
		return errors.New("无法启动系统 Go 工具")
	}
	// Bind the suspended child before its first instruction. No process
	// opened by title or by PID supplied by the guest can be controlled.
	if err = assignClientJob(job, uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return errors.New("无法管理子进程，已取消项目任务")
	}
	stop := context.AfterFunc(ctx, release)
	go func() {
		waitErr := cmd.Wait()
		stop()
		release()
		state := "succeeded"
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			state = "timeout"
		case ctx.Err() != nil:
			state = "cancelled"
		case waitErr != nil:
			state = "failed"
		}
		p.cancel()
		_ = os.RemoveAll(temp)
		code := cmd.ProcessState.ExitCode()
		p.mu.Lock()
		p.exitCode = &code
		p.state = state
		p.mu.Unlock()
		close(p.done)
	}()
	return nil
}
