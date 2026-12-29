package wsl2

// Portable argument construction for the same guest entry points as WSL.
// limactl always uses Lee's private home, never the user's default Lima
// installation. Explicit workdirs avoid accidentally sharing a host cwd.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var limaNameRE = regexp.MustCompile("^lee-sandbox-sbx-[a-f0-9]{16}$")

func LimaInstanceName(name string) bool { return limaNameRE.MatchString(name) }

func LimaExecutable() (string, error) {
	if runtime.GOOS != "darwin" {
		return "", ErrUnavailable
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	p := filepath.Join(filepath.Dir(exe), "..", "Resources", "runtime-assets", "bin", "limactl")
	s, e := os.Lstat(p)
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0111 == 0 {
		return "", errors.New("未找到应用内置的 Lima 运行环境，请重新安装完整应用")
	}
	return p, nil
}
func LimaHome() (string, error) {
	dir, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(dir) {
		return "", errors.New("无法确认主目录")
	}
	return filepath.Join(dir, ".lee-sandbox", "lima"), nil
}
func limaEnvironment(home string) ([]string, error) {
	userHome, e := os.UserHomeDir()
	if e != nil {
		return nil, e
	}
	// Do not allow a user's LIMA_SHELLSSH, SSH_AUTH_SOCK, or HTTP_PROXY
	// environment to change the selected guest channel.
	env := []string{"LIMA_HOME=" + home, "HOME=" + userHome, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=en_US.UTF-8"}
	for _, key := range []string{"USER", "LOGNAME", "TERM", "COLORTERM", "TMPDIR", "__CF_USER_TEXT_ENCODING"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env, nil
}
func LimaCommand(ctx context.Context, args ...string) (*exec.Cmd, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	exe, err := LimaExecutable()
	if err != nil {
		return nil, err
	}
	home, err := LimaHome()
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{filepath.Dir(home), home} {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("Lima 私有目录不可用或权限过宽")
		}
	}
	for _, name := range []string{"_config/base.yaml", "_config/default.yaml", "_config/override.yaml"} {
		if _, err := os.Lstat(filepath.Join(home, name)); !os.IsNotExist(err) {
			return nil, errors.New("专用虚拟机目录包含外部覆盖配置，拒绝启动")
		}
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = home
	cmd.Env, err = limaEnvironment(home)
	if err != nil {
		return nil, err
	}
	return cmd, nil
}

func limaGuestArgs(args []string, interactive bool) ([]string, error) {
	if len(args) < 2 || args[0] != "-d" || !LimaInstanceName(args[1]) {
		return nil, errors.New("无效的 Lima 沙箱名称")
	}
	name := args[1]
	args = args[2:]
	account, cwd := "workspace", "/workspace"
	for len(args) > 0 {
		key := args[0]
		args = args[1:]
		if key == "--" || key == "--exec" {
			break
		}
		if len(args) == 0 {
			return nil, errors.New("缺少来宾参数")
		}
		switch key {
		case "-u":
			account = args[0]
		case "--cd":
			cwd = args[0]
		default:
			return nil, fmt.Errorf("不支持的来宾选项 %q", key)
		}
		args = args[1:]
	}
	if cwd == "~" {
		cwd = "/workspace"
	}
	if account != "workspace" && account != "root" || !path.IsAbs(cwd) || path.Clean(cwd) != cwd || strings.ContainsAny(cwd, "\r\n\x00") {
		return nil, errors.New("无效的来宾用户或目录")
	}
	if len(args) == 0 {
		if !interactive {
			return nil, errors.New("缺少来宾命令")
		}
		args = []string{"/bin/bash", "-il"}
	}
	if account == "root" && cwd == "/workspace" {
		cwd = "/"
	}
	// All user-controlled values are argv, never part of shell source.
	shell := []string{"shell", "--workdir=/", fmt.Sprintf("--tty=%t", interactive), name, "--", "/usr/bin/sudo", "-n", "-H", "-u", account, "--", "/bin/bash", "-c", `cd -- "$1" && shift && exec "$@"`, "lee", cwd}
	return append(shell, args...), nil
}
func LimaGuestCommand(ctx context.Context, interactive bool, args ...string) (*exec.Cmd, error) {
	guest, err := limaGuestArgs(args, interactive)
	if err != nil {
		return nil, err
	}
	return LimaCommand(ctx, guest...)
}
