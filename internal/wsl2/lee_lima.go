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

	"github.com/leevir7777/Lee-sandbox/shared/socketpath"
)

var limaNameRE = regexp.MustCompile("^lee-sandbox-sbx-[a-f0-9]{16}$")

func LimaInstanceName(name string) bool { return limaNameRE.MatchString(name) }

// LimaInstanceVacant checks both Lee homes without creating directories,
// starting limactl, or requiring a short enough path for an SSH socket.
// Web-only sandboxes have never needed a VM, even on long home paths.
func LimaInstanceVacant(name string) (bool, error) {
	if !LimaInstanceName(name) {
		return false, errors.New("虚拟机名称无效")
	}
	dir, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(dir) {
		return false, errors.New("无法确认主目录")
	}
	for _, home := range []string{filepath.Join(dir, ".lee-sandbox", "lima"), filepath.Join(dir, shortLimaDir)} {
		if _, err := os.Lstat(filepath.Join(home, name)); err == nil {
			return false, nil
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	return true, nil
}

func LimaExecutable() (string, error) {
	exe, err := limaBinary()
	if err != nil {
		return "", err
	}
	// Surface socket limits in the environment check, before downloading an image.
	if _, err = LimaHome(); err != nil {
		return "", err
	}
	return exe, nil
}

func limaBinary() (string, error) {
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
	if runtime.GOOS != "darwin" {
		return filepath.Join(dir, ".lee-sandbox", "lima"), nil
	}
	// Match the physical path that limactl uses for its UNIX sockets.
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return "", errors.New("无法确认 macOS 主目录的实际位置")
	}
	return limaHomeAt(dir, socketpath.UnixPathMax)
}

const (
	shortLimaDir    = ".lsv"
	shortLimaMarker = "_lee-sandbox-v1"
)

func limaPrivateDir(dir string) (bool, error) {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return false, errors.New("Lima 私有目录不可用，请检查目录是否为链接及权限是否为 0700")
	}
	return true, nil
}

// All Lee instance names have the same byte length. OpenSSH appends a random
// suffix when binding the socket. The limit includes its terminating NUL.
func limaHomeAt(dir string, limit int) (string, error) {
	legacy := filepath.Join(dir, ".lee-sandbox", "lima")
	short := filepath.Join(dir, shortLimaDir)
	n := func(root string) int {
		return len(filepath.Join(root, "lee-sandbox-sbx-0000000000000000", socketpath.LongestSock))
	}
	if _, err := limaPrivateDir(filepath.Dir(legacy)); err != nil {
		return "", err
	}
	existing, err := limaPrivateDir(legacy)
	if err != nil {
		return "", err
	}
	// A renamed account can make the longer path fit again. Keep the
	// marked short home so that its registered guests remain visible.
	shortExists, shortErr := limaPrivateDir(short)
	marked := false
	if shortExists {
		marked, shortErr = limaPrivateDir(filepath.Join(short, shortLimaMarker))
	}
	if n(legacy) < limit && !marked {
		return legacy, nil
	}
	if n(short) >= limit {
		return "", fmt.Errorf("Lima 套接字路径过长（最短需要 %d 字节，最多 %d 字节），请使用主目录路径较短的 macOS 账户", n(short), limit-1)
	}
	if existing {
		entries, err := os.ReadDir(legacy)
		if err != nil || len(entries) != 0 {
			if marked {
				return "", errors.New("检测到两个可能包含虚拟机的 Lima 目录，请先核对原数据。未移动或切换目录")
			}
			return "", errors.New("原 Lima 目录路径过长且可能包含已有数据，请先检查原虚拟机。未移动或切换目录")
		}
	}
	if shortErr != nil {
		return "", shortErr
	}
	if shortExists && !marked {
		return "", errors.New("短路径 ~/.lsv 已被占用，无法确认为 Lee Sandbox 私有目录")
	}
	return short, nil
}

func ensureLimaHome(home string) error {
	if filepath.Base(home) == shortLimaDir {
		// Never change permissions on the user's home, or claim an unrelated
		// directory. Only the creator can initialize the ownership marker.
		if err := os.Mkdir(home, 0700); err == nil {
			if err := os.Mkdir(filepath.Join(home, shortLimaMarker), 0700); err != nil {
				return err
			}
		} else if !os.IsExist(err) {
			return err
		}
		for _, dir := range []string{home, filepath.Join(home, shortLimaMarker)} {
			if ok, err := limaPrivateDir(dir); err != nil || !ok {
				return errors.New("无法确认 Lee Sandbox 短路径私有目录")
			}
		}
	} else {
		for _, dir := range []string{filepath.Dir(home), home} {
			if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
				return err
			}
			if ok, err := limaPrivateDir(dir); err != nil || !ok {
				return errors.New("Lima 私有目录不可用或权限过宽")
			}
		}
	}
	return nil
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
	exe, err := limaBinary()
	if err != nil {
		return nil, err
	}
	home, err := LimaHome()
	if err != nil {
		return nil, err
	}
	if err := ensureLimaHome(home); err != nil {
		return nil, err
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
	if shortLimaShell(ctx, args) {
		boundLimaShell(cmd)
	}
	return cmd, nil
}

// Only the fixed, bounded noninteractive form used by guest probes, transfers
// and the first-start reconnect. Never infer lifecycle from a user argument
// after "--". A terminal, MCP relay and task runner have separate owners.
func shortLimaShell(ctx context.Context, args []string) bool {
	if _, ok := ctx.Deadline(); !ok || len(args) < 7 || args[0] != "shell" || args[1] != "--start=false" {
		return false
	}
	opts := args[2:]
	if opts[0] == "--reconnect" {
		opts = opts[1:]
	}
	return len(opts) >= 5 && opts[0] == "--workdir=/" && opts[1] == "--tty=false" &&
		LimaInstanceName(opts[2]) && opts[3] == "--" && opts[4] != ""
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
	// An interactive "shell" otherwise offers to start a stopped VM. A stale
	// Terminal tab must never restart it outside the sandbox start sequence.
	shell := []string{"shell", "--start=false", "--workdir=/", fmt.Sprintf("--tty=%t", interactive), name, "--", "/usr/bin/sudo", "-n", "-H", "-u", account, "--", "/bin/bash", "-c", `cd -- "$1" && shift && exec "$@"`, "lee", cwd}
	return append(shell, args...), nil
}
func LimaGuestCommand(ctx context.Context, interactive bool, args ...string) (*exec.Cmd, error) {
	guest, err := limaGuestArgs(args, interactive)
	if err != nil {
		return nil, err
	}
	return LimaCommand(ctx, guest...)
}
