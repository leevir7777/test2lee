package sbx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func (r *Runtime) startLima(ctx context.Context, sb *Sandbox, log io.Writer, a *startAttempt, beforeLogin func(context.Context, *Sandbox) error) error {
	if r.limaService == nil || beforeLogin == nil {
		return ErrDesktopRequired
	}
	ports, err := r.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	live, err := limaList(ctx)
	if err != nil {
		return err
	}
	up, found := live[sb.DistroName()]
	if !found {
		return errors.New("找不到已登记的虚拟机")
	}
	a.wasRunning = up
	if err = r.refreshLimaMounts(sb, up); err != nil {
		return err
	}
	if !up {
		if log != nil {
			fmt.Fprintln(log, "正在启动 Ubuntu 虚拟机…")
		}
		a.holdCreated = true
		if err = limaRun(ctx, "", "start", "--tty=false", sb.DistroName()); err != nil {
			return err
		}
	}
	if _, err = r.limaPlacement(sb); err != nil {
		return err
	}
	// Keep Lima's SSH service intact. Public login gets a separate daemon,
	// separate login policy, and a loopback-only forwarded port.
	if _, err = r.RootExecContext(ctx, sb, "systemctl stop lee-login.service 2>/dev/null || true"); err != nil {
		return err
	}
	if err = r.bootstrapLima(ctx, sb); err != nil {
		return err
	}
	if err = beforeLogin(ctx, sb); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if _, err = r.limaPlacement(sb); err != nil {
		return err
	}
	if cur, e := r.Paths.LookupPorts(sb.ID); e != nil || cur != ports {
		return ErrLineRevisionConflict
	}
	if !accessOf(sb).Enabled {
		return nil
	}
	if err = r.setupLogin(sb, ports.SSH); err != nil {
		return err
	}
	deadline := time.Now().Add(25 * time.Second)
	for !portsOpen(ports.SSH) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return errors.New("未能确认本机 SSH 转发，启动已取消")
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil
}

func (r *Runtime) bootstrapLima(ctx context.Context, sb *Sandbox) error {
	// The immutable cloud image is prepared before its first user session.
	// Subsequent starts do not download packages or change the account shell.
	const setup = `set -euo pipefail
if [ ! -f /var/lib/lee-sandbox/bootstrap-v1 ]; then
  if ! command -v nft >/dev/null || ! command -v locale-gen >/dev/null || ! command -v curl >/dev/null || ! command -v jq >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -q update
    apt-get -qy --no-install-recommends install nftables locales curl ca-certificates jq git python3 iproute2 openssh-server
  fi
  id workspace >/dev/null 2>&1 || useradd --create-home --home-dir /workspace --shell /bin/bash workspace
  install -d -o workspace -g workspace -m 0750 /workspace
  install -d -m 0700 /var/lib/lee-sandbox
  touch /var/lib/lee-sandbox/bootstrap-v1
fi
command -v nft >/dev/null
test -d /run/systemd/system
test -f /etc/ssh/ssh_host_ed25519_key.pub
`
	if _, err := r.RootExecContext(ctx, sb, setup); err != nil {
		return fmt.Errorf("Ubuntu 依赖准备失败，请检查系统镜像与网络：%w", err)
	}
	if sb.RootPassword == "" || sb.WorkspacePassword == "" || strings.ContainsAny(sb.RootPassword+sb.WorkspacePassword, "\x00\n\r:") {
		return ErrInvalid
	}
	script := "set -eu\nprintf '%s\\n' " + shQuote("workspace:"+sb.WorkspacePassword) + " " + shQuote("root:"+sb.RootPassword) + " | chpasswd\n"
	if _, err := r.RootExecContext(ctx, sb, script); err != nil {
		return errors.New("虚拟机账号初始化失败")
	}
	return nil
}

func renderLimaLogin(sb *Sandbox, port int, workspace, root string) string {
	opt := accessOf(sb)
	users := "workspace"
	if opt.RootLogin {
		users += " root"
	}
	return fmt.Sprintf(`set -euo pipefail
umask 022
install -d -m 0755 /etc/ssh/lee-keys /run/sshd
printf '%%s\n' %s > /etc/ssh/lee-keys/workspace
printf '%%s\n' %s > /etc/ssh/lee-keys/root
cat >/etc/ssh/lee-sshd.conf <<'LEE'
ListenAddress 127.0.0.1
Port %d
PidFile /run/lee-sshd.pid
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin %s
AllowUsers %s
PubkeyAuthentication yes
PasswordAuthentication %s
PermitEmptyPasswords no
KbdInteractiveAuthentication no
UsePAM yes
PrintMotd no
PrintLastLog no
AcceptEnv LANG LC_*
AuthorizedKeysFile /etc/ssh/lee-keys/%%u .ssh/authorized_keys
Subsystem sftp internal-sftp
LEE
cat >/etc/systemd/system/lee-login.service <<'LEE'
[Unit]
Description=Lee Sandbox login
After=network.target
[Service]
Type=simple
ExecStart=/usr/sbin/sshd -D -f /etc/ssh/lee-sshd.conf
KillMode=process
LEE
%s
/usr/sbin/sshd -t -f /etc/ssh/lee-sshd.conf
systemctl daemon-reload
systemctl restart lee-login.service
systemctl is-active --quiet lee-login.service
`, shQuote(workspace), shQuote(root), port, yesNo(opt.RootLogin), users, yesNo(opt.PasswordAuthentication), installTerminalPrompt(sb))
}

func (r *Runtime) stopLima(sb *Sandbox) error {
	dir, err := limaDir(sb)
	if err != nil {
		return err
	}
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return nil
	}
	if _, err = r.limaPlacement(sb); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	live, err := limaList(ctx)
	if err != nil {
		return err
	}
	up, ok := live[sb.DistroName()]
	if !ok {
		return errors.New("无法确认虚拟机状态")
	}
	if !up {
		return nil
	}
	if err = limaRun(ctx, "", "stop", "--tty=false", sb.DistroName()); err != nil {
		return err
	}
	live, err = limaList(ctx)
	if err != nil {
		return err
	}
	if up, ok := live[sb.DistroName()]; !ok || up {
		return errors.New("无法确认虚拟机已停止")
	}
	return nil
}

func (r *Runtime) removeLima(sb *Sandbox) error {
	state, err := r.limaState(sb)
	if err != nil {
		return err
	}
	if state == RuntimeAbsent {
		return nil
	}
	if err = r.stopLima(sb); err != nil {
		return err
	}
	if _, err = r.limaPlacement(sb); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err = limaRun(ctx, "", "delete", "--tty=false", sb.DistroName()); err != nil {
		return err
	}
	dir, err := limaDir(sb)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(dir); !os.IsNotExist(err) {
		return errors.New("未确认虚拟机目录已经移除，保留用户数据")
	}
	return nil
}

func limaGuestHost(ctx context.Context, r *Runtime, sb *Sandbox) (string, error) {
	if _, err := r.limaPlacement(sb); err != nil {
		return "", err
	}
	// The pinned usernet gateway maps to host loopback. Do not use a
	// guest-supplied default route as a destination for proxy credentials.
	out, e := r.RootExecContext(ctx, sb, `ip -4 route show default | awk '$1=="default" && $2=="via"{print $3}'`)
	if e != nil || strings.TrimSpace(out) != limaGateway {
		return "", errors.New("无法核实 Lima 虚拟网关，未发送代理凭据")
	}
	return limaGateway, nil
}

func limaAsset(name string) string {
	switch name {
	case "sing-box", "sing-box.exe", "sing-box-windows-amd64.exe":
		return "sing-box-darwin-" + guestArch()
	case "mihomo", "mihomo.exe", "mihomo-windows-amd64.exe":
		return "mihomo-darwin-" + guestArch()
	case "xray", "xray.exe", "xray-windows-amd64.exe":
		return "xray-darwin-" + guestArch()
	case "guestd-linux-amd64", "guestd-linux-arm64":
		return "guestd-linux-" + guestArch()
	}
	if filepath.Base(name) != name {
		return ""
	}
	return name
}

func limaAvailable() bool { _, err := wsl2.LimaExecutable(); return err == nil }
