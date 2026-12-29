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

// Read the installed file, not just the saved workbench preference. A
// previous release stored a placeholder for every sandbox, so only an
// explicit request can invalidate an otherwise valid existing allocation.
func (r *Runtime) verifyLimaAllocation(sb *Sandbox) error {
	request, explicit, err := desiredLimaResources(sb)
	if err != nil {
		return err
	}
	if !explicit {
		_, err := r.limaPlacement(sb)
		return err
	}
	active, err := r.installedLimaResources(sb)
	if err != nil {
		return err
	}
	if active != request {
		return errors.New("虚拟机资源设置尚未生效，请停止后重新启动")
	}
	return nil
}

func (r *Runtime) startLima(ctx context.Context, sb *Sandbox, log io.Writer, a *startAttempt, beforeLogin func(context.Context, *Sandbox) error) error {
	if r.limaService == nil || beforeLogin == nil {
		return ErrDesktopRequired
	}
	ports, err := r.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	live, err := limaTarget(ctx, sb)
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
	if err = r.verifyLimaAllocation(sb); err != nil {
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
	if err = r.verifyLimaAllocation(sb); err != nil {
		return err
	}
	// Keep Lima's SSH service intact. Public login gets a separate daemon,
	// separate login policy, and a loopback-only forwarded port.
	boot := limaBootstrap{r: r, sb: sb, log: log, fresh: !up}
	if _, err = boot.step(ctx, "暂停登录", limaCloseLogin, 15); err != nil {
		return err
	}
	if err = boot.prepare(ctx, os.Getuid()); err != nil {
		return err
	}
	if err = beforeLogin(ctx, sb); err != nil {
		return err
	}
	if err = r.checkLimaNetwork(ctx, sb, ports); err != nil {
		return err
	}
	if err = r.limaService.verifyLimaMounts(ctx, sb); err != nil {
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
	if err = r.setupLoginContext(ctx, sb, ports.SSH); err != nil {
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

// A live VM can be left behind between guestd installation and opening the
// login service. A list refresh must never finish or repair that startup.
// Recheck the effective route, requested shares and existing host pin before
// changing the stored state, without creating credentials or changing mounts.
func (s *Service) verifyLimaResumption(parent context.Context, sb *Sandbox, ports Ports) error {
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	r := s.runtime
	if err := r.verifyLimaAllocation(sb); err != nil {
		return err
	}
	if err := r.checkLimaNetwork(ctx, sb, ports); err != nil {
		return err
	}
	shares, err := s.readMounts(sb.ID)
	if err != nil {
		return err
	}
	if err := checkLimaMountSet(shares); err != nil {
		return err
	}
	if limaARMGuest {
		_, config, _, err := r.ownedLimaConfig(sb)
		if err != nil {
			return err
		}
		if err := checkLimaArmExports(config, shares); err != nil {
			return err
		}
	}
	for _, m := range shares {
		ok, e := s.guestMount(ctx, sb, m, "check")
		if limaARMGuest && e != nil {
			return e
		}
		if e != nil || !ok {
			return errors.New("共享目录尚未就绪，请检查挂载状态")
		}
	}
	if accessOf(sb).Enabled {
		access, e := s.Paths.SSHAccess(sb)
		if e != nil || access.Port != ports.SSH || access.Port < 1024 || access.Port > 65535 {
			return errors.New("未确认虚拟机的 SSH 配置")
		}
		dir := filepath.Dir(access.Config)
		if _, e = inspectWSLDirectory(dir); e != nil {
			return e
		}
		path := filepath.Join(dir, "known_hosts")
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() || st.Size() > 16384 {
			return errors.New("未确认虚拟机的 SSH 主机密钥记录")
		}
		pin, e := os.ReadFile(path)
		if e != nil {
			return errors.New("无法读取虚拟机的 SSH 主机密钥记录")
		}
		host, e := r.RootExecContext(ctx, sb, limaLoginReadiness(ports.SSH))
		if e != nil || !verifyTerminalPin(pin, hostKeyAlias(sb.SSHAlias(), sb.IdentityEpoch, ports.SSH), host) || !portsOpen(ports.SSH) {
			return errors.New("虚拟机登录服务或主机密钥尚未确认")
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cur, e := s.Paths.LookupPorts(sb.ID); e != nil || cur != ports {
		return ErrLineRevisionConflict
	}
	_, err = r.limaPlacement(sb)
	return err
}

func limaLoginReadiness(port int) string {
	return fmt.Sprintf(`set -eu
unit=lee-login.service
systemctl is-active --quiet "$unit"
pid=$(systemctl show -p MainPID --value "$unit")
test "$pid" -gt 1
test "/proc/$pid/exe" -ef /usr/sbin/sshd
ss -H -lntp 'sport = :%d' | awk -v pid="$pid" '$4 == "127.0.0.1:%d" && index($0,"pid="pid","){ok++} END{exit !(NR==1 && ok==1)}'
test "$pid" = "$(systemctl show -p MainPID --value "$unit")"
cat /etc/ssh/ssh_host_ed25519_key.pub`, port, port)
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
Port %d
ListenAddress 127.0.0.1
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
cat >/etc/ssh/lee-login-stop <<'LEE_STOP'
set -euo pipefail
port=$1
case "$port" in ''|*[!0-9]*) exit 1;; esac
test "$port" -ge 1024 && test "$port" -le 65535 || exit 1
flow=(-t -4 state established src 127.0.0.1 sport = ":$port" dst 127.0.0.1)
if [ "$2" = stop ]; then
  # PAM can move an authenticated channel out of the listener's cgroup.
  # Only withdraw transports on this unit's verified loopback listener.
  pid=${MAINPID:-0}
  case "$pid" in ''|*[!0-9]*) exit 1;; esac
  test "$pid" -gt 1
  test "/proc/$pid/exe" -ef /usr/sbin/sshd
  /usr/bin/ss -H -lntp "sport = :$port" | awk -v pid="$pid" -v addr="127.0.0.1:$port" '
    $4 == addr && index($0,"pid="pid","){ok++} END{exit !(NR==1 && ok==1)}'
  /usr/bin/ss -K "${flow[@]}" >/dev/null
else
  # After systemd has stopped the listener, verify without touching
  # any socket that may since have been bound by a different process.
  test "$2" = verify
  left=$(/usr/bin/ss -Hn "${flow[@]}")
  test -z "$left"
fi
LEE_STOP
chmod 0600 /etc/ssh/lee-login-stop
cat >/etc/systemd/system/lee-login.service <<'LEE'
[Unit]
Description=Lee Sandbox login
After=network.target lee-sandbox-guestd.service
BindsTo=lee-sandbox-guestd.service
PartOf=lee-sandbox-guestd.service
[Service]
Type=simple
ExecStartPre=/usr/bin/systemctl is-active --quiet lee-sandbox-guestd.service
ExecStartPre=/usr/sbin/sshd -t -f /etc/ssh/lee-sshd.conf
ExecStart=/usr/sbin/sshd -D -f /etc/ssh/lee-sshd.conf
ExecStop=/bin/bash /etc/ssh/lee-login-stop %d stop
ExecStopPost=/bin/bash /etc/ssh/lee-login-stop %d verify
KillMode=control-group
LEE
%s
/usr/sbin/sshd -t -f /etc/ssh/lee-sshd.conf
systemctl daemon-reload
systemctl restart lee-login.service
systemctl is-active --quiet lee-login.service
`, shQuote(workspace), shQuote(root), port, yesNo(opt.RootLogin), users, yesNo(opt.PasswordAuthentication), port, port, installTerminalPrompt(sb))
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
	live, err := limaTarget(ctx, sb)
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
	live, err = limaTarget(ctx, sb)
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
