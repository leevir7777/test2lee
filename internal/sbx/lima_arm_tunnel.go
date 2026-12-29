package sbx

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

const limaArmTunName = "lee-tun0"
const limaArmTunSHA = "0bd9f22cd677d7fe70324944b3dfaf967971607ac3f713d1b754248d8b0d702d"
const limaArmTunSize = 54460672

//go:embed lima_arm_tunnel.py
var limaArmRouter string

// The relay runs in the guest, without user-supplied proxy URLs. Only the
// workspace UID gets the new routing table. Neither macOS nor the Lima
// management account changes its default route.
const limaArmTunUnit = `[Unit]
Description=Lee Sandbox workspace network
After=lee-sandbox-guestd.service
BindsTo=lee-sandbox-guestd.service
PartOf=lee-sandbox-guestd.service
Before=lee-login.service
ConditionPathExists=/run/lee-sandbox/guest-runtime/config.json

[Service]
Type=exec
UMask=0077
RuntimeDirectory=lee-tun
RuntimeDirectoryMode=0700
WorkingDirectory=/run/lee-tun
ExecStartPre=/usr/bin/python3 -I /usr/local/libexec/lee-sandbox/route.py prepare
ExecStart=/usr/local/libexec/lee-sandbox/sing-box run -c /run/lee-tun/config.json
ExecStartPost=/usr/bin/python3 -I /usr/local/libexec/lee-sandbox/route.py up
ExecStopPost=/usr/bin/python3 -I /usr/local/libexec/lee-sandbox/route.py down
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_ADMIN
ProtectHome=true
PrivateTmp=true
ProtectSystem=strict
StandardOutput=null
StandardError=null
Restart=on-failure
RestartSec=3s
TimeoutStartSec=45s
TimeoutStopSec=25s
`

const limaArmTunReady = `set -euo pipefail
unit=lee-tun.service
systemctl is-active --quiet "$unit"
pid="$(systemctl show "$unit" -p MainPID --value)"
test "$pid" -gt 1
test "/proc/$pid/exe" -ef /usr/local/libexec/lee-sandbox/sing-box
test -f /sys/class/net/lee-tun0/tun_flags
/usr/bin/python3 -I /usr/local/libexec/lee-sandbox/route.py verify
test "$pid" = "$(systemctl show "$unit" -p MainPID --value)"
systemctl is-active --quiet "$unit"
`

func renderLimaArmTunnel(cfg sbxguest.Config) (string, error) {
	host, err := netip.ParseAddr(cfg.ProxyHost)
	if err != nil || !host.Is4() || !host.IsPrivate() || cfg.ProxyPort < 1024 || cfg.ProxyPort > 65535 || len(cfg.PeerProxyPorts) != 0 {
		return "", ErrInvalid
	}
	// The per-sandbox credential is read inside the guest at each service
	// start. It never appears in this script, process arguments or journal.
	helper := strings.NewReplacer("@GATEWAY@", host.String(), "@PORT@", strconv.Itoa(cfg.ProxyPort)).Replace(limaArmRouter)
	return `set -euo pipefail
umask 077
cd /usr/local/libexec/lee-sandbox
test -x sing-box
test ! -L sing-box
test "$(sha256sum sing-box | cut -d' ' -f1)" = ` + limaArmTunSHA + `
if ! test -c /dev/net/tun; then modprobe tun; fi
test -c /dev/net/tun
tmp=$(mktemp -d .route.XXXXXXXX)
trap 'rm -f -- "$tmp/route.py" "$tmp/lee-tun.service"; rmdir "$tmp"' EXIT
cat >"$tmp/route.py" <<'LEE_ROUTER'
` + helper + `
LEE_ROUTER
cat >"$tmp/lee-tun.service" <<'LEE_NETWORK'
` + limaArmTunUnit + `LEE_NETWORK
install -m 0700 "$tmp/route.py" route.py
# Scope service dependencies to this boot. A previous Lee version may
# reuse this disk after shutdown with a different runtime configuration.
install -m 0644 "$tmp/lee-tun.service" /run/systemd/system/lee-tun.service
install -d -m 0755 /run/systemd/system/lee-sandbox-guestd.service.d /run/systemd/system/lee-login.service.d
printf '%s\n' '[Unit]' 'Wants=lee-tun.service' > /run/systemd/system/lee-sandbox-guestd.service.d/lee-network.conf
printf '%s\n' '[Unit]' 'BindsTo=lee-tun.service' 'After=lee-tun.service' > /run/systemd/system/lee-login.service.d/lee-network.conf
systemctl daemon-reload
`, nil
}

func (r *Runtime) armGuestNetwork() bool {
	return limaARMGuest && r != nil && r.limaService != nil
}

func (r *Runtime) installArmTunnel(parent context.Context, sb *Sandbox, cfg sbxguest.Config) error {
	if !r.armGuestNetwork() || cfg.ProxyHost != limaGateway || cfg.ProxyPassword == "" || cfg.ProxyUsername == "" {
		return ErrInvalid
	}
	script, err := renderLimaArmTunnel(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 150*time.Second)
	defer cancel()
	if _, err = r.limaPlacement(sb); err != nil {
		return err
	}
	// Transfer only when the installed digest differs. Stream via the
	// managed VM's existing stdin, not a host share or an external URL.
	probe := `set -eu
path=/usr/local/libexec/lee-sandbox/sing-box
if test -f "$path" && test ! -L "$path" && test -x "$path"; then
  sha256sum "$path" | cut -d' ' -f1
fi
`
	digest, err := r.RootExecContext(ctx, sb, probe)
	if err != nil {
		return errors.New("无法检查虚拟机网络组件")
	}
	if strings.TrimSpace(digest) != limaArmTunSHA {
		if err = r.copyArmTunnel(ctx, sb); err != nil {
			return err
		}
	}
	if _, err = r.RootExecContext(ctx, sb, script); err != nil {
		return errors.New("虚拟机网络组件未就绪，请检查镜像的 TUN 支持")
	}
	return nil
}

func (r *Runtime) copyArmTunnel(ctx context.Context, sb *Sandbox) error {
	bad := errors.New("虚拟机网络组件缺失或校验失败，请重新安装 Apple 芯片版")
	path := bundledAsset("sing-box-linux-arm64")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != limaArmTunSize {
		return bad
	}
	f, err := os.Open(path)
	if err != nil {
		return bad
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(info, fi) {
		return bad
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, limaArmTunSize+1)); err != nil || n != limaArmTunSize || fmt.Sprintf("%x", h.Sum(nil)) != limaArmTunSHA {
		return bad
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return bad
	}
	const install = `set -euo pipefail
umask 077
cd /usr/local/libexec/lee-sandbox
tmp="$(mktemp .sing-box.XXXXXXXX)"
trap 'rm -f -- "$tmp"' EXIT
cat >"$tmp"
test "$(sha256sum "$tmp" | cut -d' ' -f1)" = ` + limaArmTunSHA + `
chmod 0700 "$tmp"
mv -fT -- "$tmp" sing-box
trap - EXIT
`
	cmd, err := wsl2.LimaGuestCommand(ctx, false, "-d", sb.DistroName(), "-u", "root", "--", "/bin/bash", "-c", install)
	if err != nil {
		return err
	}
	cmd.Stdin = io.LimitReader(f, limaArmTunSize)
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Run(); err != nil {
		return errors.New("未能将已校验的网络组件复制到虚拟机")
	}
	return nil
}

func (r *Runtime) verifyArmTunnel(ctx context.Context, sb *Sandbox, start bool) error {
	check := limaArmTunReady
	if start {
		check = "set -e\nsystemctl start lee-tun.service\n" + check
	}
	if _, err := r.RootExecContext(ctx, sb, check); err != nil {
		return errors.New("未确认此沙箱的 TUN 服务和工作账户路由，已阻止登录。请检查虚拟机网络后重启沙箱")
	}
	return nil
}
