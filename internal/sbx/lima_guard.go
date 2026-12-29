package sbx

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

const limaCloseLogin = `set -eu
if [ -e /etc/systemd/system/lee-login.service ] || systemctl is-active --quiet lee-login.service; then
  systemctl stop lee-login.service
  test "$(systemctl show lee-login.service --property=ActiveState --value)" = inactive
else
  systemctl show --property=Version --value | grep -q .
fi
`

// The pinned image already supplies all of these tools. Never run a network
// package upgrade before the proxy is ready, including on resumed guests.
const limaCheckImage = `set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
test "$(id -u)" = 0
test -d /run/systemd/system
test -f /etc/ssh/ssh_host_ed25519_key.pub
for tool in nft locale-gen curl jq git tar python3 nsenter ip runuser sshd timeout; do
  command -v "$tool" >/dev/null || printf 'missing=%s\n' "$tool"
done
test -s /etc/ssl/certs/ca-certificates.crt || echo missing=ca-certificates
`

// The managed Ubuntu guest must be able to resolve its own hostname locally.
// sudo and other login consumers must not depend on a DNS query to the
// external proxy in order to inspect or restart the proxy itself.
const limaLocalHostname = `set -eu
host=$(hostname)
case "$host" in ""|-*|*[!a-zA-Z0-9-]*|*-|localhost) exit 1;; esac
test "${#host}" -le 63
if getent -s files hosts "$host" >/dev/null; then
  echo present
  exit 0
fi
test "$host" = "$(cat /etc/hostname)"
test -f /etc/hosts && test ! -L /etc/hosts
test "$(stat -c '%u:%h' /etc/hosts)" = 0:1
exec 9< /etc/hosts
flock -w 2 9
test /etc/hosts -ef /proc/self/fd/9
if ! getent -s files hosts "$host" >/dev/null; then
  printf '\n127.0.1.1\t%s\t# Lee Sandbox guest\n' "$host" >> /proc/self/fd/9
fi
getent -s files hosts "$host" >/dev/null
echo local
`

// The SSH ControlMaster may predate conntrack. If its first tracked packet
// travels from sshd to the host, subsequent output is marked "original" and
// would be blocked by a reply-only policy. This counter starts tracking but
// cannot override an existing drop rule, authorize a port or modify guestd.
const limaTrackControl = `set -eu
if ! /usr/sbin/nft list chain inet lee_boot_observe output >/dev/null 2>&1; then
/usr/sbin/nft -f - <<'LEE_TRACK'
table inet lee_boot_observe {
  chain output {
    type filter hook output priority -5;
    tcp sport 22 ct direction reply ct state established counter
  }
}
LEE_TRACK
fi
`

// cloud-init executes this before the first SSH login. On later boots
// lee-boot-filter already references conntrack. Keep its drop policy intact.
const limaEarlyTracking = `if ! /usr/sbin/nft list chain inet lee_sandbox output >/dev/null 2>&1; then
` + limaTrackControl + "fi\n"

const limaCheckControl = `set -euo pipefail
nft -nn list chain inet lee_boot_observe output | awk '
  /counter packets/ {for(i=1;i<NF;i++) if($i=="packets") {seen=1; reply=($(i+1)+0>0)}}
  END {if(!seen) exit 1; print reply ? "reply" : "untracked"}'
`

const limaStopTracking = "set -eu\nnft delete table inet lee_boot_observe\n"

// Future boots begin with an empty outbound allowlist. The guest agent replaces
// this table atomically once it knows the current authenticated endpoint. No
// passwords or ephemeral ports are persisted in the boot rules.
const limaBootGuard = `set -euo pipefail
install -d -m 0700 /var/lib/lee-sandbox
cat >/var/lib/lee-sandbox/boot.nft <<'LEE_GUARD'
table inet lee_sandbox
delete table inet lee_sandbox
table inet lee_sandbox {
  chain output {
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    meta nfproto ipv4 udp sport 68 udp dport 67 accept
    ct direction reply ct state established,related accept
  }
}
LEE_GUARD
nft -c -f /var/lib/lee-sandbox/boot.nft
cat >/etc/systemd/system/lee-boot-filter.service <<'LEE_UNIT'
[Unit]
Description=Lee Sandbox initial outbound restrictions
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /var/lib/lee-sandbox/boot.nft
RemainAfterExit=yes
[Install]
WantedBy=sysinit.target
LEE_UNIT
timeout 12 systemctl daemon-reload
timeout 12 systemctl enable --quiet lee-boot-filter.service
`

const limaActivateGuard = `set -eu
if ! systemctl is-active --quiet lee-sandbox-guestd.service; then
  timeout 15 systemctl start lee-boot-filter.service
fi
nft list chain inet lee_sandbox output | grep -q 'policy drop'
`

func limaBootstrapScript(uid int) (string, error) {
	if uid < 500 || uid == 65534 || uid > 2147483647 {
		return "", errors.New("无法确认普通 macOS 用户的文件权限")
	}
	return `set -euo pipefail
uid=` + strconv.Itoa(uid) + `
if ! id workspace >/dev/null 2>&1; then
  ! getent passwd "$uid" >/dev/null || exit 1
  useradd --create-home --user-group --uid "$uid" --home-dir /workspace --shell /bin/bash workspace
fi
# Existing images may use a different workspace UID. Never silently reassign
# an existing account or change ownership of files on a host share.
test "$(id -u workspace)" -ne 0
test "$(id -u workspace)" != "$(id -u leeops)"
test "$(getent passwd workspace | cut -d: -f6)" = /workspace
test ! -L /workspace
install -d -o workspace -g workspace -m 0750 /workspace
touch /var/lib/lee-sandbox/bootstrap-v1
`, nil
}

// Probe only the pinned host service using an anonymous CONNECT to a reserved
// .invalid name. A challenge proves reachability and mandatory authentication,
// never that an upstream node is online. Login stays closed on any mismatch.
func (r *Runtime) checkLimaNetwork(parent context.Context, sb *Sandbox, ports Ports) error {
	if ports.VMSocks < 1024 || ports.VMSocks > 65535 {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	cfg := NewGuestConfig(sb, ports, limaGateway)
	cfg.DedicatedNetwork = true
	if r.armGuestNetwork() {
		cfg.TunInterface = limaArmTunName
		if err := r.verifyArmTunnel(ctx, sb, false); err != nil {
			return err
		}
	}
	out, err := r.RootExecContext(ctx, sb, "set -e\nsystemctl is-enabled --quiet "+GuestAgentUnitName+"\nsystemctl is-active --quiet "+GuestAgentUnitName+"\nnft list chain inet lee_sandbox output\n")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !sbxguest.RulesetEnforced(out, cfg) {
		return errors.New("未确认虚拟机隔离服务或网络规则，未开放登录")
	}
	if _, ok := cliAllowPackets(out, GuestProxySpec{Host: limaGateway, Port: ports.VMSocks}); !ok || strings.Count(out, `comment "host-proxy-only"`) != 1 {
		return errors.New("虚拟机代理端口与当前沙箱不一致，未开放登录")
	}
	out, err = r.RootExecContext(ctx, sb, localChallengeScript(limaGateway, ports.VMSocks))
	if _, status := challengeResult(limaGateway, out); err != nil || status != "407" {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("虚拟机未收到本机代理 %s:%d 的认证要求，未开放登录", limaGateway, ports.VMSocks)
	}
	return nil
}
