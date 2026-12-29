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

// A fresh cloud image needs packages once, before the first workspace exists.
// Future boots begin with an empty outbound allowlist. The guest agent replaces
// this table atomically once it knows the current authenticated endpoint. No
// passwords or ephemeral ports are persisted in the boot rules.
const limaBootGuard = `install -d -m 0700 /var/lib/lee-sandbox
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
systemctl daemon-reload
systemctl enable --quiet lee-boot-filter.service
if ! systemctl is-active --quiet lee-sandbox-guestd.service; then
  systemctl start lee-boot-filter.service
  nft list chain inet lee_sandbox output | grep -q 'policy drop'
fi
`

func limaBootstrapScript(uid int) (string, error) {
	if uid < 500 || uid == 65534 || uid > 2147483647 {
		return "", errors.New("无法确认普通 macOS 用户的文件权限")
	}
	return `set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
test -d /run/systemd/system
test -f /etc/ssh/ssh_host_ed25519_key.pub
ready() {
  local tool
  for tool in nft locale-gen curl jq git tar python3 nsenter ip runuser sshd; do
    command -v "$tool" >/dev/null || return 1
  done
  test -s /etc/ssl/certs/ca-certificates.crt
}
if ! ready; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o Acquire::Retries=2 -q update
  apt-get -o DPkg::Lock::Timeout=60 -qy --no-install-recommends install nftables locales curl ca-certificates jq git tar python3 iproute2 openssh-server util-linux
  ready
fi
` + limaBootGuard + `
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
