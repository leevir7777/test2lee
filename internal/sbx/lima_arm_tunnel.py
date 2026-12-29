"""Run only inside Lee's dedicated Ubuntu AArch64 guest, via lee-tun.service."""
import ipaddress
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import time


DEVICE = "lee-tun0"
TABLE = "29752"
RETURN_PRIORITY = "29753"
TUN4 = "198.18.249.1"
GATEWAY = "@GATEWAY@"
PORT = int("@PORT@")
RUN = Path("/run/lee-tun")
SOURCE = Path("/run/lee-sandbox/guest-runtime/config.json")
IP = "/usr/sbin/ip"
V4 = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
      "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")
V6 = ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")


def require(ok):
    if not ok:
        raise RuntimeError("Guest tunnel precondition failed")


def ip(family, *args, check=True):
    cmd = [IP, family, *args]
    return subprocess.run(cmd, text=True, timeout=4, check=check,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout


def uid():
    value = pwd.getpwnam("workspace").pw_uid
    require(500 <= value < 2**31 and value != 65534)
    return str(value)


def families():
    yield "-4"
    flag = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6")
    if flag.exists() and flag.read_text().strip() == "0":
        yield "-6"


def route_rule(user):
    return ["priority", TABLE, "uidrange", user + "-" + user, "lookup", TABLE]


def return_rule():
    # The kernel validates a TUN reply against the address of the local
    # socket, without the workspace UID. Match only the tunnel's own IPv4
    # address. Leave rp_filter and the system's main routing table alone.
    return ["priority", RETURN_PRIORITY, "from", TUN4 + "/32", "lookup", TABLE]


def routes(family):
    # Only the exact, authenticated relay is exempt. The independent guest
    # firewall still filters this host by the assigned proxy port.
    if family == "-4":
        yield ["throw", GATEWAY + "/32"]
    for prefix in V4 if family == "-4" else V6:
        yield ["unreachable", prefix]
    yield ["default", "dev", DEVICE]


def prepare():
    require(Path("/dev/net/tun").is_char_device() and not Path("/sys/class/net", DEVICE).exists())
    require(ipaddress.ip_address(GATEWAY).version == 4 and 1024 <= PORT <= 65535)
    user = uid()
    cfg = json.loads(SOURCE.read_bytes())
    require(cfg.get("dedicated_network") is True and cfg.get("tun_interface") == DEVICE
            and not cfg.get("peer_proxy_ports") and cfg.get("workspace_user") == "workspace"
            and cfg["proxy_host"] == GATEWAY and cfg["proxy_port"] == PORT
            and cfg["vm_username"] and cfg["vm_password"])
    # Never take over an existing table or replace the guest's default route.
    addresses = [TUN4 + "/30"]
    require(not any(line.startswith(RETURN_PRIORITY + ":") for line in ip("-4", "rule", "show").splitlines()))
    for family in families():
        require(not any(line.startswith(TABLE + ":") for line in ip(family, "rule", "show").splitlines()))
        require(not ip(family, "route", "show", "table", TABLE, check=False).strip())
        if family == "-6":
            addresses.append("fd91:825a:4bee:cea1::1/126")
    require(" dev " in ip("-4", "route", "get", GATEWAY, "uid", user))
    data = {"log": {"disabled": True},
            "inbounds": [{"type": "tun", "tag": "workspace", "interface_name": DEVICE,
                          "address": addresses, "mtu": 1400, "auto_route": False,
                          "stack": "gvisor"}],
            "outbounds": [{"type": "socks", "tag": "sandbox", "server": GATEWAY,
                           "server_port": PORT, "version": "5",
                           "username": cfg["vm_username"], "password": cfg["vm_password"]}],
            "route": {"final": "sandbox"}}
    with (RUN / "config.json").open("x") as f:
        json.dump(data, f)
    (RUN / "uid").write_text(user)


def verify():
    user = uid()
    require(user == (RUN / "uid").read_text())
    require(" dev " + DEVICE + " " not in ip("-4", "route", "get", GATEWAY, "uid", user))
    require(" dev " + DEVICE + " " in ip("-4", "route", "get", "203.0.113.52", "from", TUN4))
    for family in families():
        target = "203.0.113.52" if family == "-4" else "2001:db8::52"
        require(" dev " + DEVICE + " " in ip(family, "route", "get", target, "uid", user))
        require(" dev " + DEVICE + " " not in ip(family, "route", "show", "table", "main", "default"))


def up():
    user = uid()
    for _ in range(150):
        if Path("/sys/class/net", DEVICE, "tun_flags").is_file():
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("No guest TUN")
    for family in families():
        for route in routes(family):
            ip(family, "route", "add", *route, "table", TABLE)
        ip(family, "rule", "add", *route_rule(user))
    ip("-4", "rule", "add", *return_rule())
    verify()


def down():
    marker = RUN / "uid"
    if not marker.is_file():
        return
    user = marker.read_text()
    require(user.isdecimal() and int(user) >= 500)
    ip("-4", "rule", "del", *return_rule(), check=False)
    for family in ("-4", "-6"):
        ip(family, "rule", "del", *route_rule(user), check=False)
        for route in routes(family):
            ip(family, "route", "del", *route, "table", TABLE, check=False)
    (RUN / "config.json").unlink(missing_ok=True)
    marker.unlink()


if __name__ == "__main__":
    os.umask(0o077)
    {"prepare": prepare, "up": up, "down": down, "verify": verify}[sys.argv[1]]()
