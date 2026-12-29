"""CI-only software-emulated Linux arm64 guest check. Does not exercise VZ."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile


ROOT = Path(__file__).resolve().parents[2]
IMAGE = ("https://cloud-images.ubuntu.com/releases/noble/release-20261213/"
         "ubuntu-24.04-server-cloudimg-arm64.img")
IMAGE_SHA = "ea34206e23c020547e9545654f3ac9369bfd6e02b5d29e0686b143a14cbe73a7"
RESOURCES = "LeeSandbox.app/Contents/Resources/"
AGENT = "runtime-assets/guestd-linux-arm64"
UNIT = "runtime-assets/sbx-guestd.service"
TUNNEL = "runtime-assets/sing-box-linux-arm64"
TUNNEL_SHA = "0bd9f22cd677d7fe70324944b3dfaf967971607ac3f713d1b754248d8b0d702d"
LOGIN_CHECKS = ("proxy-challenge", "service-listening", "host-key", "login-policy")
STAGES = ("cloud-init", "verified", "veth", "heartbeat", "firewall", "reconciled", "dns",
          "resources", "mount-access", "tunnel-ready", "workspace-tcp", "dns-online",
          "proxy-refused", "key-ready", *LOGIN_CHECKS, "login", "disconnected", "dns-offline",
          "stopped", "tunnel-restored", "dns-restored", "restarted", *LOGIN_CHECKS,
          "reauthenticated", "closed", "rebooting", "second-boot", "boot-guard",
          "old-listener", "old-blocked", "new-config", "new-heartbeat", "new-tunnel",
          "new-dns", *LOGIN_CHECKS, "new-login", "final-stop", "complete")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def payload(archive, commit, version):
    """Read only the named entries, never extract untrusted paths."""
    with zipfile.ZipFile(archive) as z:
        def member(name, limit):
            entries = [i for i in z.infolist() if i.filename == RESOURCES + name]
            require(len(entries) == 1, "Missing or duplicate runtime entry")
            item = entries[0]
            require(stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                    and 0 < item.file_size <= limit, "Invalid runtime file metadata")
            return z.read(item)

        meta = json.loads(member("build-info.json", 65536))
        require((meta["goos"], meta["goarch"], meta["git_commit"], meta["version"]) ==
                ("darwin", "arm64", commit, version), "Unexpected artifact build or architecture")
        raw = member("runtime-assets/manifest.json", 4 << 20)
        require(digest(raw) == meta["manifest_sha256"], "Invalid runtime manifest")
        manifest = json.loads(raw)
        require(manifest["schema"] == 1 and manifest["version"] == version
                and manifest["build_id"].startswith(commit + "-"), "Mismatched runtime manifest")
        agent, unit, tunnel = member(AGENT, 32 << 20), member(UNIT, 32768), member(TUNNEL, 128 << 20)
        for key, data in ((AGENT, agent), (UNIT, unit), (TUNNEL, tunnel)):
            rows = [r for r in manifest["files"] if r["path"] == key]
            require(len(rows) == 1 and rows[0]["sha256"] == digest(data)
                    and rows[0]["size"] == len(data), "Packaged service checksum mismatch")
    for binary in (agent, tunnel):
        require(binary[:7] == b"\x7fELF\x02\x01\x01" and binary[18:20] == b"\xb7\x00",
                "Expected a Linux AArch64 ELF")
    require(digest(tunnel) == TUNNEL_SHA, "Unexpected Linux ARM tunnel binary")
    require(unit == (ROOT / "scripts/sbx-guestd.service").read_bytes(), "Unexpected systemd unit")
    return agent, unit, tunnel


def fixture(work):
    """Render the checkout's actual guest scripts. Do not launch host SSH."""
    require(work.parent.samefile(tempfile.gettempdir()) and work.name.startswith("lee-arm-qa-")
            and not work.is_symlink() and work.is_dir()
            and (os.name == "nt" or stat.S_IMODE(work.stat().st_mode) == 0o700),
            "Expected a private disposable QA directory")
    path = work / "fixture.json"
    require(not path.exists() and not path.is_symlink(), "Existing fixture")
    env = {k: os.environ[k] for k in (
        "PATH", "TMPDIR", "HOME", "GOPATH", "GOROOT", "GOCACHE", "GOMODCACHE",
        "SDKROOT", "DEVELOPER_DIR", "SYSTEMROOT", "USERPROFILE", "LOCALAPPDATA",
        "APPDATA", "TEMP", "TMP", "COMSPEC", "PATHEXT"
    ) if k in os.environ}
    env.update(LEE_ARM_QA_FIXTURE_DIR=str(work), GOPROXY="off", GOWORK="off",
               GOVCS="*:off", GIT_TERMINAL_PROMPT="0")
    subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-timeout=30s", "-run",
                    "^TestArmGuestQAFixture$", "./internal/sbx"], cwd=ROOT, env=env,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=180, check=True)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size < 65536,
            "Invalid guest fixture")
    raw = path.read_bytes()
    spec = json.loads(raw)
    require(set(spec) == {"port", "login", "close", "ready", "hostname", "bootstrap", "check_image",
                          "resources", "mount_access", "challenge", "tunnel", "verify_tunnel",
                          "workspace_uid", "boot_guard"} and spec["port"] == 23452
            and spec["workspace_uid"] == 501 and "uid=501\n" in spec["bootstrap"]
            and "systemctl enable --quiet lee-boot-filter.service" in spec["boot_guard"]
            and "policy drop" in spec["boot_guard"]
            and "lee-tun.service" in spec["tunnel"]
            and spec["login"].count("'LEE_QA_WORKSPACE_PUB'") == 1
            and "ListenAddress 127.0.0.1\n" in spec["login"]
            and "PermitRootLogin no\n" in spec["login"]
            and "PasswordAuthentication no\n" in spec["login"]
            and "AllowUsers workspace\n" in spec["login"]
            and "PRIVATE KEY" not in raw.decode(), "Unsafe login fixture")
    return raw


# Executed only inside the disposable Ubuntu guest. QEMU presents no network
# adapter. Two actual listeners are in a separate netns, across a veth pair;
# neither the management host nor the public Internet can answer these tests.
GUEST = r'''import json, os, re, secrets, select, socket, subprocess, sys, tempfile, time
from pathlib import Path

peer = "10.199.42.2"
proxy, other = 18080, 18081
base = Path("/run/lee-sandbox/guest-runtime")
config = base / "config.json"
state = Path("/var/lib/lee-sandbox/guest-runtime/state.json")
service = "lee-sandbox-guestd.service"
login = "lee-login.service"
tunnel = "lee-tun.service"
spec = json.loads(Path(__file__).with_name("fixture.json").read_bytes())
uid = spec["workspace_uid"]

def check(ok):
    if not ok:
        raise RuntimeError("guest verification failed")

def stage(name):
    print(os.environ["LEE_QA"] + name + "!", flush=True)

def run(*args):
    return subprocess.check_output(args, timeout=90, text=True).strip()

def script(body):
    return subprocess.check_output(["/bin/bash", "--noprofile", "--norc", "-s"],
                                   input=body, timeout=90, text=True).strip()

def expect_bytes(conn, expected):
    # A socket with a timeout can return a short read even with MSG_WAITALL.
    # Keep one deadline for all fragments. Validate without logging payloads.
    end = time.monotonic() + 5
    while expected:
        left = end - time.monotonic()
        check(left > 0)
        conn.settimeout(left)
        chunk = conn.recv(len(expected))
        check(chunk and expected.startswith(chunk))
        expected = expected[len(chunk):]

def read_frame(c, n):
    check(0 < n <= 255)
    data = bytearray()
    end = time.monotonic() + 5
    while len(data) < n:
        left = end - time.monotonic()
        check(left > 0)
        c.settimeout(left)
        part = c.recv(n - len(data))
        check(part)
        data.extend(part)
    return bytes(data)

def tunnel_request(c):
    # Synthetic peer only. The resolver and TEST-NET destination are both
    # local protocol fixtures. Never dial a socket or forward anything.
    methods = read_frame(c, read_frame(c, 1)[0])
    check(b"\x02" in methods)
    c.sendall(b"\x05\x02")
    credentials = json.loads(config.read_bytes())
    user = credentials["vm_username"].encode()
    password = credentials["vm_password"].encode()
    expect_bytes(c, bytes([1, len(user)]) + user + bytes([len(password)]) + password)
    c.sendall(b"\x01\x00")
    dest = read_frame(c, 10)
    check(dest[:4] == b"\x05\x01\x00\x01")
    if dest[4:] == socket.inet_aton(peer) + (5300).to_bytes(2, "big"):
        c.sendall(b"\x05\x00\x00\x01" + bytes(6))
        query = read_frame(c, int.from_bytes(read_frame(c, 2), "big"))
        check(len(query) > 12 and query[2] & 0xf8 == 0 and query[4:10] == b"\x00\x01" + bytes(4))
        label = query[13:13+query[12]]
        check(re.fullmatch(rb"(tcp|udp|lib)-(initial|offline|restart|reboot)", label))
        question = bytes([len(label)]) + label + b"\x03lee\x04test\x00\x00\x01\x00\x01"
        check(query[12:12+len(question)] == question)
        answer = (query[:2] + bytes.fromhex("81800001000100000000") + question
                  + bytes.fromhex("c00c00010001000000000004") + socket.inet_aton("203.0.113.52"))
        (base / ("dns-" + label.decode("ascii"))).write_bytes(query[:2])
        c.sendall(len(answer).to_bytes(2, "big") + answer)
        return
    check(dest[4:] == socket.inet_aton("203.0.113.52") + b"\x01\xbb")
    if (base / "refuse").exists():
        (base / "refused").touch()
        c.sendall(b"\x05\x05\x00\x01" + bytes(6))
        return
    c.sendall(b"\x05\x00\x00\x01" + bytes(6))
    expect_bytes(c, b"lee-check")
    (base / "proxied").touch()
    c.sendall(b"lee-ok")

def serve():
    endpoints = {}
    def listen(port):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((peer, port))
        s.listen(8)
        endpoints[port] = s
    for port in (proxy, other):
        listen(port)
    (base / "ready").touch()
    while True:
        if proxy in endpoints and (base / "disconnect").exists():
            endpoints.pop(proxy).close()
            (base / "offline").touch()
        if proxy not in endpoints and (base / "reconnect").exists():
            listen(proxy)
            (base / "online").touch()
        for s in select.select(list(endpoints.values()), [], [], 0.2)[0]:
            c, _ = s.accept()
            with c:
                c.settimeout(5)
                if (base / "boot-block").exists():
                    (base / "leaked").touch()
                    continue
                if s is endpoints[other]:
                    if (base / "guard").exists():
                        (base / "leaked").touch()
                    c.sendall(b"ok")
                    continue
                start = c.recv(1)
                if start == b"\x05":
                    if (base / "tunnel").exists():
                        # Ubuntu can ask guestd for DNS in the background.
                        # Refuse every other destination by closing that
                        # connection, without taking down the test listener.
                        try:
                            tunnel_request(c)
                        except (OSError, RuntimeError):
                            continue
                        continue
                    expect_bytes(c, b"\x01\x02")
                    # Reject the method before any credentials are transmitted.
                    (base / "socks").touch()
                    c.sendall(b"\x05\xff")
                elif start == b"C":
                    expect_bytes(c, b"ONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n")
                    c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")

def wait_for(predicate):
    for _ in range(60):
        if predicate():
            return
        time.sleep(1)
    raise TimeoutError()

def heartbeat():
    pid = int(run("systemctl", "show", "-p", "MainPID", "--value", service))
    check(pid > 1 and Path("/proc/%d/exe" % pid).samefile("/usr/local/libexec/lee-sandbox/guestd"))
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    ident = "%d:%d" % (config.stat().st_dev, config.stat().st_ino)
    def sample():
        return json.loads(state.read_bytes()) if state.exists() else {}
    wait_for(lambda: sample().get("pid") == pid)
    first = sample()["updated_at"]
    wait_for(lambda: sample()["updated_at"] != first)
    s = sample()
    check((s["pid"], s["state"], s["firewall"], s["boot_id"], s["config_source_id"],
           s["proxy_host"], s["proxy_port"], s["sandbox_id"]) ==
          (pid, "running", "synced", boot, ident, peer, proxy, "arm-qa"))
    run("systemctl", "is-active", "--quiet", service)
    return s

def counter():
    rules = run("nft", "-nn", "list", "chain", "inet", "lee_sandbox", "output")
    check("policy drop" in rules and rules.count('comment "host-proxy-only"') == 1
          and "ip daddr %s tcp dport %d " % (peer, proxy) in rules)
    return int(re.search(r'counter packets (\d+) bytes \d+ drop comment "default-deny"', rules)[1])

def assert_drop():
    before = counter()
    try:
        with socket.create_connection((peer, other), timeout=2):
            raise RuntimeError("unexpected connection")
    except TimeoutError:
        pass
    check(counter() > before and not (base / "leaked").exists())

def check_reconciliation(initial):
    # Extra deny only. The offline guest never opens a new access path.
    run("nft", "insert", "rule", "inet", "lee_sandbox", "output", "ip", "daddr",
        peer, "tcp", "dport", str(other), "counter", "drop", "comment", '"qa-extra-deny"')
    wait_for(lambda: json.loads(state.read_bytes())["firewall_syncs"] > initial["firewall_syncs"])
    repaired = heartbeat()
    check(repaired["pid"] == initial["pid"] and
          repaired["firewall_syncs"] == initial["firewall_syncs"] + 1)
    check("qa-extra-deny" not in run("nft", "-nn", "list", "chain", "inet", "lee_sandbox", "output"))
    assert_drop()

def dns_failure(s):
    (base / "socks").unlink(missing_ok=True)
    query = bytes.fromhex("ab1201000001000000000000") + b"\x03tcg\x07invalid\x00\x00\x01\x00\x01"
    host, port = s["dns_listen"].rsplit(":", 1)
    check(host.startswith("127."))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.settimeout(8)
        c.connect((host, int(port)))
        c.send(query)
        reply = c.recv(512)
    check(reply[:2] == query[:2] and reply[2] & 128 and reply[3] & 15 == 2
          and reply[4:] == query[4:] and (base / "socks").exists())

def resolve_workspace(phase):
    # Distinct names make a cached/system response impossible to mistake for
    # the raw TCP/UDP probes. The peer observes only authenticated DNS traffic.
    online = phase != "offline"
    records = [base / ("dns-" + kind + "-" + phase) for kind in ("tcp", "udp", "lib")]
    check(not any(p.exists() for p in records) and not (base / "proxied").exists())
    pair = secrets.token_bytes(2)
    ids = [pair, bytes([pair[0] ^ 1, pair[1]])]
    result = run("runuser", "-u", "workspace", "--", "/usr/bin/env", "-i",
                 sys.executable, "-I", "-S", "-c", r"""
import os, socket, sys
def require(value):
    if not value:
        raise RuntimeError()
phase = sys.argv[1]
require(os.getuid() == int(sys.argv[2]))
online = phase != "offline"
local = ("127.0.0.1", 53)
for transport, hexid in zip(("tcp", "udp"), sys.argv[3:]):
    label = (transport + "-" + phase).encode("ascii")
    question = bytes([len(label)]) + label + b"\x03lee\x04test\x00\x00\x01\x00\x01"
    query = bytes.fromhex(hexid + "01000001000000000000") + question
    if transport == "tcp":
        with socket.create_connection(local, timeout=10) as c, c.makefile("rb") as f:
            c.sendall(len(query).to_bytes(2, "big") + query)
            size = int.from_bytes(f.read(2), "big")
            require(12 < size <= 512)
            reply = f.read(size)
            require(len(reply) == size)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(10)
            c.connect(local)
            c.send(query)
            reply = c.recv(513)
    if online:
        require(reply == query[:2] + bytes.fromhex("81800001000100000000") + question
                + bytes.fromhex("c00c00010001000000000004") + socket.inet_aton("203.0.113.52"))
    else:
        require(reply == query[:2] + b"\x81\x82" + query[4:])
try:
    dest = socket.getaddrinfo("lib-" + phase + ".lee.test.", 443, socket.AF_INET, socket.SOCK_STREAM)[0][4]
except socket.gaierror as e:
    require(not online and e.errno == socket.EAI_AGAIN)
    print("blocked")
else:
    require(online and dest == ("203.0.113.52", 443))
    with socket.create_connection(dest, timeout=12) as c, c.makefile("rb") as f:
        c.sendall(b"lee-check")
        require(f.read(6) == b"lee-ok")
    print("ok")
""", phase, str(uid), *(ident.hex() for ident in ids))
    check(result == ("ok" if online else "blocked"))
    check((base / "proxied").exists() == online and not (base / "leaked").exists())
    if online:
        check([p.read_bytes() for p in records[:2]] == ids and len(records[2].read_bytes()) == 2)
        (base / "proxied").unlink()
    else:
        check(not any(p.exists() for p in records))

def prepare_workspace():
    # The guest has no physical or virtual uplink. Stop Ubuntu's own SSH
    # socket too, so the only login used here is the product's local daemon.
    for unit in ("ssh.socket", "ssh.service"):
        if run("systemctl", "show", "-p", "ActiveState", "--value", unit) == "active":
            run("systemctl", "stop", unit)
    run("ssh-keygen", "-A")
    check(script(spec["check_image"]) == "")
    run("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "leeops")
    script(spec["hostname"])
    script(spec["bootstrap"])
    check(run("id", "-u", "workspace") == str(uid))
    fields = script(spec["resources"]).split()
    check(len(fields) == 10 and fields[:4] == ["LEE_RESOURCES", "cpu", "2", "mem_kib"]
          and fields[6] == "disk_kib" and 1536*1024 <= int(fields[4]) <= 2048*1024
          and 0 <= int(fields[5]) <= int(fields[4]) and int(fields[7]) > 0)

def check_mount_access():
    # Linux-only permission test. Apple VirtioFS still requires a real Mac.
    with tempfile.TemporaryDirectory(dir="/run", prefix="lee-bind-") as work:
        root = Path(work)
        source, target = root / "source", root / "mount"
        source.mkdir(mode=0o700)
        target.mkdir(mode=0o700)
        os.chown(source, uid, -1)
        root.chmod(0o711)
        def verify(mode, ok):
            result = subprocess.run([sys.executable, "-I", "-S", "-B", "-", "check",
                                     str(source), str(target), mode],
                                    input=spec["mount_access"], capture_output=True,
                                    text=True, timeout=25)
            check(result.returncode == (0 if ok else 1))
            if ok:
                check(result.stdout.strip() == "mounted")
            else:
                check(result.stdout.strip() and not result.stderr)
        run("mount", "--bind", str(source), str(target))
        try:
            verify("rw", True)
            source.chmod(0o500)
            verify("rw", False)
            source.chmod(0o700)
            run("mount", "-o", "remount,bind,ro", str(target))
            verify("ro", True)
            source.chmod(0o400)
            verify("ro", False)
            source.chmod(0o700)
            verify("ro", True)
        finally:
            run("umount", str(target))

def workspace_probe(allow):
    # No proxy settings or SOCKS client in the application. Run an ordinary
    # socket as the unprivileged workspace account, even on negative tests.
    result = run("runuser", "-u", "workspace", "--", "/usr/bin/env", "-i",
                 sys.executable, "-I", "-S", "-c", """
import os, socket, sys
if os.getuid() != int(sys.argv[1]):
    raise RuntimeError()
try:
    with socket.create_connection(("203.0.113.52", 443), timeout=12) as c:
        c.sendall(b"lee-check")
        reply = c.makefile("rb").read(6)
except OSError:
    reply = b""
print("success" if reply == b"lee-ok" else "unexpected" if reply else "blocked")
""", str(uid))
    check(result == ("success" if allow else "blocked"))
    check((base / "proxied").exists() == allow and not (base / "leaked").exists())
    if allow:
        (base / "proxied").unlink()

def start_tunnel():
    # Both the initial launch and the service restart run under umask 077.
    # Verify the unprivileged application sees only the local DNS forwarder.
    check(run("runuser", "-u", "workspace", "--", "/usr/bin/cat", "/etc/resolv.conf")
          == "nameserver 127.0.0.1")
    run("systemctl", "start", tunnel)
    check(run("systemctl", "show", "-p", "FragmentPath", "--value", tunnel)
          == "/run/systemd/system/lee-tun.service")
    wait_for(lambda: Path("/sys/class/net/lee-tun0").is_dir())
    script(spec["verify_tunnel"])
    check("dev qa0" in run("ip", "-4", "route", "get", peer, "uid", str(uid)))

def verify_tunnel():
    check(not run("ip", "route", "show", "default"))
    workspace_probe(False)
    (base / "tunnel").touch()
    script(spec["tunnel"])
    start_tunnel()
    # The guest has no main default route. Its reverse lookup must use
    # only the TUN's own address, with the image's rp_filter still enabled.
    check(max(int(Path("/proc/sys/net/ipv4/conf", name, "rp_filter").read_text())
              for name in ("all", "lee-tun0")) > 0)
    check("dev lee-tun0" in run("ip", "-4", "route", "get", "203.0.113.52", "from", "198.18.249.1"))
    stage("tunnel-ready")
    workspace_probe(True)
    stage("workspace-tcp")
    resolve_workspace("initial")
    stage("dns-online")
    (base / "refuse").touch()
    workspace_probe(False)
    check((base / "refused").exists())
    (base / "refuse").unlink()
    stage("proxy-refused")

def pin(key):
    fields = key.split()
    check(len(fields) >= 2 and fields[0] == "ssh-ed25519"
          and re.fullmatch(r"[a-zA-Z0-9+/]{60,128}={0,2}", fields[1]))
    return " ".join(fields[:2])

def assert_closed():
    wait_for(lambda: run("systemctl", "show", "-p", "ActiveState", "--value", login) == "inactive")
    check(run("systemctl", "show", "-p", "MainPID", "--value", login) == "0")
    check(not run("ss", "-H", "-lnt", "sport = :%d" % spec["port"]))
    try:
        with socket.create_connection(("127.0.0.1", spec["port"]), timeout=4):
            raise RuntimeError("login was not withdrawn")
    except ConnectionRefusedError:
        pass

def verify_login(key, known, host):
    challenge = script(spec["challenge"]).splitlines()
    check(len(challenge) == 3 and challenge[0].startswith(peer + " ")
          and challenge[1:] == ["connected", "407"])
    stage("proxy-challenge")
    public = pin(key.with_suffix(".pub").read_text())
    script(spec["login"].replace("LEE_QA_WORKSPACE_PUB", public))
    wait_for(lambda: run("ss", "-H", "-lnt", "sport = :%d" % spec["port"]))
    stage("service-listening")
    check(pin(script(spec["ready"])) == host)
    stage("host-key")
    cfg = run("/usr/sbin/sshd", "-T", "-f", "/etc/ssh/lee-sshd.conf").splitlines()
    for setting in ("allowusers workspace", "permitrootlogin no",
                    "passwordauthentication no", "pubkeyauthentication yes"):
        check(setting in cfg)
    stage("login-policy")
    cmd = ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-oBatchMode=yes",
               "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + str(known),
               "-oGlobalKnownHostsFile=/dev/null", "-oUpdateHostKeys=no",
               "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oPreferredAuthentications=publickey",
               "-oHostKeyAlgorithms=ssh-ed25519", "-oConnectTimeout=20",
               "-i", str(key), "-p", str(spec["port"]), "workspace@127.0.0.1",
               'printf "%s:%s\\n" "$(id -un)" "$PWD"; read -r pending']
    # Keep stdin open until the service withdraws access. A closed listener
    # alone says nothing about a shell that was authenticated before stop.
    client = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    check(select.select([client.stdout], [], [], 45)[0])
    check(client.stdout.readline().strip() == b"workspace:/workspace")
    check(client.poll() is None)
    return client

def disconnected(client):
    try:
        check(client.wait(timeout=25) != 0)
    finally:
        if client.poll() is None:
            client.terminate()
            client.wait(timeout=8)
        client.stdin.close()
        client.stdout.close()

def stop_and_check(client, action):
    # Keep an unrelated loopback flow alive across both stop paths.
    with socket.socket() as other_listener:
        other_listener.bind(("127.0.0.1", 0))
        other_listener.listen(1)
        with socket.create_connection(other_listener.getsockname(), timeout=5) as other:
            control, _ = other_listener.accept()
            with control:
                check(client.poll() is None)
                action()
                disconnected(client)
                control.sendall(b"ok")
                expect_bytes(other, b"ok")

def login_material(secret_dir):
    key, known = secret_dir / "login", secret_dir / "known"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "qa", "-f", str(key))
    host = pin(Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text())
    known.write_text("[127.0.0.1]:%d %s\n" % (spec["port"], host))
    return key, known, host

def lifecycle(proc, initial, secret_dir):
    key, known, host = login_material(secret_dir)
    stage("key-ready")
    client = verify_login(key, known, host)
    stage("login")
    (base / "disconnect").touch()
    wait_for((base / "offline").exists)
    try:
        with socket.create_connection((peer, proxy), timeout=5):
            raise RuntimeError("proxy still running")
    except ConnectionRefusedError:
        pass
    workspace_probe(False)
    assert_drop()
    heartbeat()
    stage("disconnected")
    resolve_workspace("offline")
    stage("dns-offline")
    stop_and_check(client, lambda: run("systemctl", "stop", service))
    check(run("systemctl", "show", "-p", "ActiveState", "--value", service) == "inactive")
    wait_for(lambda: run("systemctl", "show", "-p", "ActiveState", "--value", tunnel) == "inactive")
    wait_for(lambda: not Path("/sys/class/net/lee-tun0").exists())
    rules = run("ip", "-4", "rule", "show").splitlines()
    check(not any(row.startswith(("29752:", "29753:")) for row in rules))
    workspace_probe(False)
    # Do not shut down login ourselves: exercise production BindsTo/PartOf.
    assert_closed()
    assert_drop()
    stage("stopped")
    (base / "disconnect").unlink()
    (base / "reconnect").touch()
    wait_for((base / "online").exists)
    run("systemctl", "start", service)
    check(heartbeat()["pid"] != initial["pid"])
    start_tunnel()
    workspace_probe(True)
    stage("tunnel-restored")
    resolve_workspace("restart")
    stage("dns-restored")
    assert_closed()
    assert_drop()
    check(proc.poll() is None)
    stage("restarted")
    client = verify_login(key, known, host)
    stage("reauthenticated")
    stop_and_check(client, lambda: script(spec["close"]))
    assert_closed()
    assert_drop()
    Path("/etc/ssh/lee-keys/workspace").unlink()

def new_config(user):
    check(not config.exists())
    config.write_text(json.dumps(dict(schema_version=1, sandbox_id="arm-qa",
        workspace_user="workspace", heartbeat_interval_ms=2000, proxy_host=peer, dedicated_network=True,
        proxy_port=proxy, vm_username=user, vm_password=secrets.token_hex(16), tun_interface="lee-tun0",
        dns_resolvers=[peer+":5300"])))
    config.chmod(0o600)

def verify_second_boot():
    old = Path("/var/lib/lee-sandbox/qa-boot-id").read_text().strip()
    current = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    check(old != current and all(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", v)
                                 for v in (old, current)))
    check(run("id", "-u", "workspace") == str(uid))
    check(run("runuser", "-u", "workspace", "--", "cat", "/workspace/qa-marker") == old)
    stage("second-boot")
    run("systemctl", "is-enabled", "--quiet", "lee-boot-filter.service")
    run("systemctl", "is-active", "--quiet", "lee-boot-filter.service")
    rules = run("nft", "-nn", "list", "chain", "inet", "lee_sandbox", "output")
    check("policy drop" in rules and "host-proxy-only" not in rules and peer not in rules)
    check(run("systemctl", "show", "-p", "ActiveState", "--value", service) == "inactive")
    check(not config.exists() and not Path("/run/systemd/system/lee-tun.service").exists())
    check(not Path("/sys/class/net/lee-tun0").exists() and not Path("/run/lee-tun/config.json").exists())
    assert_closed()
    stage("boot-guard")

def assert_old_endpoint_blocked(proc):
    check("dev qa0" in run("ip", "-4", "route", "get", peer, "uid", str(uid)))
    check(run("ip", "netns", "exec", "peer", "ss", "-H", "-lnt", "sport = :%d" % proxy))
    stage("old-listener")
    # Count only this UID and endpoint before the production drop hook. No
    # test rule supplies a verdict, changes the route or opens an exception.
    run("nft", "add", "table", "inet", "qa_observe")
    try:
        run("nft", "add", "chain", "inet", "qa_observe", "out",
            "{ type filter hook output priority -5; }")
        run("nft", "add", "rule", "inet", "qa_observe", "out", "meta", "skuid", str(uid),
            "ip", "daddr", peer, "tcp", "dport", str(proxy), "tcp", "flags", "&", "syn", "==", "syn", "counter")
        def attempts():
            chain = run("nft", "-nn", "list", "chain", "inet", "qa_observe", "out")
            return int(re.search(r"counter packets (\d+) bytes", chain)[1])
        check(attempts() == 0)
        result = run("runuser", "-u", "workspace", "--", "/usr/bin/env", "-i",
                     sys.executable, "-I", "-S", "-c", """
import os, socket, sys
if os.getuid() != int(sys.argv[1]):
    raise RuntimeError()
try:
    with socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=3):
        raise RuntimeError()
except TimeoutError:
    print("blocked")
""", str(uid), peer, str(proxy))
        check(result == "blocked" and attempts() > 0 and proc.poll() is None)
        check(not (base / "leaked").exists())
    finally:
        run("nft", "delete", "table", "inet", "qa_observe")
    (base / "boot-block").unlink()
    stage("old-blocked")

def restore(proc):
    assert_old_endpoint_blocked(proc)
    script(spec["hostname"])
    script(spec["bootstrap"])
    new_config("fixture-reboot")
    (base / "guard").touch()
    (base / "tunnel").touch()
    script(spec["tunnel"])
    stage("new-config")
    run("systemctl", "start", service)
    heartbeat()
    assert_closed()
    assert_drop()
    stage("new-heartbeat")
    start_tunnel()
    workspace_probe(True)
    stage("new-tunnel")
    resolve_workspace("reboot")
    stage("new-dns")
    with tempfile.TemporaryDirectory(dir="/run", prefix="lee-keys-") as tmp:
        key, known, host = login_material(Path(tmp))
        client = verify_login(key, known, host)
        stage("new-login")
        stop_and_check(client, lambda: run("systemctl", "stop", service))
    check(not Path(tmp).exists())
    Path("/etc/ssh/lee-keys/workspace").unlink()
    assert_closed()
    assert_drop()
    check(proc.poll() is None and not Path("/sys/class/net/lee-tun0").exists())
    check(run("systemctl", "show", "-p", "ActiveState", "--value", service) == "inactive")
    check(run("systemctl", "show", "-p", "ActiveState", "--value", tunnel) == "inactive")
    stage("final-stop")

def main(reboot):
    check(os.uname().machine == "aarch64")
    check(os.geteuid() == 0 and set(os.listdir("/sys/class/net")) == {"lo"})
    if reboot:
        verify_second_boot()
    base.mkdir(mode=0o700, parents=True)
    if reboot:
        (base / "boot-block").touch()
    else:
        new_config("fixture")
    run("ip", "netns", "add", "peer")
    run("ip", "link", "add", "qa0", "type", "veth", "peer", "name", "qa1")
    run("ip", "link", "set", "qa1", "netns", "peer")
    run("ip", "addr", "add", "10.199.42.1/30", "dev", "qa0")
    run("ip", "link", "set", "qa0", "up")
    run("ip", "-n", "peer", "addr", "add", peer + "/30", "dev", "qa1")
    run("ip", "-n", "peer", "link", "set", "qa1", "up")
    check(not run("ip", "route", "show", "default"))
    proc = subprocess.Popen(["ip", "netns", "exec", "peer", sys.executable, "-I", "-S", __file__, "peer"])
    try:
        wait_for((base / "ready").exists)
        if reboot:
            restore(proc)
            return
        with socket.create_connection((peer, other), timeout=5) as c:
            expect_bytes(c, b"ok")
        stage("veth")
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", service)
        run("systemctl", "is-enabled", "--quiet", service)
        initial = heartbeat()
        stage("heartbeat")
        (base / "guard").touch()
        assert_drop()
        stage("firewall")
        check_reconciliation(initial)
        stage("reconciled")
        dns_failure(initial)
        stage("dns")
        prepare_workspace()
        stage("resources")
        check_mount_access()
        stage("mount-access")
        verify_tunnel()
        with tempfile.TemporaryDirectory(dir="/run", prefix="lee-keys-") as tmp:
            lifecycle(proc, initial, Path(tmp))
        check(not Path(tmp).exists())
        script(spec["boot_guard"])
        run("runuser", "-u", "workspace", "--", "sh", "-c",
            "cat /proc/sys/kernel/random/boot_id > /workspace/qa-marker")
        Path("/var/lib/lee-sandbox/qa-boot-id").write_bytes(Path("/proc/sys/kernel/random/boot_id").read_bytes())
        stage("closed")
    finally:
        proc.terminate()
        proc.wait(timeout=10)

if sys.argv[1:] == ["peer"]:
    serve()
else:
    check(sys.argv[1:] in ([], ["restore"]))
    main(bool(sys.argv[1:]))
'''


def seed_files(agent, unit, tunnel, token, scripts):
    require(re.fullmatch(r"[0-9a-f]{32}", token), "Invalid QA identifier")
    files = {"guestd": agent, "unit": unit, "sing-box": tunnel,
             "check.py": GUEST.encode(), "fixture.json": scripts}
    hashes = "\n".join(f"{digest(data)}  {name}" for name, data in files.items())
    # This once-per-instance cloud-init script is never re-executed on boot
    # two. A root-only one-shot verifier remounts and rechecks the same CD.
    # Never keep the login console open across getty's hangup at reboot.
    # Only the test harness uses this port, with no host input or network.
    common = """#!/bin/bash
set -eu
umask 077
report=/dev/virtio-ports/org.lee.qa
for i in {1..100}; do
  if [[ -c "$report" ]]; then break; fi
  sleep 0.2
done
[[ -c "$report" ]]
exec >"$report" 2>/dev/null
export LEE_QA='LEEARM_@TOKEN@_'
trap 'printf "%sfailed!\\n" "$LEE_QA"' ERR
mkdir -p /run/leeqa
dev=$(blkid -L CIDATA || blkid -L cidata)
mount -t iso9660 -o ro,nodev,nosuid,noexec "$dev" /run/leeqa
cd /run/leeqa
sha256sum --check --status - <<'CHECK'
@HASHES@
CHECK
"""
    script = common.replace("mkdir -p /run/leeqa", "printf '%scloud-init!\\n' \"$LEE_QA\"\nmkdir -p /run/leeqa") + """
install -D -m 0755 guestd /usr/local/libexec/lee-sandbox/guestd
install -m 0700 sing-box /usr/local/libexec/lee-sandbox/sing-box
install -m 0644 unit /etc/systemd/system/lee-sandbox-guestd.service
printf '%sverified!\\n' "$LEE_QA"
/usr/bin/python3 -I -S /run/leeqa/check.py
cat > /var/lib/lee-sandbox/qa-restore.sh <<'LEE_RESTORE'
""" + common + """
cmp guestd /usr/local/libexec/lee-sandbox/guestd
cmp sing-box /usr/local/libexec/lee-sandbox/sing-box
cmp unit /etc/systemd/system/lee-sandbox-guestd.service
/usr/bin/python3 -I -S /run/leeqa/check.py restore
printf '%scomplete!\\n' "$LEE_QA"
LEE_RESTORE
cat > /etc/systemd/system/lee-qa-restore.service <<'LEE_UNIT'
[Unit]
Description=Verify isolated guest on second boot
After=network-pre.target lee-sandbox-guestd.service serial-getty@ttyAMA0.service
[Service]
Type=simple
ExecStart=/bin/bash /var/lib/lee-sandbox/qa-restore.sh
[Install]
WantedBy=multi-user.target
LEE_UNIT
systemctl daemon-reload
systemctl enable --quiet lee-qa-restore.service
sync
printf '%srebooting!\\n' "$LEE_QA"
systemctl reboot --no-block
"""
    files["user-data"] = script.replace("@TOKEN@", token).replace("@HASHES@", hashes).encode()
    files["meta-data"] = b"instance-id: lee-arm-qa\nlocal-hostname: lee-arm-qa\n"
    files["network-config"] = b"version: 2\nethernets: {}\n"
    return files


def write_new(path, data):
    with path.open("xb") as out:
        out.write(data)


def tools():
    qemu = shutil.which("qemu-system-aarch64")
    require(qemu is not None, "Install Homebrew QEMU for the isolated arm64 QA step")
    binary = Path(qemu).resolve(strict=True)
    prefix = binary.parents[1]
    img = prefix / "bin/qemu-img"
    firmware = prefix / "share/qemu"
    code = firmware / "edk2-aarch64-code.fd"
    nvram = next((firmware / s for s in ("edk2-arm-vars.fd", "edk2-aarch64-vars.fd")
                  if (firmware / s).is_file()), None)
    require(img.is_file() and code.is_file() and nvram, "Missing QEMU tools or EDK2 ARM firmware")
    return binary, img, code, nvram


def prepare_firmware(work, code, nvram):
    # Never pass the static Homebrew pflash images as writable QEMU drives.
    for source, name in ((code, "code.fd"), (nvram, "vars.fd")):
        require(source.is_file() and source.stat().st_size == 64 << 20, "Unexpected ARM flash size")
        with source.open("rb") as src, (work / name).open("xb") as dst:
            shutil.copyfileobj(src, dst)
    (work / "code.fd").chmod(0o400)


def prepare_base(work):
    print("Downloading and verifying the pinned arm64 Ubuntu cloud image", flush=True)
    path = work / "base.img"
    with path.open("xb") as out:
        subprocess.run(["/usr/bin/curl", "-q", "--fail", "--silent", "--show-error",
                        "--proto", "=https", "--proto-redir", "=https", "--location",
                        "--retry", "2", "--connect-timeout", "20", "--max-time", "230",
                        "--max-filesize", str(2 << 30), IMAGE],
                       stdout=out, check=True, timeout=300)
    sha = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            sha.update(chunk)
    require(sha.hexdigest() == IMAGE_SHA, "Ubuntu arm64 image checksum mismatch")
    path.chmod(0o400)


def qemu_command(binary):
    # All mutable files are fixed, relative names under a newly-created directory.
    return [str(binary), "-machine", "virt", "-accel", "tcg", "-cpu", "max",
            "-m", "2048", "-smp", "2", "-nodefaults", "-no-user-config",
            "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-chardev", "file,id=report,path=progress.bin,append=on", "-device", "virtio-serial-pci",
            "-device", "virtserialport,chardev=report,name=org.lee.qa",
            "-nic", "none", "-device", "virtio-rng-pci",
            "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=code.fd",
            "-drive", "if=pflash,format=raw,unit=1,file=vars.fd",
            "-drive", "if=none,id=os,format=qcow2,file=guest.qcow2",
            "-device", "virtio-blk-pci,drive=os,bootindex=1",
            "-drive", "if=none,id=seed,format=raw,readonly=on,file=seed.iso",
            "-device", "virtio-blk-pci,drive=seed"]


class Progress:
    """Consume only ordered per-boot markers. Never echo raw guest console data."""
    def __init__(self, token):
        self.pattern = re.compile(rb"LEEARM_" + token.encode() + rb"_([a-z-]{1,32})!")
        self.pending = b""
        self.index = 0

    def feed(self, chunk):
        self.pending += chunk
        while match := self.pattern.search(self.pending):
            stage = match.group(1).decode("ascii")
            require(stage == STAGES[self.index], "Guest check failed before " + STAGES[self.index])
            print("Linux arm64 TCG · " + stage, flush=True)
            self.index += 1
            if self.index == len(STAGES):
                return True
            self.pending = self.pending[match.end():]
        self.pending = self.pending[-96:]
        return False


class BootMarkers:
    # Report only these fixed names. Never print guest console data.
    def __init__(self):
        self.pending = b""
        self.seen = set()

    def feed(self, chunk):
        self.pending += chunk
        for marker in (b"UEFI firmware", b"Linux version ", b"Ubuntu 24.04",
                       b"cloud-init", b"Cloud-init", b"Kernel panic", b"No bootable"):
            if marker not in self.seen and marker in self.pending:
                self.seen.add(marker)
                print("Guest boot marker: " + marker.decode("ascii").strip(), flush=True)
        self.pending = self.pending[-32:]


def boot(work, binary, token, timeout):
    reader = Progress(token)
    end = time.monotonic() + timeout
    # Avoid inheriting credentials, host SSH agents or QEMU configuration.
    env = {"HOME": str(work), "TMPDIR": str(work), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
    print("Booting private arm64 TCG guest without a network adapter", flush=True)
    # On POSIX, EOF from /dev/null closes a stdio chardev. A virtserialport
    # connected to it can then hang on open in cloud-init. Use a write-only
    # file backend for test results, never the console or a network socket.
    write_new(work / "progress.bin", b"")
    markers = BootMarkers()
    with (work / "progress.bin").open("rb", buffering=0) as report, subprocess.Popen(
            qemu_command(binary), cwd=work, env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while time.monotonic() < end:
                    data = report.read(65536)
                    require(report.tell() <= 65536, "Unexpected guest progress size")
                    if data and reader.feed(data):
                        return
                    if selector.select(0.5):
                        chunk = os.read(proc.stdout.fileno(), 65536)
                        require(chunk, "QEMU exited before " + STAGES[reader.index])
                        markers.feed(chunk)
            raise TimeoutError("QEMU timed out before " + STAGES[reader.index])
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--timeout", type=int, default=1200)
    args = parser.parse_args()
    require(platform.system() == "Darwin" and platform.machine() in ("arm64", "x86_64") and os.getuid() != 0,
            "Requires a non-root macOS runner")
    require(60 <= args.timeout <= 1200, "Invalid boot timeout")
    commit, version = os.getenv("GITHUB_SHA", ""), os.getenv("LEE_VERSION", "")
    require(re.fullmatch(r"[a-f0-9]{40}", commit) and version, "Missing build identification")
    agent, unit, tunnel = payload(args.archive, commit, version)
    binary, img, code, nvram = tools()
    token = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="lee-arm-qa-") as tmp:
        work = Path(tmp).resolve()
        require(shutil.disk_usage(work).free >= 5 << 30, "Need at least 5 GiB temporary space")
        scripts = fixture(work)
        prepare_firmware(work, code, nvram)
        prepare_base(work)
        info = json.loads(subprocess.check_output(
            [img, "info", "--output=json", "-f", "qcow2", "base.img"], cwd=work, timeout=30))
        require(info["format"] == "qcow2" and 0 < info["virtual-size"] <= 8 << 30
                and "backing-filename" not in info, "Unexpected Ubuntu disk layout")
        subprocess.run([img, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "base.img",
                        "guest.qcow2", "8G"], cwd=work, check=True, timeout=30)
        seed = work / "seed"
        seed.mkdir()
        for name, data in seed_files(agent, unit, tunnel, token, scripts).items():
            write_new(seed / name, data)
        subprocess.run(["/usr/bin/hdiutil", "makehybrid", "-quiet", "-iso", "-joliet",
                        "-default-volume-name", "CIDATA", "-o", "seed.iso", "seed"],
                       check=True, timeout=60, cwd=work)
        boot(work, binary, token, args.timeout)
    print("PASS: packaged Linux arm64 guestd and tunnel under QEMU TCG only. VZ was not tested.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        sys.exit(str(exc) if type(exc) in (TimeoutError, ValueError) else
                 "Arm guest QA failed: " + type(exc).__name__)
