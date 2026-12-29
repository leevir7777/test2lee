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
STAGES = ("cloud-init", "verified", "veth", "heartbeat", "firewall", "dns",
          "disconnected", "stopped", "restarted", "complete")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def payload(archive, commit, version):
    """Read only the four named entries, never extract untrusted paths."""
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
        agent, unit = member(AGENT, 32 << 20), member(UNIT, 32768)
        for key, data in ((AGENT, agent), (UNIT, unit)):
            rows = [r for r in manifest["files"] if r["path"] == key]
            require(len(rows) == 1 and rows[0]["sha256"] == digest(data)
                    and rows[0]["size"] == len(data), "Packaged service checksum mismatch")
    require(agent[:7] == b"\x7fELF\x02\x01\x01" and agent[18:20] == b"\xb7\x00",
            "Expected a Linux AArch64 ELF")
    require(unit == (ROOT / "scripts/sbx-guestd.service").read_bytes(), "Unexpected systemd unit")
    return agent, unit


# Executed only inside the disposable Ubuntu guest. QEMU presents no network
# adapter. Two actual listeners are in a separate netns, across a veth pair;
# neither the management host nor the public Internet can answer these tests.
GUEST = r'''import json, os, re, secrets, select, socket, subprocess, sys, time
from pathlib import Path

peer = "10.199.42.2"
proxy, other = 18080, 18081
base = Path("/run/lee-sandbox/guest-runtime")
config = base / "config.json"
state = Path("/var/lib/lee-sandbox/guest-runtime/state.json")
service = "lee-sandbox-guestd.service"

def check(ok):
    if not ok:
        raise RuntimeError("guest verification failed")

def stage(name):
    print(os.environ["LEE_QA"] + name + "!", flush=True)

def run(*args):
    return subprocess.check_output(args, timeout=90, text=True).strip()

def serve():
    endpoints = {}
    for port in (proxy, other):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((peer, port))
        s.listen(8)
        endpoints[port] = s
    (base / "ready").touch()
    while True:
        if proxy in endpoints and (base / "disconnect").exists():
            endpoints.pop(proxy).close()
            (base / "offline").touch()
        for s in select.select(list(endpoints.values()), [], [], 0.2)[0]:
            c, _ = s.accept()
            with c:
                c.settimeout(5)
                if s is endpoints[other]:
                    if (base / "guard").exists():
                        (base / "leaked").touch()
                    c.sendall(b"ok")
                elif c.recv(3, socket.MSG_WAITALL) == b"\x05\x01\x02":
                    # Reject the method before any credentials are transmitted.
                    (base / "socks").touch()
                    c.sendall(b"\x05\xff")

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

def dns_failure(s):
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

def main():
    check(os.uname().machine == "aarch64")
    base.mkdir(mode=0o700, parents=True)
    config.write_text(json.dumps(dict(schema_version=1, sandbox_id="arm-qa",
        workspace_user="workspace", heartbeat_interval_ms=2000, proxy_host=peer,
        proxy_port=proxy, vm_username="fixture", vm_password=secrets.token_hex(16),
        dns_resolvers=[peer+":5300"])))
    config.chmod(0o600)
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
        with socket.create_connection((peer, other), timeout=5) as c:
            check(c.recv(2, socket.MSG_WAITALL) == b"ok")
        stage("veth")
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", service)
        run("systemctl", "is-enabled", "--quiet", service)
        initial = heartbeat()
        stage("heartbeat")
        (base / "guard").touch()
        assert_drop()
        stage("firewall")
        dns_failure(initial)
        stage("dns")
        (base / "disconnect").touch()
        wait_for((base / "offline").exists)
        try:
            with socket.create_connection((peer, proxy), timeout=5):
                raise RuntimeError("proxy still running")
        except ConnectionRefusedError:
            pass
        assert_drop()
        heartbeat()
        stage("disconnected")
        run("systemctl", "stop", service)
        check(run("systemctl", "show", "-p", "ActiveState", "--value", service) == "inactive")
        assert_drop()
        stage("stopped")
        run("systemctl", "start", service)
        check(heartbeat()["pid"] != initial["pid"])
        assert_drop()
        check(proc.poll() is None)
        stage("restarted")
    finally:
        proc.terminate()
        proc.wait(timeout=10)

if len(sys.argv) > 1:
    serve()
else:
    main()
'''


def seed_files(agent, unit, token):
    require(re.fullmatch(r"[0-9a-f]{32}", token), "Invalid QA identifier")
    files = {"guestd": agent, "unit": unit, "check.py": GUEST.encode()}
    hashes = "\n".join(f"{digest(data)}  {name}" for name, data in files.items())
    script = """#!/bin/bash
set -eu
umask 077
exec >/dev/ttyAMA0 2>/dev/null
export LEE_QA='LEEARM_@TOKEN@_'
trap 'printf "%sfailed!\\n" "$LEE_QA"' ERR
printf '%scloud-init!\\n' "$LEE_QA"
mkdir -p /run/leeqa
dev=$(blkid -L CIDATA || blkid -L cidata)
mount -t iso9660 -o ro,nodev,nosuid,noexec "$dev" /run/leeqa
cd /run/leeqa
sha256sum --check --status - <<'CHECK'
@HASHES@
CHECK
install -D -m 0755 guestd /usr/local/libexec/lee-sandbox/guestd
install -m 0644 unit /etc/systemd/system/lee-sandbox-guestd.service
printf '%sverified!\\n' "$LEE_QA"
/usr/bin/python3 -I -S /run/leeqa/check.py
printf '%scomplete!\\n' "$LEE_QA"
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
            "-nic", "none", "-no-reboot", "-device", "virtio-rng-pci",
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


def boot(work, binary, token, timeout):
    reader = Progress(token)
    end = time.monotonic() + timeout
    # Avoid inheriting credentials, host SSH agents or QEMU configuration.
    env = {"HOME": str(work), "TMPDIR": str(work), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
    print("Booting private arm64 TCG guest without a network adapter", flush=True)
    with subprocess.Popen(qemu_command(binary), cwd=work, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while time.monotonic() < end:
                    if not selector.select(1):
                        continue
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    require(chunk, "QEMU exited before " + STAGES[reader.index])
                    if reader.feed(chunk):
                        return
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
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    require(platform.system() == "Darwin" and platform.machine() == "arm64" and os.getuid() != 0,
            "Requires a non-root Apple Silicon runner")
    require(60 <= args.timeout <= 1200, "Invalid boot timeout")
    commit, version = os.getenv("GITHUB_SHA", ""), os.getenv("LEE_VERSION", "")
    require(re.fullmatch(r"[a-f0-9]{40}", commit) and version, "Missing build identification")
    agent, unit = payload(args.archive, commit, version)
    binary, img, code, nvram = tools()
    token = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="lee-arm-qa-") as tmp:
        work = Path(tmp).resolve()
        require(shutil.disk_usage(work).free >= 5 << 30, "Need at least 5 GiB temporary space")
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
        for name, data in seed_files(agent, unit, token).items():
            write_new(seed / name, data)
        subprocess.run(["/usr/bin/hdiutil", "makehybrid", "-quiet", "-iso", "-joliet",
                        "-default-volume-name", "CIDATA", "-o", "seed.iso", "seed"],
                       check=True, timeout=60, cwd=work)
        boot(work, binary, token, args.timeout)
    print("PASS: packaged Linux arm64 guestd under QEMU TCG only. VZ was not tested.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        sys.exit(str(exc) if type(exc) in (TimeoutError, ValueError) else
                 "Arm guest QA failed: " + type(exc).__name__)
