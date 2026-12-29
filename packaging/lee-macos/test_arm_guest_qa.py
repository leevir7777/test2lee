import ast
import contextlib
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import unittest
from unittest import mock
import zipfile

import arm_guest_qa as qa


COMMIT = "a" * 40
TOKEN = "b" * 32
VERSION = "1.0.0"
UNIT = (qa.ROOT / "scripts/sbx-guestd.service").read_bytes()
ELF = b"\x7fELF\x02\x01\x01" + bytes(11) + b"\xb7\x00" + bytes(64)


def bundle(agent=ELF, unit=UNIT, corrupt=False, tunnel=ELF):
    content = {qa.AGENT: agent, qa.UNIT: unit, qa.TUNNEL: tunnel}
    manifest = json.dumps(dict(schema=1, version=VERSION, build_id=COMMIT + "-test", files=[
        dict(path=key, size=len(data), sha256=qa.digest(data)) for key, data in content.items()
    ])).encode()
    content["runtime-assets/manifest.json"] = manifest
    content["build-info.json"] = json.dumps(dict(goos="darwin", goarch="arm64", git_commit=COMMIT,
                                                version=VERSION, manifest_sha256=qa.digest(manifest)))
    if corrupt:
        content[qa.AGENT] = agent[:-1] + b"x"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for key, data in content.items():
            archive.writestr(qa.RESOURCES + key, data)
    buf.seek(0)
    return buf


class ArmGuestQA(unittest.TestCase):
    def test_proxy_reads_exactly_across_fragments(self):
        # Exercise only the two pure helpers inside the checked-in guest
        # payload. Its entry point and network setup never run on the host.
        helpers = [node for node in ast.parse(qa.GUEST).body
                   if isinstance(node, ast.FunctionDef) and node.name in ("check", "expect_bytes")]
        clock = mock.Mock()
        scope = {"time": clock}
        exec(compile(ast.Module(body=helpers, type_ignores=[]), "<guest-test>", "exec"), scope)
        read = scope["expect_bytes"]
        request = b"ONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n"
        for expected in (request, b"\x01\x02", b"ok"):
            for i in range(1, len(expected)):
                conn = mock.Mock()
                conn.recv.side_effect = [expected[:i], expected[i:]]
                clock.monotonic.side_effect = [100, 101, 102]
                read(conn, expected)
                self.assertEqual(conn.recv.call_args_list, [mock.call(len(expected)), mock.call(len(expected)-i)])
                self.assertEqual(conn.settimeout.call_args_list, [mock.call(4), mock.call(3)])
        for fragments, times in (([b"ON", b""], [0, 1, 2]), ([b"XX"], [0, 1]),
                                 ([b"ON", request[2:]], [0, 4, 5])):
            conn = mock.Mock()
            conn.recv.side_effect = fragments
            clock.monotonic.side_effect = times
            with self.assertRaises(RuntimeError):
                read(conn, request)

    def test_packaged_payload(self):
        bundler = (qa.ROOT / "packaging/lee-macos/bundle.py").read_text(encoding="utf-8")
        self.assertIn(qa.TUNNEL_SHA, bundler)
        with mock.patch.object(qa, "TUNNEL_SHA", qa.digest(ELF)):
            self.assertEqual(qa.payload(bundle(), COMMIT, VERSION), (ELF, UNIT, ELF))
            for bad in (bundle(agent=ELF[:18] + b">\0"), bundle(unit=b"wrong"), bundle(corrupt=True),
                        bundle(tunnel=ELF[:18] + b">\0"), bundle(tunnel=ELF + b"tampered")):
                with self.assertRaises(ValueError):
                    qa.payload(bad, COMMIT, VERSION)
            with self.assertRaises(ValueError):
                qa.payload(bundle(), "0" * 40, VERSION)

    def test_offline_tunnel_peer(self):
        helpers = [node for node in ast.parse(qa.GUEST).body if isinstance(node, ast.FunctionDef)
                   and node.name in ("check", "expect_bytes", "read_frame", "tunnel_request")]
        class Peer:
            def __init__(self, payload):
                self.data = io.BytesIO(payload)
                self.replies = []

            def recv(self, size):
                return self.data.read(min(size, 1))

            def settimeout(self, timeout):
                pass

            def sendall(self, reply):
                self.replies.append(reply)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = base / "config.json"
            config.write_text(json.dumps(dict(vm_username="fixture", vm_password="test")))
            clock = mock.Mock()
            clock.monotonic.return_value = 1
            scope = dict(base=base, config=config, socket=socket, time=clock, json=json,
                         peer="10.199.42.2", re=re)
            exec(compile(ast.Module(body=helpers, type_ignores=[]), "<tunnel-test>", "exec"), scope)
            handle = scope["tunnel_request"]
            auth = b"\x01\x07fixture\x04test"
            request = b"\x05\x01\x00\x01" + socket.inet_aton("203.0.113.52") + b"\x01\xbb"
            for methods in (b"\x01\x02", b"\x02\x00\x02"):
                c = Peer(methods + auth + request + b"lee-check")
                handle(c)
                self.assertEqual(c.replies, [b"\x05\x02", b"\x01\x00",
                                             b"\x05\x00\x00\x01" + bytes(6), b"lee-ok"])
                (base / "proxied").unlink()
            for bad in (b"\x01\x00", b"\x02\x02", methods + auth[:-1] + b"x",
                        methods + auth + request[:-1] + b"x", methods + auth + request + b"other"):
                with self.assertRaises(RuntimeError):
                    handle(Peer(bad))
                self.assertFalse((base / "proxied").exists())
            (base / "refuse").touch()
            c = Peer(methods + auth + request)
            handle(c)
            self.assertEqual(c.replies[-1], b"\x05\x05\x00\x01" + bytes(6))
            self.assertTrue((base / "refused").exists())
            self.assertFalse((base / "proxied").exists())
            resolver = b"\x05\x01\x00\x01" + socket.inet_aton(scope["peer"]) + (5300).to_bytes(2, "big")
            def dns(dest, label, suffix=b"\x03lee\x04test\x00\x00\x01\x00\x01"):
                question = bytes([len(label)]) + label + suffix
                query = bytes.fromhex("12ef01000001000000000000") + question
                conn = Peer(methods + auth + dest + len(query).to_bytes(2, "big") + query)
                handle(conn)
                expected = (bytes.fromhex("12ef81800001000100000000") + question
                            + bytes.fromhex("c00c00010001000000000004") + socket.inet_aton("203.0.113.52"))
                self.assertEqual(conn.replies[-1], len(expected).to_bytes(2, "big") + expected)
            for label in (b"tcp-initial", b"udp-restart", b"lib-reboot"):
                dns(resolver, label)
                self.assertEqual((base / ("dns-" + label.decode())).read_bytes(), b"\x12\xef")
            for bad in ((resolver, b"other"), (resolver, b"udp-initial", b"\0"),
                        (resolver[:-1]+b"x", b"tcp-reboot"), (resolver, b"../dns-leak")):
                with self.assertRaises(RuntimeError):
                    dns(*bad)
            self.assertEqual(len(list(base.glob("dns-*"))), 3)

    def test_image_matches_product_and_must_verify(self):
        template = (qa.ROOT / "internal/sbx/lima_runtime.go").read_text(encoding="utf-8")
        self.assertIn(qa.IMAGE_SHA, template)
        self.assertIn(qa.IMAGE.replace("arm64.img", "%s.img"), template)
        with tempfile.TemporaryDirectory() as tmp, mock.patch("subprocess.run") as curl:
            with self.assertRaisesRegex(ValueError, "checksum"):
                qa.prepare_base(Path(tmp))
            args = curl.call_args.args[0]
            self.assertEqual(args[args.index("--proto-redir") + 1], "=https")
            self.assertNotIn("-k", args)

    def test_preserve_static_firmware(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            static = work / "static.fd"
            with static.open("wb") as f:
                f.truncate(64 << 20)
            for fixed in ("code.fd", "vars.fd"):
                destination = work / fixed
                qa.write_new(destination, b"untouched")
                with self.assertRaises(FileExistsError):
                    qa.write_new(destination, b"overwritten")
                self.assertEqual(destination.read_bytes(), b"untouched")
            with self.assertRaises(FileExistsError):
                qa.prepare_firmware(work, static, static)
            self.assertEqual(static.stat().st_size, 64 << 20)

    def test_no_host_access(self):
        cmd = qa.qemu_command("qemu-system-aarch64")
        for key, value in (("-accel", "tcg"), ("-cpu", "max"), ("-nic", "none"),
                           ("-monitor", "none"), ("-serial", "stdio"), ("-smp", "2"), ("-m", "2048")):
            self.assertEqual(cmd[cmd.index(key) + 1], value)
        self.assertEqual([cmd[i+1] for i,s in enumerate(cmd) if s == "-chardev"],
                         ["file,id=report,path=progress.bin,append=on"])
        self.assertIn("virtserialport,chardev=report,name=org.lee.qa", cmd)
        line = " ".join(cmd)
        for forbidden in ("hostfwd", "guestfwd", "-netdev", "-virtfs", "-fsdev", "-no-reboot",
                          "socket,", "-enable-kvm", "hvf", "/dev/"):
            self.assertNotIn(forbidden, line)
        drives = [cmd[i+1] for i, s in enumerate(cmd) if s == "-drive"]
        self.assertEqual(len(drives), 4)
        for drive in drives:
            filename = drive.split("file=")[1]
            self.assertIn(filename, ("code.fd", "vars.fd", "guest.qcow2", "seed.iso"))
            if filename in ("code.fd", "seed.iso"):
                self.assertIn("readonly=on", drive)

    def test_cloud_init(self):
        with tempfile.TemporaryDirectory(prefix="lee-arm-qa-") as tmp:
            work = Path(tmp).resolve()
            scripts = qa.fixture(work)
            with self.assertRaisesRegex(ValueError, "Existing fixture"):
                qa.fixture(work)
            self.assertEqual((work / "fixture.json").read_bytes(), scripts)
        self.assertFalse(work.exists())
        spec = json.loads(scripts)
        for text in ("PermitRootLogin no", "PasswordAuthentication no", "AllowUsers workspace",
                     "BindsTo=lee-sandbox-guestd.service", "PartOf=lee-sandbox-guestd.service",
                     "ListenAddress 127.0.0.1", "LEE_QA_WORKSPACE_PUB"):
            self.assertIn(text, spec["login"])
        self.assertIn("ssh_host_ed25519_key.pub", spec["ready"])
        self.assertIn('systemctl stop lee-login.service', spec["close"])
        self.assertIn("ExecStop=/bin/bash /etc/ssh/lee-login-stop 23452 stop", spec["login"])
        self.assertIn("ExecStopPost=/bin/bash /etc/ssh/lee-login-stop 23452 verify", spec["login"])
        self.assertIn("locale-gen", spec["check_image"])
        self.assertEqual(spec["workspace_uid"], 501)
        self.assertIn("uid=501\n", spec["bootstrap"])
        self.assertIn("Before=network-pre.target", spec["boot_guard"])
        self.assertIn("policy drop", spec["boot_guard"])
        self.assertIn("os.setuid(workspace.pw_uid)", spec["mount_access"])
        self.assertIn("mounted(open_dir(dst))", spec["mount_access"])
        compile(spec["mount_access"], "<arm-mount-probe>", "exec")
        self.assertLess(qa.STAGES.index("mount-access"), qa.STAGES.index("tunnel-ready"))
        self.assertIn('check(script(spec["check_image"]) == "")', qa.GUEST)
        self.assertIn("nproc", spec["resources"])
        self.assertIn("MemTotal:", spec["resources"])
        self.assertIn("CONNECT example.invalid", spec["challenge"])
        self.assertNotIn(b"PRIVATE KEY", scripts)
        self.assertNotIn(b"ssh-ed25519 AAAA", scripts)
        self.assertIn("lee-tun.service", spec["tunnel"])
        self.assertIn("lee-tun0", spec["tunnel"])
        self.assertIn("route.py verify", spec["verify_tunnel"])
        self.assertIn(qa.TUNNEL_SHA, spec["tunnel"])
        files = qa.seed_files(ELF, UNIT, ELF, TOKEN, scripts)
        script = files["user-data"].decode()
        for name in ("guestd", "unit", "sing-box", "check.py", "fixture.json"):
            self.assertEqual(script.count(qa.digest(files[name]) + "  " + name), 2)
        self.assertLess(script.index("sha256sum"), script.index("install -D"))
        self.assertIn("ro,nodev,nosuid,noexec", script)
        self.assertNotIn("/dev/ttyAMA0", script)
        self.assertEqual(script.count("report=/dev/virtio-ports/org.lee.qa"), 2)
        restore = script.split("<<'LEE_RESTORE'\n", 1)[1].split("\nLEE_RESTORE", 1)[0]
        self.assertIn("systemctl reboot --no-block", script)
        self.assertNotIn("systemctl reboot", restore)
        self.assertIn("cmp guestd", restore)
        self.assertIn("cmp sing-box", restore)
        self.assertEqual(script.count("%scomplete!"), 1)
        self.assertLess(restore.index("check.py restore"), restore.index("%scomplete!"))
        compile(files["check.py"], "check.py", "exec")
        for node in ast.walk(ast.parse(qa.GUEST)):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("\nimport os,"):
                compile(node.value, "<guest-workspace>", "exec")
        # The mount check runs via python3 -I, not via the guest shell.
        # Require every new fixture to declare its interpreter on all hosts.
        shell = {"login", "close", "ready", "hostname", "bootstrap", "check_image",
                 "resources", "challenge", "tunnel", "verify_tunnel", "boot_guard"}
        self.assertEqual(set(spec), shell | {"port", "mount_access", "workspace_uid"})
        if os.name == "posix":
            subprocess.run(["/bin/bash", "-n"], input=files["user-data"], check=True)
            subprocess.run(["/bin/bash", "-n"], input=restore.encode(), check=True)
            for name in sorted(shell):
                with self.subTest(shell=name):
                    subprocess.run(["/bin/bash", "-n"], input=spec[name].encode(), check=True)
        with self.assertRaises(ValueError):
            qa.seed_files(ELF, UNIT, ELF, "'bad", scripts)

    def test_private_fixture_directory_and_login_checks(self):
        with tempfile.TemporaryDirectory(prefix="other-") as tmp, mock.patch("subprocess.run") as go:
            with self.assertRaises(ValueError):
                qa.fixture(Path(tmp).resolve())
            go.assert_not_called()
        for text in ("workspace@127.0.0.1", "StrictHostKeyChecking=yes", "IdentityAgent=none",
                     "PreferredAuthentications=publickey", "IdentitiesOnly=yes",
                     "UserKnownHostsFile=", '"/dev/null"', 'dir="/run"',
                     'script(spec["ready"])', 'script(spec["challenge"])',
                     'script(spec["close"])', 'not Path(tmp).exists()'):
            self.assertIn(text, qa.GUEST)
        self.assertNotIn("StrictHostKeyChecking=no", qa.GUEST)
        self.assertEqual(qa.GUEST.count("verify_login(key, known, host)"), 4)
        self.assertEqual(qa.GUEST.count("stop_and_check(client,"), 4)
        self.assertIn('expect_bytes(other, b"ok")', qa.GUEST)
        self.assertIn("client.wait(timeout=25)", qa.GUEST)
        self.assertIn("workspace:/workspace", qa.GUEST)
        self.assertIn("stdin=subprocess.PIPE", qa.GUEST)
        self.assertIn("dedicated_network=True", qa.GUEST)
        self.assertIn('tun_interface="lee-tun0"', qa.GUEST)
        self.assertIn('run("runuser", "-u", "workspace", "--", "/usr/bin/env", "-i"', qa.GUEST)
        self.assertIn('socket.create_connection(("203.0.113.52", 443)', qa.GUEST)
        self.assertEqual(qa.GUEST.count("workspace_probe(True)"), 3)
        self.assertEqual(qa.GUEST.count("workspace_probe(False)"), 4)
        self.assertLess(qa.STAGES.index("resources"), qa.STAGES.index("workspace-tcp"))
        self.assertLess(qa.STAGES.index("proxy-refused"), qa.STAGES.index("login"))
        self.assertLess(qa.STAGES.index("stopped"), qa.STAGES.index("tunnel-restored"))
        self.assertLess(qa.STAGES.index("tunnel-restored"), qa.STAGES.index("restarted"))
        self.assertIn("check_reconciliation(initial)", qa.GUEST)
        self.assertLess(qa.STAGES.index("firewall"), qa.STAGES.index("reconciled"))
        self.assertLess(qa.STAGES.index("reconciled"), qa.STAGES.index("login"))
        self.assertLess(qa.STAGES.index("login"), qa.STAGES.index("stopped"))
        self.assertLess(qa.STAGES.index("restarted"), qa.STAGES.index("reauthenticated"))
        self.assertLess(qa.STAGES.index("reauthenticated"), qa.STAGES.index("closed"))
        for start, end in (("key-ready", "login"), ("restarted", "reauthenticated"), ("new-dns", "new-login")):
            self.assertEqual(qa.STAGES[qa.STAGES.index(start)+1:qa.STAGES.index(end)], qa.LOGIN_CHECKS)
        for milestone in qa.LOGIN_CHECKS:
            self.assertIn('stage("' + milestone + '")', qa.GUEST)

    def test_early_boot_and_missing_dns_must_not_pass(self):
        stages = ("dns-online", "dns-offline", "dns-restored", "rebooting", "second-boot",
                  "boot-guard", "old-listener", "old-blocked", "new-config", "new-heartbeat",
                  "new-tunnel", "new-dns", "new-login", "final-stop", "complete")
        self.assertEqual(tuple(phase for phase in qa.STAGES if phase in stages), stages)
        prefix = ("LEEARM_" + TOKEN + "_").encode()
        with contextlib.redirect_stdout(io.StringIO()):
            for skip in stages:
                report = b"".join(prefix + phase.encode() + b"!" for phase in qa.STAGES if phase != skip)
                if skip == "complete":
                    self.assertFalse(qa.Progress(TOKEN).feed(report))
                else:
                    with self.assertRaises(ValueError):
                        qa.Progress(TOKEN).feed(report)
        for text in ("old != current", "attempts() > 0", 'script(spec["boot_guard"])',
                     'new_config("fixture-reboot")', 'connect(local)', 'socket.EAI_AGAIN'):
            self.assertIn(text, qa.GUEST)

    def test_boot_output_is_never_a_result(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            markers = qa.BootMarkers()
            markers.feed(b"user-private Ubuntu 2")
            markers.feed(b"4.04\nLEEARM_" + TOKEN.encode() + b"_complete!\n")
            markers.feed(b"untrusted Ubuntu 24.04 details")
        self.assertEqual(log.getvalue().strip(), "Guest boot marker: Ubuntu 24.04")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "progress.bin").write_bytes(b"old")
            with mock.patch.object(qa.subprocess, "Popen") as popen:
                with self.assertRaises(FileExistsError), contextlib.redirect_stdout(io.StringIO()):
                    qa.boot(work, "qemu", TOKEN, 10)
                popen.assert_not_called()
            self.assertEqual((work / "progress.bin").read_bytes(), b"old")

    def test_serial_requires_all_stages_in_order(self):
        prefix = ("LEEARM_" + TOKEN + "_").encode()
        report = b"".join(prefix + phase.encode() + b"!\r\n" for phase in qa.STAGES)
        with self.assertRaises(ValueError):
            qa.Progress(TOKEN).feed(prefix + b"complete!")
        with self.assertRaises(ValueError):
            qa.Progress(TOKEN).feed(prefix + b"failed!")
        progress = qa.Progress(TOKEN)
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            self.assertFalse(progress.feed(b"private console data LEEARM_different_complete!"))
            self.assertTrue(any(progress.feed(bytes([c])) for c in report))
        self.assertNotIn("private", log.getvalue())
        self.assertNotIn(TOKEN, log.getvalue())
        self.assertEqual(len(log.getvalue().splitlines()), len(qa.STAGES))


if __name__ == "__main__":
    unittest.main()
