import contextlib
import io
import json
import os
from pathlib import Path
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


def bundle(agent=ELF, unit=UNIT, corrupt=False):
    content = {qa.AGENT: agent, qa.UNIT: unit}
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
    def test_packaged_payload(self):
        self.assertEqual(qa.payload(bundle(), COMMIT, VERSION), (ELF, UNIT))
        for bad in (bundle(agent=ELF[:18] + b">\0"), bundle(unit=b"wrong"), bundle(corrupt=True)):
            with self.assertRaises(ValueError):
                qa.payload(bad, COMMIT, VERSION)
        with self.assertRaises(ValueError):
            qa.payload(bundle(), "0" * 40, VERSION)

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
                           ("-monitor", "none"), ("-serial", "stdio")):
            self.assertEqual(cmd[cmd.index(key) + 1], value)
        line = " ".join(cmd)
        for forbidden in ("hostfwd", "guestfwd", "-netdev", "-virtfs", "-fsdev",
                          "-chardev", "-enable-kvm", "hvf", "/dev/"):
            self.assertNotIn(forbidden, line)
        drives = [cmd[i+1] for i, s in enumerate(cmd) if s == "-drive"]
        self.assertEqual(len(drives), 4)
        for drive in drives:
            filename = drive.split("file=")[1]
            self.assertIn(filename, ("code.fd", "vars.fd", "guest.qcow2", "seed.iso"))
            if filename in ("code.fd", "seed.iso"):
                self.assertIn("readonly=on", drive)

    def test_cloud_init(self):
        files = qa.seed_files(ELF, UNIT, TOKEN)
        script = files["user-data"].decode()
        for name in ("guestd", "unit", "check.py"):
            self.assertIn(qa.digest(files[name]) + "  " + name, script)
        self.assertLess(script.index("sha256sum"), script.index("install -D"))
        self.assertIn("ro,nodev,nosuid,noexec", script)
        compile(files["check.py"], "check.py", "exec")
        if os.name == "posix":
            subprocess.run(["/bin/bash", "-n"], input=files["user-data"], check=True)
        with self.assertRaises(ValueError):
            qa.seed_files(ELF, UNIT, "'bad")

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
