"""Offline packaging checks. Run with python3 -B packaging/lee-macos/test_bundle.py."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

import bundle
from smoke import verify_resources
from verify_install import build_image, validate_layout


class PackagingTest(unittest.TestCase):
    guest_elf = (b"\x7fELF\x02\x01\x01" + bytes(9) +
                 b"\x02\x00\xb7\x00\x01\x00\x00\x00" + bytes(40))
    guest_license = b"test license"

    def test_guest_binary_pins_and_architecture(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = Path(tmp) / bundle.SING_GUEST
            for data in (self.guest_elf[:20], b"\xcf\xfa\xed\xfe" + bytes(60),
                         self.guest_elf[:18] + b"\x3e\x00" + self.guest_elf[20:]):
                core.write_bytes(data)
                with mock.patch.object(bundle, "SING_GUEST_SHA", bundle.sha(core)):
                    with self.assertRaisesRegex(ValueError, "AArch64"):
                        bundle.verify_guest_sing_box(core)
            core.write_bytes(self.guest_elf)
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                bundle.verify_guest_sing_box(core)

    def test_retry_only_busy_image_creation(self):
        with tempfile.TemporaryDirectory(prefix=".lee-macos.") as tmp:
            root = Path(tmp).resolve()
            image = root / "fixture.dmg"
            calls = []

            def invoke(cmd, **opts):
                calls.append(cmd[1])
                file = Path(cmd[-1])
                if len(calls) == 1:
                    file.write_bytes(b"interrupted")
                    return subprocess.CompletedProcess(cmd, 1, stdout=b"create failed - Resource busy")
                if cmd[1] == "create":
                    self.assertFalse(file.exists())
                    file.write_bytes(b"replacement")
                else:
                    self.assertEqual(file.read_bytes(), b"replacement")
                    self.assertTrue(opts["check"])
                return subprocess.CompletedProcess(cmd, 0, stdout=b"")

            with mock.patch("verify_install.validate_layout"), mock.patch("time.sleep"), \
                    mock.patch("subprocess.run", side_effect=invoke), mock.patch("builtins.print"):
                build_image(image)
                self.assertEqual(calls, ["create", "create", "verify"])
                self.assertEqual(image.read_bytes(), b"replacement")
                with self.assertRaisesRegex(RuntimeError, "new staged DMG"):
                    build_image(image)

    def test_invalid_image_never_promoted(self):
        for output, expected in [(b"Permission denied", 1), (b"Resource busy", 3), (b"", 2)]:
            with self.subTest(output=output), tempfile.TemporaryDirectory(prefix=".lee-macos.") as tmp:
                image = Path(tmp).resolve() / "fixture.dmg"

                def invoke(cmd, **opts):
                    if output:
                        return subprocess.CompletedProcess(cmd, 1, stdout=output)
                    if cmd[1] == "verify":
                        raise subprocess.CalledProcessError(1, cmd)
                    Path(cmd[-1]).write_bytes(b"incomplete")
                    return subprocess.CompletedProcess(cmd, 0, stdout=b"")

                with mock.patch("verify_install.validate_layout"), mock.patch("time.sleep"), \
                        mock.patch("subprocess.run", side_effect=invoke) as run, mock.patch("builtins.print"):
                    with self.assertRaises(subprocess.CalledProcessError):
                        build_image(image)
                    self.assertEqual(run.call_count, expected)
                    self.assertFalse(image.exists())

    def test_install_image_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            alias = root / "Applications"
            alias.touch()
            app = root / "LeeSandbox.app"
            app.mkdir()
            guide = root / "安装说明 - Install.txt"
            guide.write_text("Lee Sandbox")
            with self.assertRaisesRegex(RuntimeError, "installation link"):
                validate_layout(root)
            # Windows does not require link privileges to run the layout cases.
            def linked(path):
                return path == alias
            with mock.patch.object(Path, "is_symlink", linked), mock.patch("os.readlink", return_value="/Applications"):
                self.assertEqual(validate_layout(root), app)
                guide.write_bytes(b"")
                with self.assertRaisesRegex(RuntimeError, "instructions"):
                    validate_layout(root)
                (root / "stray-file").touch()
                with self.assertRaisesRegex(RuntimeError, "Unexpected files"):
                    validate_layout(root)

    def test_installer_icon(self):
        icons = bundle.icon_images((bundle.ROOT / "packaging/windows/LeeSandbox.ico").read_bytes())
        self.assertEqual(icons[128], (bundle.ROOT / "internal/sbx/web/lee-icon.png").read_bytes())
        self.assertEqual(max(icons), 256)
        with self.assertRaises(ValueError):
            bundle.icon_images((bundle.ROOT / "packaging/windows/LeeSandbox.ico").read_bytes()[:-2])

    def test_wrong_digest(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("subprocess.run"):
            path = Path(tmp) / "wrong"
            path.write_bytes(b"invalid")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                bundle.fetch("https://invalid.example/fixture", "0" * 64, path)

    def test_slices(self):
        for arch in ("arm64", "amd64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp, mock.patch.object(
                    bundle, "SING_GUEST_SHA", hashlib.sha256(self.guest_elf).hexdigest()), mock.patch.object(
                    bundle, "SING_LICENSE", hashlib.sha256(self.guest_license).hexdigest()):
                self.exercise(Path(tmp), arch)

    def exercise(self, tmp, arch):
        guest_downloads = []

        def download(url, digest, path):
            self.assertRegex(digest, "^[0-9a-f]{64}$")
            self.assertTrue(url.startswith("https://"))
            if path.name == "LICENSE":
                path.write_bytes(self.guest_license)
            elif path.name.endswith(".tar.gz"):
                data = b"valid"
                if path.name == bundle.SING_GUEST_ARCHIVE:
                    guest_downloads.append((url, digest))
                    data = self.guest_elf
                with tarfile.open(path, "w:gz") as tar:
                    member = tarfile.TarInfo("fixture/sing-box")
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
                    tar.addfile(tarfile.TarInfo("../unexpected"))
                    tar.addfile(tarfile.TarInfo("fixture/libcronet.so"))
            elif path.name.endswith(".zip"):
                with zipfile.ZipFile(path, "w") as z:
                    z.writestr("xray", b"valid")
                    z.writestr("../unexpected", b"not an app file")
            else:
                path.write_bytes(gzip.compress(b"valid"))

        version, commit = "0.5.0", "e" * 40
        app = tmp / "image/LeeSandbox.app"
        res = app / "Contents/Resources"
        runtime = res / "runtime-assets"
        runtime.mkdir(parents=True)
        prepare_proxies = bundle.proxies
        with mock.patch.object(bundle, "make_icon"), mock.patch.object(
                bundle, "proxies", side_effect=lambda *args: prepare_proxies(*args, download=download)):
            bundle.prepare(app, arch, version, commit)
        self.assertFalse((res / "unexpected").exists())
        (res / "LeeSandbox.icns").write_bytes(b"icns")
        for name in ("sing-box", "xray", "mihomo"):
            self.assertEqual((runtime / f"{name}-darwin-{arch}").read_bytes(), b"valid")
        core = runtime / bundle.SING_GUEST
        self.assertEqual(core.exists(), arch == "arm64")
        self.assertFalse((runtime / "libcronet.so").exists())
        self.assertEqual(guest_downloads, [(bundle.SING_GUEST_URL, bundle.SING_GUEST_ARCHIVE_SHA)]
                         if arch == "arm64" else [])
        notice = res / "licenses/sing-box/NOTICE"
        self.assertEqual(bundle.SING_GUEST_URL in notice.read_text(), arch == "arm64")
        machine, name = {"amd64": (62, "x86_64"), "arm64": (183, "aarch64")}[arch]
        payload = b"\x7fELF\x02\x01" + b"\x00" * 12 + machine.to_bytes(2, "little")
        (runtime / f"share/lima/lima-guestagent.Linux-{name}").write_bytes(payload)
        (runtime / f"guestd-linux-{arch}").write_bytes(payload)
        (runtime / "sbx-guestd.service").write_bytes(b"service")
        bundle.record(app, arch, version, commit)
        verify_resources(app, arch, version, commit)
        if arch == "arm64":
            files = json.loads((runtime / "manifest.json").read_text())["files"]
            self.assertIn({"path": "runtime-assets/sing-box-linux-arm64", "size": len(self.guest_elf),
                           "sha256": bundle.SING_GUEST_SHA}, files)
            credits = notice.read_text()
            notice.write_text("missing")
            with self.assertRaisesRegex(RuntimeError, "license or source"):
                verify_resources(app, arch, version, commit)
            notice.write_text(credits)
        (runtime / "sbx-guestd.service").write_bytes(b"tampered")
        with self.assertRaisesRegex(RuntimeError, "Runtime mismatch"):
            verify_resources(app, arch, version, commit)
        if arch == "arm64":
            # Recomputing the manifest must not bless a modified guest binary.
            core.write_bytes(self.guest_elf + b"tampered")
            bundle.record(app, arch, version, commit)
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                verify_resources(app, arch, version, commit)


if __name__ == "__main__":
    unittest.main()
