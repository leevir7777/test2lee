"""No network or host browser required for Chromium layout and trust checks."""
import plistlib
import shutil
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import chromium


class ChromiumTest(unittest.TestCase):
    def fixture(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        app = Path(work.name) / "Chromium.app"
        contents = app / "Contents"
        (contents / "MacOS").mkdir(parents=True)
        (contents / "MacOS/Chromium").write_bytes(b"fixture")
        (contents / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": chromium.BUNDLE_ID,
            "CFBundleExecutable": "Chromium",
            "CFBundleShortVersionString": chromium.VERSION,
            "CFBundlePackageType": "APPL",
        }))
        framework = contents / "Frameworks/Chromium Framework.framework"
        framework.mkdir(parents=True)
        (framework / "Chromium Framework").write_bytes(b"fixture")
        return app

    def test_release_checks(self):
        self.assertEqual(set(chromium.RELEASE), {"amd64", "arm64"})
        for arch, (machine, digest) in chromium.RELEASE.items():
            app = self.fixture()
            with patch("chromium.subprocess.run") as run:
                self.assertRegex(digest, "^[a-f0-9]{64}$")
                self.assertEqual(chromium.check_bundle(app, arch), app / "Contents/MacOS/Chromium")
                steps = [c.args[0] for c in run.call_args_list]
                self.assertEqual([c[-1] for c in steps if "-verify_arch" in c], [machine, machine])
                self.assertTrue(any("--deep" in c and "--strict" in c for c in steps))
                self.assertTrue(any(c[-2].startswith("-R=identifier ") and chromium.TEAM_ID in c[-2] for c in steps))
                self.assertTrue(all(c.kwargs["check"] for c in run.call_args_list))

    def test_unsupported_layout(self):
        app = self.fixture()
        plist = app / "Contents/Info.plist"
        info = plistlib.loads(plist.read_bytes())
        for key in info:
            plist.write_bytes(plistlib.dumps({**info, key: "other"}))
            with self.assertRaisesRegex(ValueError, "identity or version"):
                chromium.check_bundle(app, "amd64")

    def test_clean_import_verifies_destination(self):
        for arch in chromium.RELEASE:
            source = self.fixture()
            dest = source.parent / "Helpers/Chromium.app"
            def command(args, check):
                self.assertTrue(check)
                if args[0] == "/usr/bin/ditto":
                    self.assertEqual(args[1:], ["--norsrc", "--qtn", str(source), str(dest)])
                    shutil.copytree(source, dest)
                elif args[0] == "/usr/bin/codesign":
                    self.assertEqual(args[-1], str(dest))
                    self.assertIn("--verify", args)
                    self.assertIn("--strict", args)
            with patch("chromium.subprocess.run", side_effect=command) as run:
                self.assertEqual(chromium.import_bundle(source, dest, arch), dest / "Contents/MacOS/Chromium")
                steps = [c.args[0] for c in run.call_args_list]
                self.assertEqual(sum("-verify_arch" in c for c in steps), 4)
                self.assertTrue(any("--deep" in c for c in steps))
                self.assertTrue(any(c[-2].startswith("-R=identifier ") and chromium.TEAM_ID in c[-2] for c in steps))

    def test_invalid_nested_signature_rejected(self):
        source = self.fixture()
        dest = source.parent / "Helpers/Chromium.app"
        def command(args, check):
            if args[0] == "/usr/bin/ditto":
                shutil.copytree(source, dest)
            if "--deep" in args:
                raise subprocess.CalledProcessError(1, args)
        with patch("chromium.subprocess.run", side_effect=command), self.assertRaises(subprocess.CalledProcessError):
            chromium.import_bundle(source, dest, "amd64")

    def test_nested_link_escape(self):
        app = self.fixture()
        outside = app.parent / "outside"
        outside.write_text("test")
        try:
            (app / "external").symlink_to(outside)
        except OSError as err:
            self.skipTest(f"Cannot create test link: {err}")
        with self.assertRaises(ValueError):
            chromium.check_bundle(app, "arm64")


if __name__ == "__main__":
    unittest.main()
