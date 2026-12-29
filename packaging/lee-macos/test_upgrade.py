"""Offline upgrade checks. Never invoke macOS utilities or use an installed app."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

import verify_upgrade as qa


TARGET = ("0.5.2", "a" * 40)


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="lee-upgrade-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.old = self.root / "old" / qa.APP
        self.new = self.root / "new" / qa.APP
        for slot, build in ((self.old, qa.BASE), (self.new, TARGET)):
            slot.mkdir(parents=True)
            (slot / "version").write_text(build[0])

    def test_require_pinned_original_and_new_digest(self):
        for arch, other in (("arm64", "amd64"), ("amd64", "arm64")):
            with self.subTest(arch=arch):
                old = "LeeSandbox-0.5.1-macos-" + arch
                new = "LeeSandbox-0.5.2-macos-" + arch
                image = self.root / (new + ".dmg")
                image.write_bytes(b"new")
                (self.root / (new + "-SHA256SUMS.txt")).write_text(qa.sha(image) + "  " + image.name + "\n")
                (self.root / (old + "-commit.txt")).write_text(qa.BASE[1])
                for ext in ("zip", "dmg"):
                    (self.root / (old + "." + ext)).write_bytes(ext.encode())
                pins = {ext: hashlib.sha256(ext.encode()).hexdigest() for ext in ("zip", "dmg")}
                with mock.patch.dict(qa.PINS, {arch: pins}):
                    args = (self.root, self.root, arch, *TARGET)
                    self.assertEqual(qa.artifacts(*args), (self.root / (old + ".zip"), image))
                    with self.assertRaises(RuntimeError):
                        qa.artifacts(self.root, self.root, other, *TARGET)
                    for suffix in (old + "-commit.txt", old + ".zip", old + ".dmg", new + ".dmg"):
                        path = self.root / suffix
                        original = path.read_bytes()
                        path.write_bytes(b"replaced")
                        with self.assertRaises(RuntimeError):
                            qa.artifacts(*args)
                        path.write_bytes(original)

    def test_mount_detaches_even_on_verification_failure(self):
        with mock.patch.object(qa.subprocess, "run") as run, mock.patch.object(qa.os.path, "ismount", return_value=True), \
                mock.patch.object(qa.os, "ST_RDONLY", 1, create=True), \
                mock.patch.object(qa.os, "statvfs", create=True, return_value=mock.Mock(f_flag=1)), \
                mock.patch.object(qa, "validate_layout", side_effect=RuntimeError("bad layout")):
            with self.assertRaisesRegex(RuntimeError, "bad layout"):
                qa.copy_image(self.root / "image", self.root / "mount", self.new, "arm64", TARGET)
        attach, detach = (call.args[0] for call in run.call_args_list)
        self.assertIn("-readonly", attach)
        self.assertEqual(detach[1], "detach")

    def test_failed_launch_restores_binary_and_rejects_outside_paths(self):
        app = self.root / "Home/Applications" / qa.APP
        app.parent.mkdir(parents=True)
        self.old.rename(app)
        with self.assertRaisesRegex(RuntimeError, "Unsafe"):
            qa.swap(self.root, self.new, self.root / "other", lambda: None)
        with self.assertRaisesRegex(RuntimeError, "boot failed"):
            qa.swap(self.root, self.new, self.old, mock.Mock(side_effect=RuntimeError("boot failed")))
        self.assertEqual((app / "version").read_text(), qa.BASE[0])
        self.assertEqual((self.new / "version").read_text(), TARGET[0])
        self.assertFalse(self.old.exists())

    def test_one_home_across_both_versions_and_ledger_checks(self):
        home = self.root / "Home"
        app = home / "Applications" / qa.APP
        launches = []
        prefs = {"close_choice_confirmed": True}
        db = home / "Roaming/state.db"

        def command(argv, env, cwd, **kwargs):
            self.assertEqual(cwd, home)
            self.assertEqual(env["HOME"], str(home))
            self.assertNotIn("GH_TOKEN", env)
            if argv[1:] == ["version"]:
                return (app / "version").read_text()
            self.assertEqual(argv[1], "prefs")
            if argv[2] == "set":
                keys = {"--close": "close_behavior", "--theme": "theme", "--language": "language",
                        "--locale": "default_locale", "--timezone": "default_timezone"}
                prefs.update({keys[k]: v for k, v in zip(argv[3::2], argv[4::2])})
                with closing(sqlite3.connect(db)) as conn:
                    conn.executescript("""
                        PRAGMA user_version = 1;
                        CREATE TABLE IF NOT EXISTS schema_migrations(version PRIMARY KEY, applied_at, checksum);
                        INSERT OR IGNORE INTO schema_migrations VALUES (1,'original','baseline-0.2.28');
                        CREATE TABLE IF NOT EXISTS settings(key PRIMARY KEY, value);
                    """)
                    conn.execute("INSERT OR REPLACE INTO settings VALUES('app_prefs',?)", (json.dumps(prefs),))
                    conn.commit()
                for folder in ("Local", "Roaming"):
                    (home / folder / "desktop-settings.json").write_text(json.dumps(prefs))
            return json.dumps(prefs)

        def validate(actual, _, version, commit):
            self.assertEqual(actual, app)
            self.assertEqual((actual / "version").read_text(), version)
            self.assertIn((version, commit), (qa.BASE, TARGET))
            return app / "Contents/MacOS/LeeSandbox"

        with mock.patch("builtins.print"), mock.patch.dict(qa.os.environ, {"GH_TOKEN": "unused"}), \
                mock.patch.object(qa.subprocess, "check_output", side_effect=command), \
                mock.patch.object(qa, "verify", side_effect=validate), \
                mock.patch.object(qa, "headless", side_effect=lambda *_: launches.append(prefs["theme"])):
            qa.trial(self.root, self.old, self.new, "arm64", TARGET)
        self.assertEqual(launches, ["dark", "dark", "auto", "light"])
        with self.assertRaisesRegex(RuntimeError, "ledger"):
            qa.check_state(home, prefs, "changed")
        with self.assertRaisesRegex(RuntimeError, "stored preferences"):
            qa.check_state(home, {"theme": "other"}, "original")
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("PRAGMA user_version = 2")
        with self.assertRaisesRegex(RuntimeError, "schema"):
            qa.check_state(home, prefs, "original")


if __name__ == "__main__":
    unittest.main()
