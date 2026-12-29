"""Exercise an original 0.5.1 ZIP and the new DMG in one disposable Mac home."""
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile

from bundle import sha
from smoke import check, headless
from verify_install import validate_layout, verify


# Original release artifacts from run 52437888612. Never trust a downloaded
# checksum sheet to authorize a binary that will run on the build host.
BASE = ("0.5.1", "f4628b5db82125523c21253e52bc6b061b159b74")
PINS = {
    "arm64": {
        "zip": "a1a3a7d925401c02c4d273c231ba0f6dd1af6fc3f62481afc435336ab21f9829",
        "dmg": "ccbd26903e1aadf0294fcb39fd57f1778100bc5bc50b9e202236005f50554963",
    },
    "amd64": {
        "zip": "37d6da80caaa603b8c6a1148f4e56f6930d1a85d236cba29a9d5a16c8cfc6e8b",
        "dmg": "0098d923f62136f5ed492770c459b5f2dc6ae51a1d89edd57d47cb35c29093d4",
    },
}
APP = "LeeSandbox.app"


def regular(path):
    check(path.is_file() and not path.is_symlink(), "Missing or linked test file")
    return path


def artifacts(old, new, arch, version, commit):
    check(arch in PINS and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) and
          re.fullmatch("[0-9a-f]{40}", commit) and version != BASE[0] and commit != BASE[1],
          "Invalid upgrade target")
    previous = f"LeeSandbox-{BASE[0]}-macos-{arch}"
    check(regular(old / (previous + "-commit.txt")).read_text().strip() == BASE[1], "Wrong baseline commit")
    for ext, digest in PINS[arch].items():
        check(sha(regular(old / f"{previous}.{ext}")) == digest, "Wrong baseline " + ext)
    name = f"LeeSandbox-{version}-macos-{arch}"
    image = regular(new / (name + ".dmg"))
    sums = regular(new / (name + "-SHA256SUMS.txt")).read_text().splitlines()
    check(sha(image) + "  " + image.name in sums, "Wrong replacement DMG checksum")
    return old / (previous + ".zip"), image


def copy_image(image, volume, target, arch, revision):
    volume.mkdir(mode=0o700)
    command = ["/usr/bin/hdiutil"]
    subprocess.run(command + ["attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint",
                              str(volume), str(image)], check=True, timeout=90, stdout=subprocess.DEVNULL)
    try:
        check(os.path.ismount(volume) and os.statvfs(volume).f_flag & os.ST_RDONLY, "Expected read-only image")
        source = validate_layout(volume)
        verify(source, arch, *revision)
        subprocess.run(["/usr/bin/ditto", str(source), str(target)], check=True, timeout=150)
    finally:
        subprocess.run(command + ["detach", str(volume)], check=True, timeout=60, stdout=subprocess.DEVNULL)


def swap(root, staged, backup, launch):
    """Move only our three private app paths. Undo a failed copy or launch."""
    app = root / "Home/Applications" / APP
    check(root.name.startswith("lee-upgrade-") and root.resolve(strict=True) == root and
          {staged, backup} == {root / "old" / APP, root / "new" / APP} and
          not os.path.lexists(backup) and backup.parent.resolve(strict=True) == backup.parent and
          all(p.is_dir() and p.resolve(strict=True) == p for p in (app, staged)), "Unsafe replacement path")
    app.rename(backup)
    try:
        staged.rename(app)
        launch()
    except BaseException:
        if not os.path.lexists(staged):
            app.rename(staged)
        backup.rename(app)
        raise


def check_state(home, expected, applied):
    roaming = home / "Roaming"
    db = regular(roaming / "state.db")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=3)) as conn:
        check(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)], "Database integrity failure")
        check(conn.execute("PRAGMA user_version").fetchone() == (1,), "Unexpected schema version")
        ledger = conn.execute("SELECT version, applied_at, checksum FROM schema_migrations").fetchall()
        check(len(ledger) == 1 and ledger[0][0] == 1 and ledger[0][1] and ledger[0][2] == "baseline-0.2.28"
              and (applied is None or applied == ledger[0][1]), "Migration ledger changed")
        value = conn.execute("SELECT value FROM settings WHERE key='app_prefs'").fetchone()
        check(value and expected.items() <= json.loads(value[0]).items(), "Unexpected stored preferences")
    for folder in (roaming, home / "Local"):
        mirror = json.loads(regular(folder / "desktop-settings.json").read_bytes())
        check(all(mirror[k] == expected[k] for k in ("language", "theme", "close_behavior")),
              "Desktop settings mirror mismatch")
    return ledger[0][1]


def trial(root, old, new, arch, revision):
    home = root / "Home"
    app = home / "Applications" / APP
    app.parent.mkdir(mode=0o700, parents=True)
    env = dict(HOME=str(home), PATH="/usr/bin:/bin:/usr/sbin:/sbin", LANG="en_US.UTF-8",
               LEE_SANDBOX_TEST_HEADLESS="1")
    markers = []
    for key, name in (("LEE_SANDBOX_LOCAL", "Local"), ("LEE_SANDBOX_ROAMING", "Roaming"),
                      ("LEE_SANDBOX_HOST_SSH", ".ssh"), ("LIMA_HOME", "lima"), ("TMPDIR", "tmp")):
        folder = home / name
        folder.mkdir(mode=0o700)
        env[key] = str(folder)
        marker = folder / "keep-fixture"
        marker.write_bytes(b"unrelated")
        markers.append(marker)

    def cli(*args):
        return subprocess.check_output([str(app / "Contents/MacOS/sandbox"), *args], env=env, cwd=home,
                                       timeout=45, stderr=subprocess.PIPE, text=True).strip()

    expected = dict(language="en-US", theme="dark", close_behavior="exit", close_choice_confirmed=True,
                    default_timezone="America/Los_Angeles", default_locale="en_US.UTF-8")
    applied = None

    def launch(build, theme=None):
        nonlocal applied
        print("Checking installed Lee Sandbox " + build[0], flush=True)
        gui = verify(app, arch, *build)
        check(cli("version") == build[0], "CLI version mismatch")
        if applied is None:
            cli("prefs", "set", "--language", "en-US", "--theme", "dark", "--close", "exit",
                "--timezone", "America/Los_Angeles", "--locale", "en_US.UTF-8")
        # prefs get refreshes both mirrors. Check them before invoking it.
        applied = check_state(home, expected, applied)
        headless(gui, env)
        check_state(home, expected, applied)
        check(expected.items() <= json.loads(cli("prefs", "get")).items(), "Preferences lost on startup")
        if theme:
            check(json.loads(cli("prefs", "set", "--theme", theme))["theme"] == theme, "Preferences write failed")
            expected["theme"] = theme
        check_state(home, expected, applied)
        check(all(regular(m).read_bytes() == b"unrelated" for m in markers), "External test data changed")
        check(list(app.parent.iterdir()) == [app], "Unexpected residue in temporary Applications")

    old.rename(app)
    launch(BASE)
    # Exercise the same recovery branch used for an interrupted installation.
    def interrupt():
        raise InterruptedError("Injected before first launch")

    try:
        swap(root, new, old, interrupt)
    except InterruptedError:
        verify(app, arch, *BASE)
        check(cli("version") == BASE[0], "Interrupted replacement was not restored")
        check_state(home, expected, applied)
    else:
        raise RuntimeError("Expected an interrupted replacement")
    swap(root, new, old, lambda: launch(revision, "auto"))
    swap(root, old, new, lambda: launch(BASE, "light"))
    swap(root, new, old, lambda: launch(revision))
    print("Verified upgrade, rollback and re-upgrade with shared preferences and unchanged schema 1")


def main(old_dir, new_dir, arch, version, commit):
    check(sys.platform == "darwin" and os.geteuid() != 0, "Requires a regular macOS user")
    archive, image = artifacts(Path(old_dir), Path(new_dir), arch, version, commit)
    revision = (version, commit)
    with tempfile.TemporaryDirectory(prefix="lee-upgrade-", dir="/private/tmp") as temp:
        root = Path(temp).resolve()
        old, new = root / "old" / APP, root / "new" / APP
        old.parent.mkdir(mode=0o700)
        new.parent.mkdir(mode=0o700)
        subprocess.run(["/usr/bin/ditto", "-x", "-k", str(archive), str(old.parent)], check=True, timeout=150)
        check(old.is_dir() and old.resolve(strict=True) == old, "Invalid original application")
        copy_image(image, root / "volume", new, arch, revision)
        trial(root, old, new, arch, revision)


if __name__ == "__main__":
    main(*sys.argv[1:])
