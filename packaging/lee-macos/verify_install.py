"""Read-only image layout, same-build replacement and data separation checks."""
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import time

from smoke import check, headless, verify_resources


def build_image(image):
    """Build from a private stage. Retry only a reported transient busy device."""
    stage = image.parent
    check(stage.name.startswith(".lee-macos.") and stage.is_dir() and not stage.is_symlink()
          and image.suffix == ".dmg" and not os.path.lexists(image), "Expected a new staged DMG")
    source = stage / "image"
    validate_layout(source)
    for attempt in range(1, 4):
        candidate = stage / ("volume-%d.dmg" % attempt)
        check(not os.path.lexists(candidate), "Unexpected image in private stage")
        print("Creating compressed DMG (attempt %d)" % attempt, flush=True)
        result = subprocess.run(["/usr/bin/hdiutil", "create", "-fs", "HFS+", "-format", "UDZO",
                                 "-volname", "Lee Sandbox", "-srcfolder", str(source), str(candidate)],
                                env=dict(os.environ, LC_ALL="C"), timeout=420,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode:
            print(result.stdout[-2048:].decode("utf-8", "replace"), file=sys.stderr, flush=True)
            if attempt < 3 and b"resource busy" in result.stdout.lower():
                time.sleep(4 * attempt)
                continue
            result.check_returncode()
        check(candidate.is_file() and not candidate.is_symlink(), "DMG was not created")
        print("Verifying the DMG checksum with hdiutil", flush=True)
        subprocess.run(["/usr/bin/hdiutil", "verify", str(candidate)], timeout=180, check=True)
        candidate.rename(image)
        return


def validate_layout(volume):
    alias = volume / "Applications"
    check(alias.is_symlink() and os.readlink(alias) == "/Applications",
          "The Finder installation link must point at /Applications")
    source = volume / "LeeSandbox.app"
    check(source.is_dir() and not source.is_symlink() and source.resolve(strict=True) == source,
          "Expected an application in the root of the installation image")
    check({p.name for p in volume.iterdir() if not p.name.startswith(".")} ==
          {"LeeSandbox.app", "Applications", "安装说明 - Install.txt"}, "Unexpected files in the installer")
    guide = volume / "安装说明 - Install.txt"
    check(not guide.is_symlink() and guide.is_file() and 0 < guide.stat().st_size <= 4096,
          "Invalid installation instructions")
    return source


def verify(app, arch, version, commit):
    verify_resources(app, arch, version, commit)
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(app)],
                   timeout=75, check=True)
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    check(info["CFBundleIdentifier"] == "org.leesandbox.workbench", "Application identity changed")
    return app / "Contents/MacOS/LeeSandbox"


def trial(image, previous, arch, version, commit):
    check(sys.platform == "darwin" and os.geteuid() != 0, "Requires a regular macOS user")
    check(image.is_file() and not image.is_symlink(), "Missing disk image")
    check(previous.is_dir() and not previous.is_symlink(), "Missing ZIP recheck application")
    with tempfile.TemporaryDirectory(prefix="lee-dmg-", dir=image.parent) as path:
        root = Path(path).resolve()
        volume = root / "source"
        volume.mkdir(mode=0o700)
        home = root / "测试 用户"
        install = home / "Applications"
        install.mkdir(mode=0o700, parents=True)
        app = install / "LeeSandbox.app"
        # This is only the disposable ZIP extraction, not a system application.
        check(previous.parent.name == "recheck" and previous.parent.parent == image.parent
              and previous.name == app.name and image.parent.name.startswith(".lee-macos."),
              "Expected a private build stage")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("LEE_", "LIMA_", "CODE_SANDBOX_"))}
        env.update(HOME=str(home), LEE_SANDBOX_LOCAL=str(home / "Local"),
                   LEE_SANDBOX_ROAMING=str(home / "Roaming"), LIMA_HOME=str(home / "lima"),
                   LEE_SANDBOX_HOST_SSH=str(home / ".ssh"))
        for key in ("LEE_SANDBOX_LOCAL", "LEE_SANDBOX_ROAMING", "LEE_SANDBOX_HOST_SSH", "LIMA_HOME"):
            Path(env[key]).mkdir(mode=0o700)
        # Both paths are fresh subdirectories of the same build stage.
        print("Launching the unpacked ZIP before replacement", flush=True)
        previous.rename(app)
        headless(verify(app, arch, version, commit), env)
        markers = []
        for base in ("Local", "Roaming", "lima", ".ssh"):
            marker = home / base / "keep-test-fixture"
            marker.write_text("unrelated data", encoding="utf-8")
            markers.append(marker)
        staged = root / "LeeSandbox.app"
        print("Mounting and verifying the read-only DMG", flush=True)
        subprocess.run(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
                        "-mountpoint", str(volume), str(image)], timeout=90, check=True)
        try:
            check(os.path.ismount(volume) and os.statvfs(volume).f_flag & os.ST_RDONLY, "Expected read-only image")
            source = validate_layout(volume)
            verify(source, arch, version, commit)
            subprocess.run(["/usr/bin/ditto", str(source), str(staged)], timeout=120, check=True)
        finally:
            subprocess.run(["/usr/bin/hdiutil", "detach", str(volume)], timeout=60, check=True)
        print("Replacing and relaunching under a test account directory", flush=True)
        verify(staged, arch, version, commit)
        app.rename(previous)
        staged.rename(app)
        headless(verify(app, arch, version, commit), env)
        check(all(not m.is_symlink() and m.read_text(encoding="utf-8") == "unrelated data" for m in markers),
              "Replacement changed data outside the app")
        check(list(install.iterdir()) == [app], "Unexpected residue in test Applications folder")
        print("Read-only DMG, copy, same-build ZIP replacement, relaunch and data separation verified")


if __name__ == "__main__":
    target = Path(sys.argv[1])
    build_image(target)
    trial(target, Path(sys.argv[2]), *sys.argv[3:])
