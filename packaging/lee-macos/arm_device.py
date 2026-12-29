"""Validate the unsigned-by-a-CA ARM64 device DMG without executing target code."""
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

from chromium import check_bundle
from smoke import check
from verify_install import build_image, validate_layout, verify


def check_arm_app(app, version, commit):
    gui = verify(app, "arm64", version, commit)
    runtime = app / "Contents/Resources/runtime-assets"
    browser = app / "Contents/Helpers/Chromium.app"
    check_bundle(browser, "arm64")
    manager = runtime / "bin/limactl"
    check(set(p.name for p in gui.parent.iterdir()) == {"sandbox", "LeeSandbox"},
          "Unexpected application executable")
    for binary in (gui, gui.parent / "sandbox", manager,
                   *(runtime / (name + "-darwin-arm64") for name in ("sing-box", "mihomo", "xray"))):
        check(binary.is_file() and not binary.is_symlink(), "Missing native executable")
        archs = subprocess.check_output(["/usr/bin/lipo", "-archs", str(binary)], text=True).split()
        check(archs == ["arm64"], "Expected only ARM64 in " + binary.name)
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(binary)], check=True, timeout=60)
    # Modern codesign defaults to a human-readable rendering of DER claims.
    # Request XML explicitly and normalize it before comparing all keys.
    raw = subprocess.check_output(["/usr/bin/codesign", "--display", "--entitlements", "-", "--xml",
                                   str(manager)], timeout=20)
    normalized = subprocess.check_output(["/usr/bin/plutil", "-convert", "xml1", "-o", "-", "-"],
                                         input=raw, timeout=20)
    entitlements = plistlib.loads(normalized)
    check(entitlements == {"com.apple.security.virtualization": True,
                           "com.apple.security.network.client": True,
                           "com.apple.security.network.server": True},
          "Unexpected virtual machine entitlements")
    return (app / "Contents/_CodeSignature/CodeResources").read_bytes()


def check_image(image, previous, version, commit):
    check(sys.platform == "darwin" and os.geteuid() != 0, "Requires a standard Mac build account")
    manifest = check_arm_app(previous, version, commit)
    build_image(image)
    with tempfile.TemporaryDirectory(dir=image.parent) as work:
        volume = Path(work).resolve()
        subprocess.run(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
                        "-mountpoint", str(volume), str(image)], timeout=120, check=True)
        try:
            check(os.path.ismount(volume) and os.statvfs(volume).f_flag & os.ST_RDONLY,
                  "Expected a read-only DMG")
            source = validate_layout(volume)
            check(check_arm_app(source, version, commit) == manifest, "ZIP and DMG seals differ")
        finally:
            subprocess.run(["/usr/bin/hdiutil", "detach", str(volume)], timeout=60, check=True)
    print("ARM64 image, application seals, browser publisher, VM entitlements and Linux binaries verified.")
    print("No ARM64 applications launched. Device checks are still required.")


if __name__ == "__main__":
    check_image(Path(sys.argv[1]), Path(sys.argv[2]), *sys.argv[3:])
