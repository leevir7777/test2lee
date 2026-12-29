"""Install a pinned, intact Chromium.app into Lee's private helper directory."""

from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

from bundle import fetch, sha

VERSION = "159.0.8154.112"
TAG = VERSION + "-1.1"
REPO = "ungoogled-software/ungoogled-chromium-macos"
BUNDLE_ID = "io.ungoogled-software.ungoogled-chromium"
TEAM_ID = "B9A88FL5XJ"
# Digests of the upstream release DMGs per architecture. No browser is patched
# or re-signed. Lee signs its containing app after checking the nested code.
RELEASE = {
    "arm64": ("arm64", "fa9340288e7609d1d345ac5a35482aef088353e3fd5845c9fc708f92ffda7ee8"),
    "amd64": ("x86_64", "20404585203e09d88fe4244db1ce05dfbfce523b6adfae7454ad0e83b55302e8"),
}
LICENSES = (
    ("Chromium", "chromium/chromium", VERSION,
     "368cca1106be99d39ecd32a38d8305585d802a475effb66380b91ffc9bcf709b"),
    ("ungoogled-chromium", "ungoogled-software/ungoogled-chromium", VERSION + "-1",
     "78bc4abfc3e5606b5b88c3cb9409a3250a7f64cffe704bef0563e11910a29189"),
    ("macOS-packaging", REPO, TAG,
     "2fdd1ed451121c07df0726a8ac8b86b49315d89a22c683edaf98b579e710504b"),
)


def check_layout(browser, arch):
    if browser.name != "Chromium.app" or browser.is_symlink() or not browser.is_dir():
        raise ValueError("Unexpected Chromium bundle")
    root = browser.resolve(strict=True)
    for item in browser.rglob("*"):
        if item.is_symlink():
            item.resolve(strict=True).relative_to(root)
    exe = browser / "Contents/MacOS/Chromium"
    plist = browser / "Contents/Info.plist"
    for item in (exe, plist):
        if item.resolve(strict=True) != root / item.relative_to(browser) or not item.is_file():
            raise ValueError("Chromium executable or plist redirected")
    info = plistlib.loads(plist.read_bytes())
    expected = {"CFBundleIdentifier": BUNDLE_ID, "CFBundleExecutable": "Chromium",
                "CFBundleShortVersionString": VERSION, "CFBundlePackageType": "APPL"}
    if any(info.get(key) != value for key, value in expected.items()):
        raise ValueError("Unexpected Chromium identity or version")
    framework = browser / "Contents/Frameworks/Chromium Framework.framework/Chromium Framework"
    for binary in (exe, framework):
        subprocess.run(["/usr/bin/lipo", str(binary), "-verify_arch", RELEASE[arch][0]], check=True)
    return exe


def check_bundle(browser, arch):
    exe = check_layout(browser, arch)
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(browser)], check=True)
    requirement = f'identifier "{BUNDLE_ID}" and anchor apple generic and certificate leaf[subject.OU] = "{TEAM_ID}"'
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, str(browser)], check=True)
    return exe


def import_bundle(source, browser, arch):
    # The pinned, read-only DMG carries Finder metadata on some nested tools.
    # Copy file contents and symlinks, preserving quarantine explicitly. Only
    # the final app is eligible for use, after deep strict + publisher checks.
    original = check_layout(source, arch)
    subprocess.run(["/usr/bin/ditto", "--norsrc", "--qtn", str(source), str(browser)], check=True)
    exe = check_bundle(browser, arch)
    if sha(exe) != sha(original):
        raise ValueError("Chromium executable changed during import")
    return exe


def install(app, arch):
    machine, digest = RELEASE[arch]
    filename = f"ungoogled-chromium_{TAG}_{machine}-macos.dmg"
    url = f"https://github.com/{REPO}/releases/download/{TAG}/{filename}"
    browser = app / "Contents/Helpers/Chromium.app"
    browser.parent.mkdir(parents=True, exist_ok=True)
    if browser.is_symlink() or browser.exists():
        raise ValueError("Refusing to overwrite bundled browser")
    with tempfile.TemporaryDirectory(prefix="lee-chromium-") as tmp:
        image = Path(tmp) / filename
        mount = Path(tmp) / "mounted"
        mount.mkdir()
        print(f"Checking {filename} against {digest}", flush=True)
        fetch(url, digest, image)
        subprocess.run(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint",
                        str(mount), str(image)], check=True)
        try:
            source = mount / "Chromium.app"
            exe = import_bundle(source, browser, arch)
        finally:
            subprocess.run(["/usr/bin/hdiutil", "detach", str(mount)], check=True)
    notice = app / "Contents/Resources/licenses/Chromium"
    notice.mkdir(parents=True)
    sources = []
    for name, repo, tag, license_digest in LICENSES:
        fetch(f"https://raw.githubusercontent.com/{repo}/{tag}/LICENSE",
              license_digest, notice / f"LICENSE-{name}")
        sources.append(f"{name} https://github.com/{repo}/tree/{tag}")
    (notice / "NOTICE").write_text(
        f"Chromium {VERSION} ({machine})\nUpstream {url}\nDMG SHA256 {digest}\n"
        f"Executable SHA256 {sha(exe)}\n" + "\n".join(sources) +
        "\nAdditional component credits and licenses are available at chrome://credits/.\n"
    )
    print(f"Verified upstream Chromium {VERSION} ({machine})", flush=True)


if __name__ == "__main__":
    install(Path(sys.argv[1]), sys.argv[2])
