"""Assemble the macOS runtime from the same repository as the Windows workbench."""

import datetime
import gzip
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
# GitHub release assets and source license digests checked against the indicated tags.
SING = "1.13.19"
SING_LICENSE = "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c"
SING_SHA = {
    "arm64": "23bf191906f2dfc9f00e9f0092f274f3426ba9377327e903ff94e636b64d0997",
    "amd64": "31ee722237d95774e101fbffeae6be6776249c5f7db229ad8ff00b45b22e6a00",
}
SING_GUEST = "sing-box-linux-arm64"
SING_GUEST_ARCHIVE = f"sing-box-{SING}-linux-arm64.tar.gz"
SING_GUEST_ARCHIVE_SHA = "7fe3597a95a3c5ad67477b1d7653b9ce097e0be7c676758eba1fcf558f353d57"
SING_GUEST_SHA = "0bd9f22cd677d7fe70324944b3dfaf967971607ac3f713d1b754248d8b0d702d"
SING_GUEST_URL = f"https://github.com/SagerNet/sing-box/releases/download/v{SING}/{SING_GUEST_ARCHIVE}"
XRAY = "v26.12.22"
XRAY_LICENSE = "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5"
XRAY_ASSET = {
    "arm64": ("Xray-macos-arm64-v8a.zip", "c3557df4142391c5d10e9f05ef35bd7ed5ea0bb6e6d847eeb03ec350db2f130d"),
    "amd64": ("Xray-macos-64.zip", "feb840618e02b5df981a920f19b00222c5ff939dfde8e56ac2f7b2cf5a91e6da"),
}


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch(url, expected, path):
    subprocess.run([
        "curl", "-q", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--retry", "3",
        "--max-time", "240", "--connect-timeout", "20", "-o", str(path), url,
    ], check=True)
    if sha(path) != expected:
        raise ValueError(f"Archive or license hash mismatch for {url}")


def extract(archive, name, output):
    # Read just one pinned member. Never unpack archive paths into the bundle.
    if name == "mihomo":
        with gzip.open(archive, "rb") as src, output.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    elif name == "xray":
        with zipfile.ZipFile(archive) as z, z.open("xray") as src, output.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    else:
        with tarfile.open(archive, "r:gz") as tar:
            member, = [m for m in tar if m.isfile() and Path(m.name).name == "sing-box"]
            with tar.extractfile(member) as src, output.open("xb") as dst:
                shutil.copyfileobj(src, dst)
    output.chmod(0o755)


def verify_guest_sing_box(path):
    # This ELF is copied unchanged to the Linux VM. Never execute or sign it on macOS.
    if path.is_symlink() or not path.is_file():
        raise ValueError("Missing Linux guest sing-box")
    with path.open("rb") as src:
        head = src.read(64)
    # ELF64, little endian, version 1, System V ABI, ET_EXEC, EM_AARCH64.
    if (len(head) != 64 or head[:8] != b"\x7fELF\x02\x01\x01\x00" or
            struct.unpack_from("<HHI", head, 16) != (2, 183, 1)):
        raise ValueError("Invalid Linux AArch64 sing-box ELF")
    if sha(path) != SING_GUEST_SHA:
        raise ValueError("Linux guest sing-box hash mismatch")


def guest_notice():
    return (f"\nLinux guest {SING_GUEST} v{SING}\nUpstream {SING_GUEST_URL}\n"
            f"Archive SHA256 {SING_GUEST_ARCHIVE_SHA}\nExecutable SHA256 {SING_GUEST_SHA}\n")


def proxies(arch, runtime, licenses, download=fetch):
    mihomo = json.loads((ROOT / "packaging/proxy-core.json").read_text())
    version = mihomo["version"]
    item = mihomo["assets"][f"darwin-{arch}"]
    xr_file, xr_sha = XRAY_ASSET[arch]
    pins = [
        ("sing-box", "SagerNet/sing-box", "v" + SING, f"sing-box-{SING}-darwin-{arch}.tar.gz",
         SING_SHA[arch], SING_LICENSE),
        ("xray", "XTLS/Xray-core", XRAY, xr_file, xr_sha, XRAY_LICENSE),
        ("mihomo", "MetaCubeX/mihomo", version, item["file"].format(version=version),
         item["sha256"], mihomo["license"]["sha256"]),
    ]
    with tempfile.TemporaryDirectory() as work:
        for name, repo, tag, filename, digest, license_sha in pins:
            print(f"Verifying {filename}", flush=True)
            src = f"https://github.com/{repo}"
            download(f"{src}/releases/download/{tag}/{filename}", digest, Path(work) / filename)
            extract(Path(work) / filename, name, runtime / f"{name}-darwin-{arch}")
            dest = licenses / name
            dest.mkdir()
            download(f"https://raw.githubusercontent.com/{repo}/{tag}/LICENSE",
                     license_sha, dest / "LICENSE")
            notice = f"{name} {tag}\nSource {src}/tree/{tag}\nUpstream {filename}\nSHA256 {digest}\n"
            if name == "sing-box" and arch == "arm64":
                # The official guest archive carries the same LICENSE as this tag.
                archive = Path(work) / SING_GUEST_ARCHIVE
                print(f"Verifying {archive.name}", flush=True)
                download(SING_GUEST_URL, SING_GUEST_ARCHIVE_SHA, archive)
                extract(archive, name, runtime / SING_GUEST)
                verify_guest_sing_box(runtime / SING_GUEST)
                notice += guest_notice()
            (dest / "NOTICE").write_text(notice)


def icon_images(data):
    # All nine frames in the installer ICO are PNGs. Keep the exact artwork.
    reserved, kind, count = struct.unpack_from("<HHH", data)
    if reserved or kind != 1 or count < 1 or count > 64:
        raise ValueError("Invalid application icon")
    frames = {}
    for i in range(count):
        size, offset = struct.unpack_from("<II", data, 14 + i * 16)
        png = data[offset:offset + size]
        if len(png) != size or not png.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("Invalid application PNG")
        w, h = struct.unpack_from(">II", png, 16)
        if w != h or w > 1024:
            raise ValueError("Invalid icon size")
        frames[w] = png
    return frames


def make_icon(stage):
    frames = icon_images((ROOT / "packaging/windows/LeeSandbox.ico").read_bytes())
    iconset = stage / "LeeSandbox.iconset"
    iconset.mkdir()
    original = stage / "icon.png"
    original.write_bytes(frames[max(frames)])
    for size in (16, 32, 128, 256, 512):
        for scale, suffix in [(1, ""), (2, "@2x")]:
            path = iconset / f"icon_{size}x{size}{suffix}.png"
            px = size * scale
            if px in frames:
                path.write_bytes(frames[px])
            else:
                subprocess.run(["sips", "-z", str(px), str(px), str(original),
                                "--out", str(path)], check=True, stdout=subprocess.DEVNULL)


def prepare(app, arch, version, commit):
    res = app / "Contents/Resources"
    runtime = res / "runtime-assets"
    short_version = version.split("-", 1)[0]
    info = {
        "CFBundleDevelopmentRegion": "en", "CFBundleLocalizations": ["zh-Hans", "en"],
        "CFBundleName": "LeeSandbox", "CFBundleDisplayName": "Lee Sandbox",
        "CFBundleExecutable": "LeeSandbox", "CFBundleIdentifier": "org.leesandbox.workbench",
        "CFBundlePackageType": "APPL", "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleIconFile": "LeeSandbox.icns", "CFBundleVersion": short_version,
        "CFBundleShortVersionString": short_version, "LeeVersion": version, "LeeCommit": commit,
        "LSMinimumSystemVersion": "13.0", "NSHighResolutionCapable": True,
        "NSLocalNetworkUsageDescription": "Lee Sandbox connects to your configured proxy and local sandbox.",
        "NSAppTransportSecurity": {"NSAllowsLocalNetworking": True},
    }
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    make_icon(app.parents[1])
    licenses = res / "licenses"
    licenses.mkdir()
    for name in ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES"):
        shutil.copyfile(ROOT / name, licenses / name)
    for name in ("LICENSE", "NOTICE"):
        shutil.copyfile(ROOT / "third_party/lima" / name, licenses / ("Lima-" + name))
    # Lima resolves templates relative to bin/limactl. Materialize repository
    # links so signing and archive extraction preserve their contents.
    templates = ROOT / "third_party/lima/templates"
    for path in sorted(templates.rglob("*.yaml")):
        path.resolve(strict=True).relative_to(templates)
        dest = runtime / "share/lima/templates" / path.relative_to(templates)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
    proxies(arch, runtime, licenses)


def record(app, arch, version, commit):
    res = app / "Contents/Resources"
    runtime = res / "runtime-assets"
    manifest = runtime / "manifest.json"
    built = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    entries = []
    for path in sorted(runtime.rglob("*")):
        if path.is_symlink():
            raise ValueError("Link found in bundled runtime")
        if path.is_file() and path != manifest:
            entries.append(dict(path=path.relative_to(res).as_posix(), size=path.stat().st_size, sha256=sha(path)))
    manifest.write_text(json.dumps({"schema": 1, "version": version, "build_id": f"{commit}-{built}",
                                    "files": entries}, indent=2) + "\n")
    meta = dict(version=version, git_commit=commit, git_dirty=False, goos="darwin", goarch=arch,
                built_at=built, go_version=subprocess.check_output(["go", "version"], text=True).strip(),
                manifest="runtime-assets/manifest.json", manifest_sha256=sha(manifest))
    (res / "build-info.json").write_text(json.dumps(meta, indent=2) + "\n")


if __name__ == "__main__":
    action, path, arch, version, commit = sys.argv[1:]
    if arch not in SING_SHA or not re.fullmatch("[a-f0-9]{40}", commit):
        raise SystemExit("Invalid architecture or revision")
    {"prepare": prepare, "record": record}[action](Path(path), arch, version, commit)
