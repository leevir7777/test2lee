"""Run before archiving. Never start a VM, use user data or open a remote web page."""
import http.client
import json
import os
from pathlib import Path
import plistlib
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

import bundle
from bundle import sha


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify_resources(app, arch, version, commit):
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    check(info["LeeVersion"] == version and info["LeeCommit"] == commit, "Wrong app revision")
    res = app / "Contents/Resources"
    check((res / info["CFBundleIconFile"]).read_bytes().startswith(b"icns"), "Missing app icon")
    meta = json.loads((res / "build-info.json").read_text())
    check((meta["version"], meta["git_commit"], meta["goarch"], meta["goos"]) ==
          (version, commit, arch, "darwin"), "Wrong build metadata")
    runtime = res / "runtime-assets"
    manifest = runtime / "manifest.json"
    check(sha(manifest) == meta["manifest_sha256"], "Invalid runtime manifest")
    files = json.loads(manifest.read_text())["files"]
    paths = {path.relative_to(res).as_posix() for path in runtime.rglob("*")
             if path.is_file() and path != manifest}
    for entry in files:
        paths.remove(entry["path"])
        file = res / entry["path"]
        check(not file.is_symlink() and file.stat().st_size == entry["size"] and sha(file) == entry["sha256"],
              "Runtime mismatch " + entry["path"])
    check(not paths, "Untracked runtime files")
    core = runtime / bundle.SING_GUEST
    # The pinned upgrade baseline predates the guest relay. No other
    # revision may omit it when building the Apple Silicon application.
    baseline = (version, commit) == ("0.5.1", "f4628b5db82125523c21253e52bc6b061b159b74")
    if arch == "arm64" and not baseline:
        bundle.verify_guest_sing_box(core)
        check(os.access(core, os.X_OK), "Guest sing-box is not executable")
        credits = res / "licenses/sing-box"
        check(sha(credits / "LICENSE") == bundle.SING_LICENSE and
              bundle.guest_notice() in (credits / "NOTICE").read_text(),
              "Missing guest sing-box license or source")
    else:
        check(not core.exists(), "Unexpected ARM guest sing-box in this build")
    machine, guest = {"arm64": (183, "aarch64"), "amd64": (62, "x86_64")}[arch]
    for name in [f"guestd-linux-{arch}", f"share/lima/lima-guestagent.Linux-{guest}"]:
        with (runtime / name).open("rb") as stream:
            head = stream.read(20)
        check(head[:6] == b"\x7fELF\x02\x01" and int.from_bytes(head[18:20], "little") == machine,
              "Invalid guest architecture " + name)
    for item in ("sbx-guestd.service", "share/lima/templates/default.yaml"):
        check((runtime / item).stat().st_size > 0, "Missing " + item)
    return runtime


def headless(gui, env):
    lock = Path(env["LEE_SANDBOX_ROAMING"]) / "leesandbox.lock"
    stop = Path(env["HOME"]) / "stop"
    test_env = dict(env, LEE_SANDBOX_TEST_HEADLESS="1", LEE_SANDBOX_TEST_SHUTDOWN_FILE=str(stop))
    process = subprocess.Popen([str(gui)], env=test_env)
    try:
        for _ in range(250):
            check(process.poll() is None, "Workbench exited before startup")
            if lock.is_file():
                record = lock.read_bytes()[16:512].rstrip(b"\x00")
                ready = re.fullmatch(rb"http://127\.0\.0\.1:(\d+)/#focus=([0-9a-f]{64})", record)
                if ready:
                    break
            time.sleep(0.1)
        else:
            raise RuntimeError("Workbench did not start")
        port, focus = ready.groups()
        for route in ("/api/sandboxes/test/mcp-mode", "/api/sandboxes/test/start", "/api/diagnostics/export"):
            conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=5)
            try:
                conn.request("POST", route, "{}", {"Content-Type": "application/json",
                                                 "X-Lee-Token": focus.decode("ascii")})
                check(conn.getresponse().status == 403, "Expected access denial on " + route)
            finally:
                conn.close()
        stop.touch()
        check(process.wait(timeout=30) == 0 and not stop.exists(), "Incomplete shutdown")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def window_lifecycle(gui, env):
    # The native test writes close preferences, and must never see installed
    # workspaces. Use a new home independent of the headless API test.
    with tempfile.TemporaryDirectory(prefix="lee-wk-smoke-") as tmp:
        home = Path(tmp).resolve()
        isolated = dict(env, HOME=str(home), TMPDIR=str(home.parent), LEE_SANDBOX_TEST_MAC_WINDOW="1",
                        LEE_SANDBOX_LOCAL=str(home / "Local"),
                        LEE_SANDBOX_ROAMING=str(home / "Roaming"),
                        LEE_SANDBOX_HOST_SSH=str(home / ".ssh"), LIMA_HOME=str(home / "lima"))
        for key in ("LEE_SANDBOX_LOCAL", "LEE_SANDBOX_ROAMING", "LEE_SANDBOX_HOST_SSH", "LIMA_HOME"):
            Path(isolated[key]).mkdir(mode=0o700)
        fixture = home / "PanelFixture"
        fixture.mkdir(mode=0o700)
        output = subprocess.check_output([str(gui)], cwd=home, env=isolated, timeout=90, text=True)
        check("Lee Sandbox NSOpenPanel visible, cancelled and dismissed" in output.splitlines(),
              "Native picker cancellation was not observed")
        check("WKWebView authenticated, hidden, restored, reconnected and stopped" in output,
              "macOS window lifecycle did not reach verified shutdown")
        roaming = home / "Roaming"
        check(json.loads((roaming / "desktop-settings.json").read_text())["close_behavior"] == "exit",
              "macOS close preference was not persisted")
        check(not (roaming / "leesandbox.lock").read_bytes().strip(b"\x00"),
              "macOS workbench did not clear its focus record")
        check(not any(fixture.iterdir()), "Folder picker changed its fixture")
        db = roaming / "state.db"
        check(db.is_file() and not db.is_symlink() and db.resolve().parent == roaming, "Missing isolated state DB")
        connection = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=2)
        try:
            check(not connection.execute("SELECT 1 FROM sandboxes LIMIT 1").fetchone(),
                  "Window test encountered a registered guest")
            check(not connection.execute("SELECT 1 FROM settings WHERE key GLOB 'directory_grants:*' "
                                         "OR key GLOB 'mounts:*' LIMIT 1").fetchone(),
                  "Cancelling the native picker created a grant or a mount")
        finally:
            connection.close()
        print("Verified WKWebView authentication, menu bar hide/restore, native folder cancellation "
              "without shares, reconnect and full exit")


def main(app, arch, version, commit):
    runtime = verify_resources(app, arch, version, commit)
    gui = app / "Contents/MacOS/LeeSandbox"
    with tempfile.TemporaryDirectory() as temporary:
        home = Path(temporary).resolve()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("LEE_", "LIMA_", "CODE_SANDBOX_"))}
        env.update(HOME=str(home), LEE_SANDBOX_LOCAL=str(home / "Local"),
                   LEE_SANDBOX_ROAMING=str(home / "Roaming"), LIMA_HOME=str(home / "lima"),
                   LEE_SANDBOX_HOST_SSH=str(home / ".ssh"))
        for key in ("LEE_SANDBOX_LOCAL", "LEE_SANDBOX_ROAMING", "LEE_SANDBOX_HOST_SSH", "LIMA_HOME"):
            Path(env[key]).mkdir(mode=0o700)
        def run(binary, *args):
            return subprocess.check_output([str(binary), *args], cwd=home, env=env, timeout=45, text=True)
        check(run(gui.parent / "sandbox", "version").strip() == version, "CLI version mismatch")
        run(runtime / "bin/limactl", "--version")
        for name, option in (("sing-box", "version"), ("mihomo", "-v"), ("xray", "version")):
            run(runtime / f"{name}-darwin-{arch}", option)
        headless(gui, env)
        if os.getenv("LEE_MAC_GUI_SMOKE") == "1":
            window_lifecycle(gui, env)
    print(f"Verified {arch} app, CLI, runtime, desktop API isolation and shutdown")


if __name__ == "__main__":
    main(Path(sys.argv[1]), *sys.argv[2:])
