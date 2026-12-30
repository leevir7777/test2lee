"""One-shot fixture for disposable hosted GUI tests. Never part of the app."""
import os
from pathlib import Path
import platform
import secrets
import subprocess
import tempfile


def main():
    env = os.environ
    if (env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or env.get("GITHUB_REF_NAME") not in {"arm-desktop-store", "arm-compat-store", "arm-compare-store"}
            or platform.system() != "Darwin" or platform.machine() != "arm64"):
        raise SystemExit("Disposable Apple Silicon runner required")
    tmp = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    probe = tmp / "lee-login-evidence"
    binary = tmp / "DesktopTest/MacOS/check"
    combined = env["GITHUB_REF_NAME"] == "arm-compare-store"
    if combined and env.get("LEE_COMPARE_RELEASE") not in {"current", "historical"}:
        raise SystemExit("Select a pinned release")
    if env["GITHUB_REF_NAME"] == "arm-compat-store" or (combined and env["LEE_COMPARE_RELEASE"] == "historical"):
        binary = binary.with_name("check-compat")

    def test():
        def auth():
            result = subprocess.check_output([str(probe), "authorization-state"], timeout=15).strip()
            return result.decode() if result in (b"present", b"absent") else "unavailable"

        starting = auth()
        print("System authorization before launch:", starting, flush=True)
        if starting != "absent":
            print("An independent UI baseline could not be established. No client launched.", flush=True)
            return 1
        status = subprocess.call([str(binary), "-test.timeout=12m", "-test.count=1", "-test.v",
                                  "-test.run", "^TestMacDesktopOfficial$/^(Workbench|NativeProxy)$"])
        print("System authorization after exit:", auth(), flush=True)
        return status

    def state():
        result = subprocess.check_output([str(probe), "default-store-state"], timeout=15)
        return result.strip()

    def security(*args):
        try:
            result = subprocess.run(["/usr/bin/security", *args], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=20, check=False)
        except (OSError, subprocess.SubprocessError):
            raise SystemExit("User store unavailable: " + args[0]) from None
        if result.returncode:
            raise SystemExit("User store operation failed: " + args[0])
        return result.stdout

    def resolve(name):
        return Path(os.fsdecode(name.strip().strip(b'"'))).resolve(strict=True)

    def current():
        return resolve(security("default-keychain", "-d", "user"))

    def search():
        return [resolve(v) for v in security("list-keychains", "-d", "user").splitlines() if v.strip()]

    initial = state()
    if initial == b"available":
        print("Default test store already available. No settings changed.", flush=True)
        return test()
    if initial != b"locked":
        raise SystemExit("Unable to confirm default store lock. No settings changed.")
    original, before = current(), search()
    if not before or original not in before:
        raise SystemExit("Unexpected store inventory. No settings changed.")
    print("Default store locked. Using a new empty CI-only user store.", flush=True)
    with tempfile.TemporaryDirectory(prefix="lee-store-", dir=tmp) as work:
        path = Path(work) / "desktop.keychain-db"
        try:
            secret = secrets.token_hex(32)
            security("create-keychain", "-p", secret, path)
            security("unlock-keychain", "-p", secret, path)
            del secret
            security("list-keychains", "-d", "user", "-s", path)
            security("default-keychain", "-d", "user", "-s", path)
            if current() != path or search() != [path] or state() != b"available":
                raise SystemExit("Temporary store could not be confirmed")
            return test()
        finally:
            security("list-keychains", "-d", "user", "-s", *before)
            security("default-keychain", "-d", "user", "-s", original)
            if current() != original or search() != before:
                raise SystemExit("Runner settings restoration could not be verified")
            if path.is_file() and not path.is_symlink():
                security("delete-keychain", path)
            if path.exists() or current() != original or search() != before:
                raise SystemExit("Runner cleanup could not be verified")
            print("Original user default and search list restored. Temporary store removed.", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
