"""One-shot fixture for disposable hosted GUI tests. Never part of the app."""
import os
from pathlib import Path
import platform
import secrets
import subprocess
import tempfile
import time


def main():
    env = os.environ
    if (env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or env.get("GITHUB_REF_NAME") not in {"arm-desktop-store", "arm-compat-store", "arm-compare-store", "arm-home-store"}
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
    if env["GITHUB_REF_NAME"] == "arm-home-store":
        binary = binary.with_name("check-home")
        print("Hosted account HOME comparison. Separate app profiles and proxy endpoints retained.", flush=True)

    def test():
        def auth():
            result = subprocess.check_output([str(probe), "authorization-state"], timeout=15).strip()
            return result.decode() if result in (b"present", b"absent") else "unavailable"

        starting = auth()
        print("System authorization before launch:", starting, flush=True)
        if starting != "absent":
            print("An independent UI baseline could not be established. No client launched.", flush=True)
            return 1
        # Workbench is the only launch in this fixture. A pending macOS
        # authorization dialog must never become another test's baseline.
        begin = time.monotonic()
        status = subprocess.call([str(binary), "-test.timeout=12m", "-test.count=1", "-test.v",
                                  "-test.run", "^TestMacDesktopOfficial$/^Workbench$"])
        final = auth()
        print("System authorization after exit:", final, flush=True)
        if status and final == "present":
            # Only count predefined operating-system event classes in the
            # test interval. No dialog, client, or keychain contents.
            seconds = min(200, max(1, int(time.monotonic() - begin)))
            for label, terms in [
                ("store interaction", ["keychain", "SecItem", "SecKey", "KeychainAuth"]),
                ("administrative authorization", ["system.privilege.admin", "authenticate-admin",
                                                  "install-helper", "install-software"]),
                ("code approval", ["developer tools", "DeveloperTool", "system.run"]),
                ("privacy authorization", ["kTCCService", "accessibility"]),
                ("store creation", ["create keychain", "create a keychain", "new keychain"]),
                ("store unavailable", ["keychain not found", "no keychain", "keychain does not exist"]),
                ("store lock", ["unlock keychain", "unlock the keychain", "locked keychain"]),
            ]:
                event = " OR ".join(f'eventMessage CONTAINS[c] "{s}"' for s in terms)
                query = ('process IN {"SecurityAgent", "authd", "SecurityAgentHelper"} AND (' + event + ')')
                try:
                    with subprocess.Popen(["/usr/bin/log", "show", "--last", f"{seconds}s",
                                           "--style", "ndjson", "--info", "--predicate", query],
                                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as logs:
                        try:
                            with subprocess.Popen(["/usr/bin/grep", "-c", '"eventMessage"'], stdin=logs.stdout,
                                                  stdout=subprocess.PIPE) as tally:
                                try:
                                    count = tally.communicate(timeout=6)[0].strip()
                                finally:
                                    if tally.poll() is None:
                                        tally.kill()
                            valid = logs.wait(timeout=2) == 0 and tally.returncode in (0,1)
                            print(label, int(count) if valid else "unknown", flush=True)
                        finally:
                            if logs.poll() is None:
                                logs.kill()
                except (ValueError, OSError, subprocess.SubprocessError):
                    print(label, "unknown", flush=True)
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
    if initial not in (b"available", b"locked"):
        raise SystemExit("Unable to confirm default store state. No settings changed.")
    original, before = current(), search()
    if not before or original not in before:
        raise SystemExit("Unexpected store inventory. No settings changed.")
    print("Initial state:", initial.decode(), "Using a new empty CI-only user store.", flush=True)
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
            print("Verified the new empty user store is the only selected store.", flush=True)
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
