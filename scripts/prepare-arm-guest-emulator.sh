#!/usr/bin/env bash
# GitHub macOS host only. Build just the two tools used to test the Linux
# guest. These are disposable CI tools and never enter the application.
set -euo pipefail
[[ "$(uname -s)" == Darwin && "$(id -u)" != 0 && "${GITHUB_ACTIONS:-}" == true ]]
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}"
work="$(mktemp -d "$RUNNER_TEMP/lee-arm-emulator.XXXXXXXX")"
cd "$work"
mkdir -p bin share/qemu
fetch() {
  /usr/bin/curl -q --fail --silent --show-error --location --retry 3 --connect-timeout 20 \
    --max-time 300 --max-filesize 268435456 --proto '=https' --proto-redir '=https' -o "$2" "$1"
  echo "$3  $2" | shasum -a 256 -c -
}

# Avoid a Homebrew upgrade on the host. Its existing glib, zlib and
# pkgconf are sufficient. Pin Ninja too when the image has no build tool.
command -v pkg-config
pkg-config --modversion glib-2.0 gthread-2.0
if ! command -v ninja >/dev/null; then
  fetch https://github.com/ninja-build/ninja/releases/download/v1.13.2/ninja-mac.zip ninja.zip \
    c99048673aa765960a99cf10c6ddb9f1fad506099ff0a0e137ad8960a88f321b
  /usr/bin/unzip -p ninja.zip ninja > bin/ninja
  chmod 755 bin/ninja
fi
export PATH="$work/bin:$PATH"
ninja --version

fetch https://download.qemu.org/qemu-11.2.0.tar.xz qemu.tar.xz \
  baae6eac4a6dbeffaff194e23f0fe7f72514480071bb2d0f0e9b70c3b4aaded5
tar -xf qemu.tar.xz
# QEMU records this libfdt commit in dtc.wrap, but the source archive
# does not carry the checkout. Verify its upstream archive independently.
fetch https://codeload.github.com/dgibson/dtc/tar.gz/b6910bec11614980a21e46fbccc35934b671bd81 dtc.tar.gz \
  e115f987eec23a1ba25150a46ced1675de3716072d3b4905afb3a9cda0f007c7
cd qemu-11.2.0
grep -Fxq 'revision = b6910bec11614980a21e46fbccc35934b671bd81' subprojects/dtc.wrap
mkdir subprojects/dtc
tar -xzf "$work/dtc.tar.gz" --strip-components 1 -C subprojects/dtc
# QEMU ships its Meson and QMP wheels. Provide the remaining build
# prerequisites in the same local wheelhouse for offline configure.
wheel() {
  fetch "https://files.pythonhosted.org/packages/$1/$2" "python/wheels/$2" "$3"
}
wheel 94/b8/f1f62a5e3c0ad2ff1d189590bfa4c46b4f3b6e49cef6f26c6ee4e575394d setuptools-80.10.2-py3-none-any.whl \
  95b30ddfb717250edb492926c92b5221f7ef3fbcc2b07579bcd4a27da21d0173
wheel 5d/95/6b5cb3461ea5673ba0995989746db58eb18b91b54dbf331e72f569540946 pip-26.1.2-py3-none-any.whl \
  382ff9f685ee3bc25864f820aa50505825f10f5458ffff07e30a6d96e5715cab
wheel 0b/2c/87f3254fd8ffd29e4c02732eee68a83a1d3c346ae39bc6822dcbcb697f2b wheel-0.45.1-py3-none-any.whl \
  708e7481cc80179af0e556bbf0cc00b8444c7321e2700b8d8580231d13017248
wheel 7a/c2/920ef838e2f0028c8262f16101ec09ebd5969864e5a64c4c05fad0617c56 packaging-26.1-py3-none-any.whl \
  5d9c0669c6285e491e0ced2eee587eaf67b670d94a19e94e3984a481aba6802f
export PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_FIND_LINKS="$PWD/python/wheels"
./configure --prefix="$work" --target-list=aarch64-softmmu --without-default-features \
  --disable-download --disable-docs --disable-werror --enable-tcg --enable-tools --enable-fdt=internal \
  --extra-cflags="-O1 -g0"
ninja -C build -j 4 qemu-system-aarch64 qemu-img
install -m 0755 build/qemu-system-aarch64 build/qemu-img "$work/bin/"
for flash in edk2-aarch64-code.fd edk2-aarch64-vars.fd; do
  if [[ -f "pc-bios/$flash.bz2" ]]; then
    bzip2 -dc "pc-bios/$flash.bz2" > "$work/share/qemu/$flash"
  else
    cp "pc-bios/$flash" "$work/share/qemu/$flash"
  fi
done

cd "$work"
python3 -I -S - <<'PY'
import json
from pathlib import Path
import subprocess
for flash in ["edk2-aarch64-code.fd", "edk2-aarch64-vars.fd"]:
    if (Path("share/qemu") / flash).stat().st_size != 64 << 20:
        raise SystemExit("Unexpected ARM firmware size")
subprocess.run(["bin/qemu-img", "create", "-f", "qcow2", "smoke.qcow2", "32M"], check=True)
cmd = ["bin/qemu-system-aarch64", "-machine", "virt", "-accel", "tcg", "-cpu", "max",
       "-nodefaults", "-no-user-config", "-nic", "none", "-display", "none",
       "-serial", "none", "-monitor", "none", "-device", "virtio-rng-pci",
       "-drive", "if=none,id=os,format=qcow2,file=smoke.qcow2",
       "-device", "virtio-blk-pci,drive=os", "-S", "-qmp", "stdio"]
messages = "".join(json.dumps(dict(execute=x)) + "\n" for x in ("qmp_capabilities", "query-status", "quit"))
result = subprocess.run(cmd, input=messages, stdout=subprocess.PIPE, text=True, timeout=30, check=True)
if not any(json.loads(line).get("return", {}).get("status") == "prelaunch"
           for line in result.stdout.splitlines()):
    raise SystemExit("The emulator did not initialize an offline ARM guest")
PY
qemu-system-aarch64 --version
echo "$work/bin" >> "$GITHUB_PATH"
