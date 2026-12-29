#!/usr/bin/env bash
# Build the same sbx workbench as Windows on a native macOS runner.
# The default signature is ad hoc. No credentials, publication or notarization.
set -euo pipefail
trap 'echo "macOS build failed at line $LINENO, status $?" >&2' ERR
cd "$(dirname "$0")/.."
root="$(pwd -P)"
[[ "$(uname -s)" == Darwin ]] || { echo 'Run on macOS with Xcode Command Line Tools.' >&2; exit 1; }
case "$(uname -m)" in
  arm64)  arch=arm64; linux_arch=aarch64 ;;
  x86_64) arch=amd64; linux_arch=x86_64 ;;
  *) echo 'Unsupported macOS architecture' >&2; exit 1 ;;
esac
device=0
if [[ "${1:-}" == "--arm-device" && "$#" == 1 ]]; then
  # A Mac build host may have an x86 CPU. Build *only* ARM binaries for
  # the separate device test workflow. Never claim a native launch here.
  [[ "${GITHUB_REF_NAME:-}" == arm-device && "${GITHUB_ACTIONS:-}" == true ]] || exit 2
  device=1
  arch=arm64
  linux_arch=aarch64
  export CGO_CFLAGS="-arch arm64" CGO_LDFLAGS="-arch arm64"
elif [[ "$#" != 0 ]]; then
  echo 'Invalid macOS build option' >&2; exit 2
fi
export GOOS=darwin GOARCH="$arch" CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=13.0
# /usr/bin/clang resolves the developer directory and the macOS sysroot.
# Calling the Xcode toolchain binary directly loses the system header search path.
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export SDKROOT CC=/usr/bin/clang
printf '#include <stdlib.h>\n#include <pthread.h>\n' | "$CC" -x c -fsyntax-only -
version=$(tr -d '\r\n' < VERSION)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]] || { echo 'Invalid VERSION' >&2; exit 1; }
commit=$(git rev-parse HEAD)
lima=$(tr -d '\r\n' < internal/limaembed/lima-version)
if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo 'Build the committed source from a clean checkout.' >&2
  exit 1
fi
prefix="LeeSandbox-$version-macos-$arch"
mkdir -p dist
[[ ! -L dist ]] || { echo 'Refusing a linked dist directory' >&2; exit 1; }
stage=$(mktemp -d "$root/dist/.lee-macos.XXXXXXXX")
cleanup() {
  if [[ "$stage" == "$root/dist/.lee-macos."* && -d "$stage" && ! -L "$stage" ]]; then
    rm -rf -- "$stage"
  fi
}
trap cleanup EXIT
app="$stage/image/LeeSandbox.app"
bin="$app/Contents/MacOS"
res="$app/Contents/Resources"
runtime="$res/runtime-assets"
tools="$root/packaging/lee-macos"
mkdir -p "$bin" "$runtime/bin" "$runtime/share/lima"
python3 "$tools/bundle.py" prepare "$app" "$arch" "$version" "$commit"
python3 -B "$tools/test_chromium.py"
failed=0
browser="$app/Contents/Helpers/Chromium.app"
if python3 -B "$tools/chromium.py" "$app" "$arch"; then
  browser_sha=$(shasum -a 256 "$browser/Contents/MacOS/Chromium" | awk '{print $1}')
  [[ "$browser_sha" =~ ^[0-9a-f]{64}$ ]]
else
  # Keep the independent VM diagnostics available. Never sign or ship this build.
  failed=1
  browser_sha=""
fi
plutil -lint "$app/Contents/Info.plist"
iconutil -c icns "$stage/LeeSandbox.iconset" -o "$res/LeeSandbox.icns"

echo "Building Lee Sandbox $version ($arch) from $commit"
module=$(go list -m -f '{{.Path}}')
flags="-s -w -X $module/internal/sbx.BuildVersion=$version -X $module/internal/sbx.BuildCommit=$commit"
flags="$flags -X $module/internal/sbx.bundledChromiumSHA256=$browser_sha"
# Exercise the production launcher at its real relative bundle path. Keep
# this binary out of the signed bundle and out of both final archives.
if [[ "$device" == 0 ]]; then
  go test -mod=readonly -c -ldflags "$flags" -o "$bin/lee-browser.test" ./internal/sbx
fi
if [[ "$device" == 0 && "$failed" == 0 ]]; then
  LEE_TEST_BUNDLED_BROWSER=1 "$bin/lee-browser.test" -test.v -test.timeout=360s -test.run '^TestMacBundledBrowser' | tee "$stage/browser-check.log" || failed=1
  grep -q '^--- PASS: TestMacBundledBrowserLaunch ' "$stage/browser-check.log" || failed=1
  grep -q '^--- PASS: TestMacBundledBrowserDual ' "$stage/browser-check.log" || failed=1
  if [[ "${LEE_MAC_GUI_SMOKE:-0}" == 1 ]]; then
    grep -Eq '^[[:space:]]*--- PASS: TestMacBundledBrowserLaunch/WindowServer ' "$stage/browser-check.log" || failed=1
    grep -q '^--- PASS: TestMacBundledBrowserWebOnly ' "$stage/browser-check.log" || failed=1
  fi
fi
go build -trimpath -mod=readonly -ldflags "$flags" -o "$bin/LeeSandbox" ./cmd/leesandbox
go build -trimpath -mod=readonly -ldflags "$flags" -o "$bin/sandbox" ./cmd/sbx
lima_module=github.com/lima-vm/lima/v2
lima_flags="-s -w -X $lima_module/pkg/version.Version=$lima"
go build -trimpath -mod=readonly -ldflags "$lima_flags" -o "$runtime/bin/limactl" "$lima_module/cmd/limactl"
GOOS=linux CGO_ENABLED=0 go build -trimpath -mod=readonly -ldflags "$lima_flags" \
  -o "$runtime/share/lima/lima-guestagent.Linux-$linux_arch" "$lima_module/cmd/lima-guestagent"
GOOS=linux CGO_ENABLED=0 go build -trimpath -mod=readonly -ldflags '-s -w' \
  -o "$runtime/guestd-linux-$arch" ./cmd/sbx-guestd
cp scripts/sbx-guestd.service "$runtime/sbx-guestd.service"

# Sign nested native executables before hashing. Only the VM manager gets VZ.
sign=(codesign --force --sign "${LEE_MAC_SIGN_IDENTITY:--}")
target_cpu="$arch"
if [[ "$target_cpu" == amd64 ]]; then target_cpu=x86_64; fi
if [[ "${LEE_MAC_SIGN_IDENTITY:--}" != '-' ]]; then
  sign+=(--timestamp --options runtime)
fi
for exe in "$bin/LeeSandbox" "$bin/sandbox" "$runtime/bin/limactl" \
    "$runtime/sing-box-darwin-$arch" "$runtime/mihomo-darwin-$arch" "$runtime/xray-darwin-$arch"; do
  lipo "$exe" -verify_arch "$target_cpu"
  [[ "$exe" != "$bin/LeeSandbox" ]] || continue
  if [[ "$exe" == "$runtime/bin/limactl" ]]; then
    "${sign[@]}" --entitlements third_party/lima/vz.entitlements "$exe"
  else
    "${sign[@]}" "$exe"
  fi
  codesign --verify --strict "$exe"
done
if [[ "$device" == 0 && "${LEE_TEST_MAC_GUEST:-0}" == 1 ]]; then
  "$bin/lee-browser.test" -test.v -test.timeout=27m -test.run '^TestMacLimaInstalledRuntime$' | tee "$stage/lima-check.log"
  grep -q '^--- PASS: TestMacLimaInstalledRuntime ' "$stage/lima-check.log"
  if [[ "${LEE_TEST_VZ:-0}" == 1 ]]; then
    grep -Eq '^[[:space:]]*--- PASS: TestMacLimaInstalledRuntime/LiveBoot ' "$stage/lima-check.log"
  fi
fi
[[ "$failed" == 0 ]] || { echo 'Browser verification failed. No package produced.' >&2; exit 1; }
rm -f -- "$bin/lee-browser.test"
python3 "$tools/bundle.py" record "$app" "$arch" "$version" "$commit"
"${sign[@]}" "$app"
codesign --verify --deep --strict --verbose=2 "$app"
if [[ "$device" == 0 ]]; then
  python3 "$tools/smoke.py" "$app" "$arch" "$version" "$commit"
fi

# Verify the archives before publishing either output to dist.
echo "Creating and extracting the release ZIP"
ditto -c -k --keepParent "$app" "$stage/$prefix.zip"
ditto -x -k "$stage/$prefix.zip" "$stage/recheck"
echo "Verifying ZIP signatures and excluding the test executable"
codesign --verify --deep --strict "$stage/recheck/LeeSandbox.app"
codesign --verify --deep --strict "$stage/recheck/LeeSandbox.app/Contents/Helpers/Chromium.app"
test ! -e "$stage/recheck/LeeSandbox.app/Contents/MacOS/lee-browser.test"
ln -s /Applications "$stage/image/Applications"
cat > "$stage/image/安装说明 - Install.txt" <<'EOF'
Lee Sandbox  ·  macOS

将 LeeSandbox 拖到 Applications 文件夹，复制完成后推出磁盘映像。
从“应用程序”打开 LeeSandbox，按工作台引导完成初始化。
更新前请先保存工作，从菜单栏退出 Lee Sandbox，再替换原应用。
共享文件夹时，请核对目录和读写权限。默认只读。

Drag LeeSandbox to Applications, then eject this disk image.
Open LeeSandbox from Applications and follow the setup steps.
To update, save your work, quit Lee Sandbox from the menu bar and replace the app.
Check the folder and its access mode before sharing. New shares are read-only by default.
EOF
echo "Creating and validating the installation image"
if [[ "$device" == 1 ]]; then
  printf '\nApple Silicon 真机测试包。未公证，尚未完成真机验收。\nApple Silicon device test build. Not notarized. On-device validation pending.\n' >> "$stage/image/安装说明 - Install.txt"
  python3 -B "$tools/arm_device.py" "$stage/$prefix.dmg" "$stage/recheck/LeeSandbox.app" "$version" "$commit"
else
  python3 -B "$tools/verify_install.py" "$stage/$prefix.dmg" "$stage/recheck/LeeSandbox.app" "$arch" "$version" "$commit"
fi
(
  cd "$stage"
  shasum -a 256 "$prefix.dmg" "$prefix.zip" > "$prefix-SHA256SUMS.txt"
  shasum -a 256 -c "$prefix-SHA256SUMS.txt"
)
mv "$stage/$prefix.dmg" "$stage/$prefix.zip" "$stage/$prefix-SHA256SUMS.txt" dist/
echo "Verified dist/$prefix.dmg and dist/$prefix.zip"
