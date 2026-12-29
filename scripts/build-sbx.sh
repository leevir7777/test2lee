#!/usr/bin/env bash
# build-sbx.sh builds the Lee Sandbox Windows deliverable in Code Sandbox's
# layout under dist/LeeSandbox, and a zip of it:
#
#   LeeSandbox.exe                         the desktop program (GUI, no console)
#   sandbox.exe                            the command line (cmd/sbx)
#   sandbox.cmd, claude-sandbox.cmd        main and Claude CLI entry points
#   runtime-assets/sing-box-windows-amd64.exe
#   runtime-assets/mihomo-windows-amd64.exe   the Clash kernel (optional)
#   runtime-assets/guestd-linux-amd64      the guest agent, cross-compiled here
#   runtime-assets/sbx-guestd.service
#
# sing-box comes from SINGBOX_BIN when set; otherwise the official sing-box
# v1.13.14 release (the version Code Sandbox ships) is downloaded and the
# Windows amd64 executable is taken out of its zip.
#
# mihomo comes from MIHOMO_BIN, else a mihomo.exe already in the repository
# (mihomo.exe or _output/proxy-core/mihomo.exe), else the official v1.19.33
# release — the version cage pins. Without it only the sing-box kernel works.
#
# Usage: scripts/build-sbx.sh            (from anywhere inside the repository)
# Env:   SINGBOX_BIN=<path to sing-box.exe>   skip the download
#        MIHOMO_BIN=<path to mihomo.exe>      skip the copy/download
#        SBX_VERSION=<version>                installer version (default: VERSION file)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GIT_COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"

SINGBOX_VERSION="1.13.19"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-windows-amd64.zip"
DIST="$ROOT/dist"
OUT="$DIST/LeeSandbox"
ASSETS="$OUT/runtime-assets"
WORK="$DIST/.build"

log() { printf '[build-sbx] %s\n' "$*"; }

command -v go >/dev/null 2>&1 || { echo "go toolchain not found on PATH" >&2; exit 1; }

verify_download() {
  printf '%s  %s\n' "$2" "$1" | sha256sum -c -
}
VERSION="${SBX_VERSION:-}"
if [ -z "$VERSION" ]; then
  VERSION="$(tr -d '[:space:]' < VERSION 2>/dev/null || true)"
fi
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "Invalid VERSION" >&2; exit 1; }
[[ ! -L "$DIST" && ! -L "$WORK" && ! -L "$OUT" ]] || { echo 'Refusing a symlinked build directory' >&2; exit 1; }

# F09: optional out-of-band trusted release public keys. This is the PUBLIC
# verification set only (release-trust.json). The Ed25519 signing private key
# is never read here, never embedded and never committed. The JSON must be a
# single compact line, e.g. {"keys":[{"key_id":"...","public_key_hex":"..."}]}.
TRUST_LDFLAGS=""
if [ -n "${LEE_RELEASE_TRUST_FILE:-}" ]; then
  [ -f "$LEE_RELEASE_TRUST_FILE" ] || { echo "LEE_RELEASE_TRUST_FILE not found: $LEE_RELEASE_TRUST_FILE" >&2; exit 1; }
  TRUST_JSON="$(tr -d '\r\n' < "$LEE_RELEASE_TRUST_FILE")"
  case "$TRUST_JSON" in
    *'"public_key_hex"'*) ;;
    *) echo "LEE_RELEASE_TRUST_FILE must be a release-trust.json with public_key_hex" >&2; exit 1 ;;
  esac
  log "injecting trusted release public key set (${#TRUST_JSON} bytes)"
  TRUST_LDFLAGS="-X github.com/leevir7777/Lee-sandbox/internal/sbx.TrustedReleaseKeysJSON=$TRUST_JSON"
fi

case "${LEE_RELEASE_MODE:-development}" in
  production)
    if [ -z "$TRUST_LDFLAGS" ]; then echo "Production requires release keys" >&2; exit 1; fi
    TRUST_LDFLAGS="$TRUST_LDFLAGS -X github.com/leevir7777/Lee-sandbox/internal/sbx.releaseMode=production"
    ;;
  development) ;;
  *) echo "Invalid LEE_RELEASE_MODE" >&2; exit 1 ;;
esac

log "cleaning $OUT"
rm -rf "$OUT" "$WORK"
rm -f "$DIST/LeeSandbox-$VERSION-setup.exe" "$DIST/LeeSandbox.zip"
mkdir -p "$OUT" "$ASSETS" "$WORK"

log "building sandbox.exe (cmd/sbx)"
LDFLAGS="-s -w -X github.com/leevir7777/Lee-sandbox/internal/sbx.BuildVersion=$VERSION -X github.com/leevir7777/Lee-sandbox/internal/sbx.BuildCommit=$GIT_COMMIT $TRUST_LDFLAGS"
CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/sandbox.exe" ./cmd/sbx

log "building LeeSandbox.exe (cmd/leesandbox, windowsgui)"
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -H=windowsgui -X github.com/leevir7777/Lee-sandbox/internal/sbx.BuildVersion=$VERSION -X github.com/leevir7777/Lee-sandbox/internal/sbx.BuildCommit=$GIT_COMMIT $TRUST_LDFLAGS" -o "$OUT/LeeSandbox.exe" ./cmd/leesandbox

log "cross-compiling guest agent (cmd/sbx-guestd, linux/amd64)"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$ASSETS/guestd-linux-amd64" ./cmd/sbx-guestd

log "copying scripts/sbx-guestd.service"
cp scripts/sbx-guestd.service "$ASSETS/sbx-guestd.service"

log "copying the license (the installer shows it)"
cp LICENSE "$OUT/LICENSE.txt"

log "writing sandbox.cmd and claude-sandbox.cmd"
# cmd.exe reads CRLF line endings most reliably; the wrappers are ASCII only.
printf '@echo off\r\n"%%~dp0sandbox.exe" %%*\r\n' > "$OUT/sandbox.cmd"
while IFS= read -r line; do printf '%s\r\n' "$line"; done < scripts/claude-sandbox.cmd > "$OUT/claude-sandbox.cmd"

if [ -n "${SINGBOX_BIN:-}" ]; then
  [ -f "$SINGBOX_BIN" ] || { echo "SINGBOX_BIN=$SINGBOX_BIN does not exist" >&2; exit 1; }
  log "copying sing-box from SINGBOX_BIN=$SINGBOX_BIN"
  cp "$SINGBOX_BIN" "$ASSETS/sing-box-windows-amd64.exe"
else
  ZIP="$WORK/sing-box-$SINGBOX_VERSION-windows-amd64.zip"
  log "downloading sing-box v$SINGBOX_VERSION"
  curl -L --fail --retry 3 --connect-timeout 20 -o "$ZIP" "$SINGBOX_URL"
  verify_download "$ZIP" e011a4def2f5e2b143ed54adb2b1a20a6be407806ab4442f3667f1dd817a2c8d
  log "extracting sing-box.exe"
  if command -v unzip >/dev/null 2>&1; then
    unzip -q -o "$ZIP" -d "$WORK/sing-box"
  else
    # Fall back to the Windows shell's Expand-Archive where unzip is absent.
    powershell.exe -NoProfile -NonInteractive -Command \
      "Expand-Archive -LiteralPath '$(cygpath -w "$ZIP")' -DestinationPath '$(cygpath -w "$WORK/sing-box")' -Force"
  fi
  FOUND="$(find "$WORK/sing-box" -type f -iname 'sing-box.exe' | head -n 1)"
  [ -n "$FOUND" ] || { echo "sing-box.exe not found inside the downloaded zip" >&2; exit 1; }
  cp "$FOUND" "$ASSETS/sing-box-windows-amd64.exe"
fi

MIHOMO_VERSION="$(node -p 'require("./packaging/proxy-core.json").version.slice(1)')"
MIHOMO_DIGEST="$(node -p 'require("./packaging/proxy-core.json").assets["windows-amd64"].sha256')"
MIHOMO_URL="https://github.com/MetaCubeX/mihomo/releases/download/v${MIHOMO_VERSION}/mihomo-windows-amd64-compatible-v${MIHOMO_VERSION}.zip"
if [ -n "${MIHOMO_BIN:-}" ]; then
  [ -f "$MIHOMO_BIN" ] || { echo "MIHOMO_BIN=$MIHOMO_BIN does not exist" >&2; exit 1; }
  log "copying mihomo from MIHOMO_BIN=$MIHOMO_BIN"
  cp "$MIHOMO_BIN" "$ASSETS/mihomo-windows-amd64.exe"
else
  LOCAL_MIHOMO=""
  for c in "$ROOT/mihomo.exe" "$ROOT/_output/proxy-core/mihomo.exe"; do
    [ -f "$c" ] && { LOCAL_MIHOMO="$c"; break; }
  done
  if [ -n "$LOCAL_MIHOMO" ]; then
    log "copying mihomo from $LOCAL_MIHOMO"
    cp "$LOCAL_MIHOMO" "$ASSETS/mihomo-windows-amd64.exe"
  else
    ZIP="$WORK/mihomo-windows-amd64.zip"
    log "downloading mihomo v$MIHOMO_VERSION"
    if curl -L --fail --retry 3 --connect-timeout 20 -o "$ZIP" "$MIHOMO_URL"; then
      verify_download "$ZIP" "$MIHOMO_DIGEST"
      if command -v unzip >/dev/null 2>&1; then
        unzip -q -o "$ZIP" -d "$WORK/mihomo"
      else
        powershell.exe -NoProfile -NonInteractive -Command \
          "Expand-Archive -LiteralPath '$(cygpath -w "$ZIP")' -DestinationPath '$(cygpath -w "$WORK/mihomo")' -Force"
      fi
      FOUND="$(find "$WORK/mihomo" -type f -iname 'mihomo*.exe' | head -n 1)"
      [ -n "$FOUND" ] || { echo "mihomo.exe not found inside the downloaded zip" >&2; exit 1; }
      cp "$FOUND" "$ASSETS/mihomo-windows-amd64.exe"
    else
      echo 'Unable to obtain the pinned mihomo archive' >&2; exit 1
    fi
  fi
fi

# Xray-core：VLESS / REALITY 节点必须由 Xray 内核握手（新版 REALITY 服务端要求
# 客户端版本 >= 26.3.27，mihomo / sing-box 会被静默回落）。
XRAY_LOCAL="$ROOT/xray.exe"
if [ -f "$XRAY_LOCAL" ]; then
  cp "$XRAY_LOCAL" "$ASSETS/xray-windows-amd64.exe"
elif [ -n "${XRAY_BIN:-}" ] && [ -f "$XRAY_BIN" ]; then
  cp "$XRAY_BIN" "$ASSETS/xray-windows-amd64.exe"
else
  log "downloading xray-core v26.12.22"
  XZIP="$WORK/xray-windows-64.zip"
  curl -L --fail --retry 3 --connect-timeout 20 -o "$XZIP" "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip"
  verify_download "$XZIP" 911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d
  unzip -q -o "$XZIP" -d "$WORK/xray"
  [ -f "$WORK/xray/xray.exe" ] || { echo "xray.exe not found inside the downloaded zip" >&2; exit 1; }
  cp "$WORK/xray/xray.exe" "$ASSETS/xray-windows-amd64.exe"
fi
[ -f "$ASSETS/xray-windows-amd64.exe" ] || { echo "xray-windows-amd64.exe missing: VLESS REALITY nodes cannot work" >&2; exit 1; }

# Build provenance (F02/F07): every release records the source commit, whether
# the tree was dirty, and the SHA-256 + size of every shipped runtime asset.
if [ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no 2>/dev/null || true)" ]; then GIT_DIRTY=true; else GIT_DIRTY=false; fi
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
GO_VERSION="$(go version | sed 's/"/\\"/g')"
sha_of() { sha256sum "$1" | awk '{print $1}'; }
size_of() { wc -c < "$1" | tr -d '[:space:]'; }
log "writing runtime-assets/manifest.json and build-info.json"
{
  printf '{\n  "schema": 1,\n  "version": "%s",\n  "build_id": "%s-%s",\n  "files": [\n' \
    "$VERSION" "$GIT_COMMIT" "$BUILT_AT"
  FIRST=1
  for f in "$ASSETS"/*; do
    [ -f "$f" ] || continue
    NAME="$(basename "$f")"
    [ "$NAME" = "manifest.json" ] && continue
    if [ "$FIRST" -eq 1 ]; then FIRST=0; else printf ',\n'; fi
    printf '    {"path": "runtime-assets/%s", "sha256": "%s", "size": %s}' \
      "$NAME" "$(sha_of "$f")" "$(size_of "$f")"
  done
  printf '\n  ]\n}\n'
} > "$ASSETS/manifest.json"
{
  printf '{\n  "version": "%s",\n  "git_commit": "%s",\n  "git_dirty": %s,\n  "built_at": "%s",\n  "go_version": "%s",\n  "goos": "windows",\n  "goarch": "amd64",\n  "manifest": "runtime-assets/manifest.json",\n  "manifest_sha256": "%s"\n}\n' \
    "$VERSION" "$GIT_COMMIT" "$GIT_DIRTY" "$BUILT_AT" "$GO_VERSION" "$(sha_of "$ASSETS/manifest.json")"
} > "$OUT/build-info.json"

# P0-05: complete immutable release manifest. It intentionally has no
# signature field yet: the updater verifies size/SHA-256 against this manifest
# and build-info, but does not claim cryptographic publisher authentication.
log "writing update-manifest.json"
{
  printf '{\n  "schema": 1,\n  "version": "%s",\n  "git_commit": "%s",\n  "files": [\n' "$VERSION" "$GIT_COMMIT"
  FIRST=1
  while IFS= read -r -d '' f; do
    REL="${f#"$OUT"/}"
    [ "$REL" = "update-manifest.json" ] && continue
    if [ "$FIRST" -eq 1 ]; then FIRST=0; else printf ',\n'; fi
    printf '    {"path": "%s", "sha256": "%s", "size": %s}' \
      "$REL" "$(sha_of "$f")" "$(size_of "$f")"
  done < <(find "$OUT" -type f ! -name 'update-manifest.json' -print0 | sort -z)
  printf '\n  ]\n}\n'
} > "$OUT/update-manifest.json"

log "zipping $OUT"
rm -f "$DIST/LeeSandbox.zip"
# No zip tool is assumed: the Windows shell's Compress-Archive makes the
# archive, with the LeeSandbox folder as its top-level directory.
powershell.exe -NoProfile -NonInteractive -Command \
  "Compress-Archive -LiteralPath '$(cygpath -w "$OUT")' -DestinationPath '$(cygpath -w "$DIST/LeeSandbox.zip")' -Force"

rm -rf "$WORK"

log "layout:"
(cd "$DIST" && find LeeSandbox -type f | sort | sed 's/^/  /')
if [ "${LEE_SKIP_NSIS:-}" = 1 ]; then
  log "deferring NSIS to scripts/package-lee-windows.ps1"
elif command -v makensis >/dev/null 2>&1; then
  # 安装包：0.2.7-rc -> VERSION_NUMERIC 0.2.7.0（VIProductVersion 要四段纯数字）。
  NUM="$(printf '%s' "$VERSION" | sed 's/[^0-9.].*$//')"
  case "$NUM" in *.*.*) NUM="$NUM.0" ;; esac
  log "building installer $DIST/LeeSandbox-$VERSION-setup.exe"
  rm -f "$DIST/LeeSandbox-$VERSION-setup.exe"
  makensis "-DAPP_DIR=$(cygpath -w "$OUT")" "-DVERSION=$VERSION" "-DVERSION_NUMERIC=$NUM" \
    "-DOUTPUT_FILE=$(cygpath -w "$DIST/LeeSandbox-$VERSION-setup.exe")" "$ROOT/packaging/windows/Sbx.nsi"
  [ -s "$DIST/LeeSandbox-$VERSION-setup.exe" ] || { echo "makensis produced no installer" >&2; exit 1; }
else
  echo "makensis not found; cannot produce the release installer" >&2
  exit 1
fi

log "version $VERSION; installer: packaging/windows/Sbx.nsi (APP_DIR=$OUT)"
log "done: $DIST/LeeSandbox.zip"
