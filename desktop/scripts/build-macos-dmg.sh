#!/usr/bin/env bash
# Week 12 (Member 3): builds the macOS DMG for the desktop app.
#
#     bash desktop/scripts/build-macos-dmg.sh
#
# Output: target/aarch64-apple-darwin/release/bundle/dmg/QryptVPN_<version>_aarch64.dmg
#
# The macOS counterpart of build-installer.ps1. Why this is more than
# `npm run tauri build`:
#   - The tunnel needs userspace WireGuard on the target Mac, which has no
#     Homebrew or WireGuard app. wireguard-go (MIT) is built here from a
#     pinned, checksummed upstream release and bundled next to the app's
#     binary (Contents/MacOS/wireguard-go). The root helper in
#     src-tauri/src/macos_helper.rs runs it; `wg` and `wg-quick` are not
#     needed (the helper speaks WireGuard's UAPI socket itself).
#   - tauri.macos-dmg.conf.json adds the .app/.dmg targets, wireguard-go as
#     an external binary, and ad-hoc signing. It is only passed here, so
#     `npm run tauri dev` and the Windows build don't need any of it.
#
# Apple Silicon only (aarch64): ONNX Runtime, which the RL policy runs on,
# has no prebuilt x86_64-apple-darwin library for the `ort` version core
# pins (ort-sys 2.0.0-rc.15's dist.tsv), so an Intel build would mean
# building ONNX Runtime from source.
#
# Signing is ad hoc (no Apple Developer ID, so no notarization): the first
# launch of a downloaded copy is blocked by Gatekeeper once. See
# desktop/MACOS.md for the one-time bypass.
#
# Needs: Xcode command line tools, Rust (aarch64-apple-darwin), Go >= 1.23,
# Node/npm. Run on an Apple Silicon Mac or a macos-15 GitHub runner.

set -euo pipefail

WG_GO_VERSION=0.0.20250522
WG_GO_SHA256=c7eeffb13e5eb43b93e54a21d78dd71414771af9e07112da5275690493695c9c
TARGET=aarch64-apple-darwin

desktop="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(dirname "$desktop")"
tauri="$desktop/src-tauri"
stage="$tauri/macos-bin"
wg_go="$stage/wireguard-go-$TARGET"

[[ "$(uname -s)" == Darwin ]] || { echo "build-macos-dmg.sh runs on macOS only" >&2; exit 1; }

echo "1/3 wireguard-go $WG_GO_VERSION ..."
mkdir -p "$stage"
if [[ -x "$wg_go" && "$(cat "$stage/VERSION" 2>/dev/null)" == "$WG_GO_VERSION" ]]; then
    echo "   already built: $wg_go"
else
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    tarball="wireguard-go-$WG_GO_VERSION.tar.xz"
    curl -fsSL -o "$work/$tarball" "https://git.zx2c4.com/wireguard-go/snapshot/$tarball"
    echo "$WG_GO_SHA256  $work/$tarball" | shasum -a 256 -c - >/dev/null \
        || { echo "checksum mismatch for $tarball" >&2; exit 1; }
    tar -C "$work" -xf "$work/$tarball"
    (
        cd "$work/wireguard-go-$WG_GO_VERSION"
        CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$wg_go" .
    )
    echo "$WG_GO_VERSION" > "$stage/VERSION"
    echo "   built: $wg_go ($(du -h "$wg_go" | cut -f1))"
fi

echo "2/3 frontend dependencies ..."
cd "$desktop"
[[ -d node_modules ]] || npm ci

echo "3/3 building the app and the DMG (ad-hoc signed) ..."
# CI=true makes Tauri's DMG step skip the Finder window-layout AppleScript,
# which needs a logged-in GUI session (and an Automation permission locally).
CI=true npx tauri build --target "$TARGET" --bundles app,dmg --config src-tauri/tauri.macos-dmg.conf.json

bundle="$repo/target/$TARGET/release/bundle"
app="$bundle/macos/QryptVPN.app"
echo
codesign --verify --deep --strict --verbose=2 "$app"
for dmg in "$bundle"/dmg/*.dmg; do
    echo "DMG: $dmg ($(du -h "$dmg" | cut -f1))"
done
