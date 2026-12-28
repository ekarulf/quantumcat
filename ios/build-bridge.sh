#!/bin/bash
# Run once per target SDK, and again after changing Go code.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
if ! command -v go >/dev/null; then
    echo "Go 1.27.5 or later is required. Add its bin directory to PATH." >&2
    exit 1
fi
sdk=${1:-iphoneos}
case "$sdk" in
    iphoneos) target=arm64-apple-ios26.0 ;;
    iphonesimulator) target=arm64-apple-ios26.0-simulator ;;
    *) echo "Usage: $0 [iphoneos|iphonesimulator]" >&2; exit 2 ;;
esac
sdkroot="$(xcrun --sdk "$sdk" --show-sdk-path)"
export CC="$(xcrun --sdk "$sdk" --find clang)"
export CGO_ENABLED=1 GOOS=ios GOARCH=arm64
export CGO_CFLAGS="-isysroot \"$sdkroot\" -target $target -fapplication-extension"
export CGO_LDFLAGS="-isysroot \"$sdkroot\" -target $target"
dest="ios/Build/$sdk/arm64"
mkdir -p "$dest"
# The native client doesn't serve Tailscale's embedded web UI.
go build -trimpath -mod=readonly -tags ts_omit_webclient -buildmode=c-archive -o "$dest/libqcat.a" ./cmd/qcat-ios
