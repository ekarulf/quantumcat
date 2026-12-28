#!/bin/bash
# Rebuild after changing Go code. The test harness has its own build tag
# and is never linked into the app or its packet provider.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
export MACOSX_DEPLOYMENT_TARGET=26.0
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export CC="$(xcrun --sdk macosx --find clang)"
export CGO_ENABLED=1 GOOS=darwin GOARCH=arm64
export CGO_CFLAGS="-isysroot \"$SDKROOT\" -target arm64-apple-macosx26.0 -fapplication-extension"
export CGO_LDFLAGS="-isysroot \"$SDKROOT\" -target arm64-apple-macosx26.0"
mkdir -p macos/Build
# The native client doesn't serve Tailscale's web or debug UIs.
GOFLAGS= go build -mod=readonly -trimpath -tags qcat_macos,ts_omit_webclient,ts_omit_debugeventbus -buildmode=c-archive \
    -o macos/Build/libqcat.a ./cmd/qcat-ios
