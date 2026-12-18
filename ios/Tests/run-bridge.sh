#!/bin/bash
# macOS 26+, matching Apple SDK, and the Go toolchain from go.mod.
# Build and exercise the Swift/Go bridge without installing a VPN profile.
# Pass --enclave to require hardware-backed ML-DSA-87 and ML-KEM-1024.
set -euo pipefail
if [[ $# -gt 1 || ( $# -eq 1 && "${1:-}" != "--enclave" ) ]]; then
    echo "Usage: $0 [--enclave]" >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
umask 077
build=$(mktemp -d "${TMPDIR:-/tmp}/qcat-bridge.XXXXXXXX")
trap 'rm -rf "$build"' EXIT

export MACOSX_DEPLOYMENT_TARGET=26.0
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
CGO_ENABLED=1 go build -mod=readonly -tags qcat_bridge_test -buildmode=c-archive \
    -o "$build/libqcat.a" ./cmd/qcat-ios
xcrun --sdk macosx swiftc -swift-version 5 -D DEBUG -D QCAT_BRIDGE_TEST \
    -module-cache-path "$build/SwiftModules" -import-objc-header ios/Tests/BridgeSmoke.h \
    ios/Shared/DeviceIdentity.swift ios/Shared/Pairing.swift ios/Shared/ConnectionReport.swift ios/Shared/OnDemand.swift \
    ios/App/PeerCloud.swift ios/App/PeerSync.swift ios/Tests/PeerSyncTests.swift \
    ios/Tunnel/PacketSession.swift ios/Tunnel/RenewalSocket.swift ios/Tests/BridgeSmoke.swift \
    macos/App/CLIHelper.swift macos/App/CLISharing.swift \
    -L "$build" -lqcat -lresolv -framework Security -framework CoreFoundation \
    -framework Foundation -framework NetworkExtension -framework SystemConfiguration \
    -o "$build/bridge-smoke"

# Restrict discovery to the embedded test fixtures. The executable also
# creates a fresh identity under this temporary directory on every run.
TMPDIR="$build/" IN_TS_TEST=true TS_DEBUG_ALWAYS_USE_DERP=true TS_DISABLE_PORTMAPPER=true \
    "$build/bridge-smoke" "$@"

QCAT_TEST_APP_HELPER="$build/bridge-smoke" QCAT_TEST_APP_MODE="${1:-}" \
    go test -mod=readonly -count=1 -run '^TestAppBridge$' ./internal/crypto/provider/se
