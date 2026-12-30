#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
if [[ ! -f macos/Build/libqcat.a ]]; then
    echo "Run ./macos/build-bridge.sh first." >&2
    exit 1
fi
build=$(mktemp -d "${TMPDIR:-/tmp}/qcat-mac.XXXXXXXX")
trap 'rm -rf "$build"' EXIT
xcrun --sdk macosx swiftc -D DEBUG -swift-version 5 -target arm64-apple-macosx26.0 \
    -module-cache-path "$build/Modules" -import-objc-header ios/Bridge/QCat.h \
    ios/Shared/*.swift ios/App/ServerReadiness.swift ios/App/PingHistory.swift ios/App/DiscoveryLinkView.swift \
    ios/Tunnel/PeerDNS.swift ios/Tunnel/TunnelDNS.swift macos/App/CLISharing.swift \
    macos/Tests/*.swift \
    -L macos/Build -lqcat -lresolv -framework Security -framework CoreFoundation \
    -framework Foundation -framework NetworkExtension -framework SystemConfiguration \
    -o "$build/on-demand-tests"
"$build/on-demand-tests"
