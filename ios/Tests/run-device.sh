#!/bin/bash
# Set QCAT_TEST_HOSTNAME to exercise On Demand from a disconnected VPN.
# Otherwise start with the VPN connected.
# Only install the temporary XCTest runner. Replacing the app can stop its VPN.
set -euo pipefail
if [[ $# -ne 2 ]]; then
    echo "Usage: $0 DEVICE_UDID PAIRED_SERVER_IPV6" >&2
    exit 2
fi
device=$1
server=$2
cd "$(dirname "$0")/../.."
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
umask 077
derived=${QCAT_TEST_DERIVED_DATA:-"$PWD/ios/Build/DeviceTests"}
destination="platform=iOS,id=$device"
xcodebuild -quiet -project ios/QuantumCat.xcodeproj -scheme QuantumCat -configuration Debug \
    -destination "$destination" -derivedDataPath "$derived" build-for-testing

products="$derived/Build/Products"
runner="$products/Debug-iphoneos/QuantumCatUITests-Runner.app"
bundle=$(plutil -extract CFBundleIdentifier raw "$runner/Info.plist")
if [[ "$bundle" != *.UITests.xctrunner ]]; then
    echo "Unexpected test runner bundle ID" >&2
    exit 1
fi
plan="$products/QCatLive-$$.xctestrun"
trap 'rm -f "$plan"' EXIT
python3 - "$plan" "$server" "$bundle" <<'PY'
import ipaddress
import os
from pathlib import Path
import plistlib
import re
import sys

plan = Path(sys.argv[1])
host = ipaddress.IPv6Address(sys.argv[2])
if host not in ipaddress.IPv6Network("fd7a:7163:6174::/48") or host.scope_id:
    sys.exit("Expected a qcat IPv6 tunnel address without brackets or a zone")
sources = list(plan.parent.glob("QuantumCat_iphoneos*.xctestrun"))
source = max(sources, key=lambda p: p.stat().st_mtime)
root = plistlib.loads(source.read_bytes())
tests = root["QuantumCatUITests"]
if tests["TestHostBundleIdentifier"] != sys.argv[3]:
    sys.exit("Runner and test plan have different bundle IDs")
tests["UseDestinationArtifacts"] = True
tests["TestBundleDestinationRelativePath"] = tests.pop("TestBundlePath")
tests["UITargetAppBundleIdentifier"] = sys.argv[3].removesuffix(".UITests.xctrunner")
del tests["TestHostPath"], tests["UITargetAppPath"]
env = tests["EnvironmentVariables"]
env["QCAT_TEST_SERVER"] = str(host)
hostname = os.getenv("QCAT_TEST_HOSTNAME")
if hostname:
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.qcat\.internal", hostname):
        sys.exit("Expected QCAT_TEST_HOSTNAME copied from QuantumCat, such as mini.qcat.internal")
    env["QCAT_TEST_HOSTNAME"] = hostname
port, token = os.getenv("QCAT_TEST_UDP_PORT"), os.getenv("QCAT_TEST_UDP_TOKEN")
if bool(port) != bool(token):
    sys.exit("Set both QCAT_TEST_UDP_PORT and QCAT_TEST_UDP_TOKEN for UDP tests")
if port:
    env.update(QCAT_TEST_UDP_PORT=port, QCAT_TEST_UDP_TOKEN=token)
tests["SystemAttachmentLifetime"] = "deleteOnSuccess"
with plan.open("xb") as out:
    plistlib.dump(root, out)
PY
xcrun devicectl device install app --device "$device" "$runner"
trap 'rm -f "$plan"; xcrun devicectl device uninstall app --device "$device" "$bundle"' EXIT
run_client_tests() {
    xcodebuild test-without-building -xctestrun "$plan" -destination "$destination" \
        -parallel-testing-enabled NO -derivedDataPath "$derived" "$@"
}
# Make the first network request by name, independent of XCTest ordering.
suite=QuantumCatUITests/LiveTunnelTests
if [[ -n "${QCAT_TEST_HOSTNAME:-}" ]]; then
    run_client_tests "-only-testing:$suite/testOnDemandSSH"
fi
run_client_tests "-only-testing:$suite" "-skip-testing:$suite/testOnDemandSSH"
