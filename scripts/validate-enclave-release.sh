#!/usr/bin/env bash
# Validate the exact binaries attached to a draft release on an Apple Silicon Mac.
set -euo pipefail
umask 077
die() { echo "$*" >&2; exit 1; }
[[ $# == 1 ]] || die "Usage: bash scripts/validate-enclave-release.sh vX.Y.Z"
tag=$1
[[ $tag == v* ]] || die "Expected a v-prefixed release tag"
cd "$(dirname "$0")/.."
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || die "Run on Apple Silicon macOS"
os=$(sw_vers -productVersion)
[[ ${os%%.*} -ge 26 ]] || die "macOS 26 or later is required"
[[ $EUID != 0 ]] || die "Run as your normal user so the helper override is honored"
commit=$(git rev-parse --verify "refs/tags/$tag^{commit}")
[[ $(git rev-parse HEAD) == "$commit" ]] || die "Check out the exact release tag: $tag"
changes=$(git status --porcelain)
[[ -z $changes ]] || die "Hardware validation requires a clean checkout"

repo=$(gh repo view --json nameWithOwner --jq .nameWithOwner)
draft=$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)
[[ $draft == true ]] || die "$repo release $tag must be a draft"
stage=$(mktemp -d /private/tmp/qcat-enclave.XXXXXXXX)
echo "Validation directory: $stage"
package=qcat-darwin-arm64
archive=$package.tar.gz
gh release download "$tag" --repo "$repo" --dir "$stage" --pattern "$archive" --pattern SHA256SUMS
expected=$(awk -v name="$archive" '$2 == name && NF == 2 { print $1 }' "$stage/SHA256SUMS")
sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
archive_hash=$(sha256 "$stage/$archive")
[[ $expected == "$archive_hash" ]] || die "Missing, duplicate, or mismatched $archive checksum"
build_commit=$(tar -xOzf "$stage/$archive" "$package/BUILD_COMMIT")
[[ $build_commit == "$commit" ]] || die "Archive BUILD_COMMIT differs from $tag"

# Copy only the executable payloads to private regular files. Their signatures
# are embedded in the Mach-O binaries and survive this extraction.
for binary in qcat qcat-se mosh-qcat qrelay; do
  tar -xOzf "$stage/$archive" "$package/$binary" > "$stage/$binary"
  chmod 700 "$stage/$binary"
  codesign --verify --strict "$stage/$binary"
done
"$stage/mosh-qcat" --help > /dev/null
"$stage/qrelay" --help > /dev/null 2>&1
version=$("$stage/qcat" version)
[[ ${version%%$'\n'*} == "qcat $tag" ]] || die "Packaged qcat did not report the clean release tag $tag"
embedded=$(awk '$1 == "commit" && NF == 2 {print $2}' <<< "$version")
[[ $embedded == "$commit" ]] || die "Packaged qcat commit differs from $tag"
helper_hash=$(sha256 "$stage/qcat-se")
os_build=$(sw_vers -buildVersion)
model=$(sysctl -n hw.model)
chip=$(sysctl -n machdep.cpu.brand_string)
toolchain=$(go version)

test_name=TestSecureEnclaveStandardLibraryInteroperability
QCAT_TEST_ENCLAVE=1 QCAT_ENCLAVE_HELPER="$stage/qcat-se" GOWORK=off GOFLAGS= \
  go test -mod=readonly -count=1 -json -run "^$test_name$" ./internal/crypto/provider/se > "$stage/test.json"
python3 - "$stage/test.json" "$test_name" <<'PY'
import json
import sys

with open(sys.argv[1]) as events:
    outcomes = [e["Action"] for e in map(json.loads, events)
                if e.get("Test") == sys.argv[2] and e["Action"] in ("pass", "skip", "fail")]
if outcomes != ["pass"]:
    sys.exit("Missing, skipped, or failed Secure Enclave interoperability test")
PY

{
  echo "release: $repo $tag"
  echo "commit: $embedded"
  echo "archive: $archive"
  echo "archive SHA256: $archive_hash"
  echo "qcat-se SHA256: $helper_hash"
  echo "macOS: $os ($os_build)"
  echo "hardware: $model / $chip"
  echo "test toolchain: $toolchain"
  echo "operator: $(id -un)"
  echo "tested at: $(date -u +%FT%TZ)"
  echo "result: PASS $test_name"
} > "$stage/metadata.txt"
echo "Attach $stage/metadata.txt and $stage/test.json to the draft release."
