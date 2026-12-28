#!/usr/bin/env bash
# Run from the repository root. No secrets or signing credentials required.
set -euo pipefail
target=${1:?usage: bash scripts/package-release.sh OS-ARCH}
case "$target" in
  darwin-arm64|linux-amd64|linux-arm64|freebsd-amd64|windows-amd64) ;;
  *) echo "unsupported target: $target" >&2; exit 1 ;;
esac
release_os=${target%-*}
release_arch=${target#*-}
# VERSION stamps a release tag into the binary. Unset, the build still records
# the commit through the toolchain's own VCS stamping and reports "devel", so
# this script needs no repository history beyond the checked-out commit.
version=${VERSION:-}
ldflags=""
if [[ -n $version ]]; then
  ldflags="-X github.com/ekarulf/quantumcat/internal/version.Version=$version"
fi
mkdir -p dist
stage=$(mktemp -d "${TMPDIR:-/tmp}/qcat-release.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
name="qcat-$target"
ext=
if [[ $release_os == windows ]]; then
  ext=.exe
fi
mkdir "$stage/$name"
# Exclude the unused upstream web client and event viewer with their bundled
# browser assets. Inspect the same target and package graph we just built.
(
  export GOOS=$release_os GOARCH=$release_arch CGO_ENABLED=0 GOWORK=off GOFLAGS=
  tags=$(tr -d '\r\n' < scripts/release-tags.txt)
  packages=(./cmd/qcat ./cmd/qrelay ./contrib/mosh-qcat)
  go build -mod=readonly -trimpath -tags "$tags" -ldflags "$ldflags" -o "$stage/$name/" "${packages[@]}"
  python3 scripts/go_notices.py -tags "$tags" "${packages[@]}" > "$stage/$name/ThirdPartyNotices.txt"
)
if [[ $release_os == darwin ]]; then
  # A macOS 26 SDK is required; no Secure Enclave is needed to compile.
  xcrun swiftc -O -target arm64-apple-macosx26.0 \
    -module-cache-path "$stage/swift-cache" \
    -o "$stage/$name/qcat-se" swift/qcat-se.swift
  for binary in qcat qcat-se mosh-qcat qrelay; do
    codesign --force --sign - "$stage/$name/$binary"
    codesign --verify --strict "$stage/$name/$binary"
  done
fi
if [[ $(go env GOHOSTOS)-$(go env GOHOSTARCH) == "$target" ]]; then
  "$stage/$name/qcat$ext" --help > /dev/null
  "$stage/$name/mosh-qcat$ext" --help > /dev/null
  "$stage/$name/qrelay$ext" --help > /dev/null 2>&1
  stamped=$("$stage/$name/qcat$ext" version)
  # The linker silently ignores -X for a symbol it cannot find, so a renamed
  # package or variable would produce an unversioned release without any build
  # failure. Confirm the tag actually reached the binary.
  if [[ -n $version && $stamped != *"$version"* ]]; then
    echo "binary does not report VERSION=$version:" >&2
    echo "$stamped" >&2
    exit 1
  fi
  echo "$stamped" >&2
fi
cp README.md LICENSE "$stage/$name/"
git rev-parse HEAD > "$stage/$name/BUILD_COMMIT"
go version > "$stage/$name/BUILD_TOOLCHAIN"
if [[ $release_os == windows ]]; then
  archive="$name.zip"
  output="$PWD/dist/$archive"
  (cd "$stage" && python3 -m zipfile -c "$output" "$name")
else
  cp -R deploy "$stage/$name/"
  mkdir "$stage/$name/scripts"
  cp scripts/setup-freebsd-daemon.sh "$stage/$name/scripts/"
  archive="$name.tar.gz"
  COPYFILE_DISABLE=1 tar -czf "dist/$archive" -C "$stage" "$name"
fi
(
  cd dist
  if command -v sha256sum >/dev/null; then
    sum=$(sha256sum --binary "$archive")
  else
    sum=$(shasum -a 256 -b "$archive")
  fi
  printf '%s  %s\n' "${sum%% *}" "$archive" > "$archive.sha256"
)
