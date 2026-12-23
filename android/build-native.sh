#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
ndk=${ANDROID_NDK_HOME:-"$ANDROID_HOME/ndk/28.2.13676358"}
case "$(uname -s)" in
 Darwin) host=darwin-x86_64 ;;
 Linux) host=linux-x86_64 ;;
 *) echo 'Use a macOS or Linux NDK host' >&2; exit 1 ;;
esac
for abi in ${QC_ABIS:-arm64-v8a x86_64}; do
 case "$abi" in
  arm64-v8a) triple=aarch64; arch=arm64 ;;
  x86_64) triple=x86_64; arch=amd64 ;;
  *) echo "Unsupported Android ABI $abi" >&2; exit 1 ;;
 esac
 out="android/app/build/native/$abi"
 mkdir -p "$out"
 echo "Compiling qcat for $abi"
 GOOS=android GOARCH="$arch" CGO_ENABLED=1 CC="$ndk/toolchains/llvm/prebuilt/$host/bin/$triple-linux-android29-clang" \
    go build -mod=readonly -buildmode=c-shared -trimpath -ldflags='-s -w -extldflags=-Wl,-z,max-page-size=16384' -o "$out/libqcat.so" ./cmd/qcat-android
done
