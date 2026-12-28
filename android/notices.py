#!/usr/bin/env python3
"""Write UTF-8 notices for both Android VPN ABIs from the repository root."""
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import go_notices


def dependencies(arch):
    triple = "aarch64" if arch == "arm64" else "x86_64"
    host = "darwin-x86_64" if sys.platform == "darwin" else "linux-x86_64"
    ndk = os.getenv("ANDROID_NDK_HOME") or os.path.join(os.environ["ANDROID_HOME"], "ndk", "28.2.13676358")
    clang = os.path.join(ndk, "toolchains", "llvm", "prebuilt", host, "bin", triple+"-linux-android29-clang")
    return go_notices.dependencies("-buildmode=c-shared", "./cmd/qcat-android",
                                   GOOS="android", GOARCH=arch, CGO_ENABLED="1", CC=clang)


if __name__ == "__main__":
    notices = go_notices.generate({arch: dependencies(arch) for arch in ("arm64", "amd64")})
    sys.stdout.buffer.write(notices.encode("utf-8"))
