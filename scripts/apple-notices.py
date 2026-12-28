#!/usr/bin/env python3
"""Write UTF-8 notices for the two Apple device bridges from the repo root."""
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import go_notices


def dependencies(platform, target):
    # Read the actual build tags without executing the build script.
    script = Path(platform, "build-bridge.sh").read_text(encoding="utf-8")
    tags = re.findall(r"-tags[= ]([A-Za-z0-9_,]+)\s", script)
    if len(tags) != 1 or "./cmd/qcat-ios" not in script:
        sys.exit(f"Review {platform} bridge flags before regenerating notices")
    return go_notices.dependencies("-buildmode=c-archive", "-tags", tags[0], "./cmd/qcat-ios",
                                   GOOS=target, GOARCH="arm64", CGO_ENABLED="1")


if __name__ == "__main__":
    builds = {"iOS": dependencies("ios", "ios"), "macOS": dependencies("macos", "darwin")}
    # Go's Linux-only BoringSSL object is absent from both Apple targets.
    notices = go_notices.generate(builds, exclude={("Go", "src/crypto/internal/boring/LICENSE")})
    sys.stdout.buffer.write(notices.encode("utf-8"))
