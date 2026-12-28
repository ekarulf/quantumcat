#!/usr/bin/env python3
"""Verify the actual distribution contains the local Tailcat fork's terms."""
from pathlib import Path
import sys
import tarfile
import zipfile


def archive_notices(target):
    name = "qcat-" + target
    member = name + "/ThirdPartyNotices.txt"
    if target.startswith("windows-"):
        with zipfile.ZipFile(f"dist/{name}.zip") as archive:
            return archive.read(member)
    with tarfile.open(f"dist/{name}.tar.gz") as archive:
        return archive.extractfile(member).read()


if __name__ == "__main__":
    notices = archive_notices(sys.argv[1]).decode("utf-8")
    license_text = Path("third_party/tailcat/LICENSE").read_text(encoding="utf-8")
    terms = "\n".join(line.rstrip() for line in license_text.splitlines()).strip()
    if not terms or terms not in notices:
        sys.exit("Missing or incomplete Tailcat license in ThirdPartyNotices.txt")
