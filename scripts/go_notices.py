#!/usr/bin/env python3
"""Run from the repo root with the release Go toolchain and modules cached.
Use the same target environment, tags, build mode and packages as go build.
Write UTF-8 notices to stdout. Review new dependencies, source-level attribution
and embedded assets whenever the module graph changes.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import textwrap
from collections import defaultdict


def go(*args, **env):
    settings = dict(os.environ, GOWORK="off", GOFLAGS="", GOPROXY="off", **env)
    return subprocess.check_output(["go", *args], env=settings, encoding="utf-8").strip()


def dependencies(*args, **env):
    data = go("list", "-deps", "-mod=readonly", "-trimpath",
              "-json=ImportPath,Dir,Module,Standard,GoFiles,CgoFiles,CFiles,SFiles,HFiles,EmbedFiles",
              *args, **env)
    stream = json.JSONDecoder()
    index = 0
    while index < len(data):
        package, index = stream.raw_decode(data, index)
        while index < len(data) and data[index].isspace():
            index += 1
        for file in package.get("EmbedFiles", []):
            # This upstream script is covered by the Tailscale BSD license.
            if package["ImportPath"] == "tailscale.com/net/dns" and file == "resolvconf-workaround.sh":
                continue
            if Path(file).suffix.lower() not in {".txt", ".rev", ".json"}:
                sys.exit(f"Review embedded asset {package['ImportPath']}/{file}")
        yield package


def source_notices(source):
    # These notices live in code comments rather than in separate license files.
    patterns = [
        r"Copyright \(C\) \d+ by Sun Microsystems,.*?is preserved\.",
        r"Cephes Math Library Release.*?moshier@na-net\.ornl\.gov",
        r"Copyright \(c\) 2015-2020 [Tt]he fiat-crypto.*?POSSIBILITY OF SUCH DAMAGE\.",
        r"rijndael-alg-fst\.c.*?POSSIBILITY OF SUCH DAMAGE\.",
    ]
    for pattern in patterns:
        match = re.search(pattern, source, flags=re.S)
        if match:
            lines = match[0].splitlines()
            tail = textwrap.dedent("\n".join(line.removeprefix("//") for line in lines[1:]))
            yield lines[0] + "\n" + tail


def generate(builds, *, exclude=()):
    toolchain, goroot = go("env", "GOVERSION", "GOROOT").splitlines()
    standard = dict(Path="Go", Version=toolchain.removeprefix("go"), Dir=goroot)
    roots, catalog = {}, {}
    targets = defaultdict(set)
    directories, sources = defaultdict(set), defaultdict(set)
    for platform, packages in builds.items():
        for package in packages:
            mod = standard if package.get("Standard") else package["Module"]
            module = mod["Path"]
            if mod.get("Main"):
                module = "QuantumCat"
            label = (module + " " + mod.get("Version", "")).rstrip()
            if "Replace" in mod:
                if mod["Replace"]["Path"] != "./third_party/tailcat":
                    sys.exit("Review the replacement for " + module)
                label = module + " (local fork in third_party/tailcat)"
            root = roots[module] = Path(mod["Dir"])
            catalog[module] = label
            targets[module].add(platform)
            directory = Path(package["Dir"])
            directory.relative_to(root)  # Reject paths outside the declared module.
            for field in ("GoFiles", "CgoFiles", "CFiles", "SFiles", "HFiles"):
                sources[module].update(directory / f for f in package.get(field, []))
            while directory not in directories[module]:
                directories[module].add(directory)
                if directory == root:
                    break
                directory = directory.parent

    terms = defaultdict(list)
    index, credits = [], []
    for module in sorted(roots):
        label = catalog[module]
        if len(builds) > 1 and len(targets[module]) == 1:
            label += "  [" + next(iter(targets[module])) + "]"
        index.append(label)
        files = sorted(f for d in directories[module] for f in d.iterdir()
                       if f.is_file() and re.fullmatch(
                           r"(licenses?|licence|copying|notice|copyright|authors|patents)"
                           r"([._-][a-z0-9-]+)?(\.(txt|md))?", f.name, re.I)
                       and f.suffix != ".go")
        if not any(f.name.lower().startswith(("license", "licence", "copying")) for f in files):
            sys.exit("Missing license for " + module)
        for path in files:
            relative = path.relative_to(roots[module]).as_posix()
            if (module, relative) in exclude:
                continue
            body = path.read_text(encoding="utf-8").strip("\n")
            terms["\n".join(line.rstrip() for line in body.splitlines())].append(f"{module} / {relative}")

        lines = set()
        for path in sorted(sources[module]):
            source = path.read_text(encoding="utf-8")
            # For example, the WireGuard MIT text has no copyright line in LICENSE.
            for line in source.splitlines()[:12]:
                text = line.lstrip(" /*\t").strip()
                if re.match(r"(?:Based on work )?Copyright\b", text):
                    if module != "Go" and "The Go Authors" not in text:
                        lines.add(text)
            if module in {"Go", "filippo.io/edwards25519"}:
                for notice in source_notices(source):
                    terms[notice].append(f"{module} / {path.relative_to(roots[module]).as_posix()}")
        if lines:
            credits.append(module + "\n" + "\n".join(sorted(lines)))

    parts = ["QuantumCat\nLicenses and third-party notices", "Components\n\n" + "\n".join(index),
             "Source attributions\n\n" + "\n\n".join(credits)]
    for text, paths in terms.items():
        parts.append("-" * 64 + "\n" + "\n".join(paths) + "\n\n" + text)
    return "\n\n".join(parts) + "\n"


if __name__ == "__main__":
    if not sys.argv[1:]:
        sys.exit("Usage: scripts/go_notices.py [go build flags] PACKAGE...")
    notices = generate({"desktop": dependencies(*sys.argv[1:])})
    sys.stdout.buffer.write(notices.encode("utf-8"))
