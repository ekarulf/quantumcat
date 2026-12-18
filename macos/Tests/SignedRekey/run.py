#!/usr/bin/env python3
"""Run a temporary signed Mac packet tunnel on an existing QuantumCat service."""

import argparse
import contextlib
import ctypes
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import time
from uuid import UUID, uuid4

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
APP = Path("/Applications/QuantumCat.app")
EXT = Path("Contents/PlugIns/PacketTunnel.appex")
REGISTER = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"


def output(*args):
    return subprocess.check_output(args, text=True, timeout=10, stderr=subprocess.STDOUT)


def identity(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino


def signature(app):
    output("/usr/bin/codesign", "--verify", "--deep", "--strict", app)

    def properties(bundle):
        text = output("/usr/bin/codesign", "-dvvv", bundle)
        return dict(re.findall(r"^(Identifier|TeamIdentifier|CDHash)=(.+)$", text, re.M))

    host, ext = properties(app), properties(app / EXT)
    if (host["TeamIdentifier"] != ext["TeamIdentifier"] or
            ext["Identifier"] != host["Identifier"] + ".PacketTunnel"):
        raise RuntimeError("Mismatched app and extension signatures")
    return host["TeamIdentifier"], host["Identifier"], host["CDHash"], ext["CDHash"]


def build(work, team, bundle):
    # No release project edits, local signing overrides or reusable test archives.
    for name in ("macos", "ios", "cmd/qcat-ios", "internal", "third_party"):
        shutil.copytree(ROOT / name, work / name, ignore=shutil.ignore_patterns(
            "Build", "Local.xcconfig", "xcuserdata", "__pycache__"))
    for name in ("go.mod", "go.sum"):
        shutil.copyfile(ROOT / name, work / name)
    shared = (HERE / "Shared.swift").read_text()
    (work / "ios/Shared/SignedRekeyShared.swift").write_text(shared + f'\nlet runID = "{uuid4()}"\n')
    shutil.copyfile(HERE / "Host.swift", work / "macos/App/QuantumCatApp.swift")
    shutil.copyfile(HERE / "Provider.swift", work / "ios/Tunnel/SignedRekey.swift")

    # Use the normal maintenance loop. The existing test TLS exception only
    # accepts the embedded 127.0.0.1 fixture and is never linked into releases.
    transport = work / "internal/transport/transport.go"
    timed, count = re.subn(r"RenewInterval\s*=\s*45 \* time.Minute\b",
                           "RenewInterval = 20 * time.Second", transport.read_text())
    if count != 1:
        raise RuntimeError("Review the production renewal interval before running this test")
    transport.write_text(timed)
    (work / "internal/mobile/signed_fixture.go").write_text(
        "package mobile\nfunc init() { allowLoopbackTestRelay = true }\n")

    subprocess.run(["bash", "macos/build-bridge.sh"], cwd=work, check=True)
    subprocess.run(["go", "test", "-mod=readonly", "-tags", "qcat_signed_rekey",
                    "-c", "-o", work / "test", "./internal/transport"], cwd=ROOT, check=True)
    names = output(work / "test", "-test.list=^TestSignedRekey(Fixture)?$").splitlines()
    if not {"TestSignedRekey", "TestSignedRekeyFixture"}.issubset(names):
        raise RuntimeError("Missing signed test or preflight")
    subprocess.run(["xcodebuild", "-quiet", "-project", "macos/QuantumCat.xcodeproj",
                    "-scheme", "QuantumCat", "-configuration", "Debug", "-destination",
                    "platform=macOS,arch=arm64", "-derivedDataPath", work / "Derived",
                    f"DEVELOPMENT_TEAM={team}", f"QCAT_BUNDLE_ID={bundle}",
                    "ENABLE_DEBUG_DYLIB=NO", "REGISTER_WITH_LAUNCH_SERVICES=NO",
                    "SWIFT_ACTIVE_COMPILATION_CONDITIONS=DEBUG QCAT_BRIDGE_TEST QCAT_SIGNED_REKEY",
                    "build"], cwd=work, check=True)


def swap(a, b):
    # macOS RENAME_SWAP atomically exchanges both directory entries.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renamex_np(os.fsencode(a), os.fsencode(b), 2):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def wait_for(description, condition, seconds=15):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() >= deadline:
            raise RuntimeError("Timed out waiting for " + description)
        time.sleep(0.25)


def register(bundle):
    output(REGISTER, "-f", APP)
    output("/usr/bin/pluginkit", "-a", APP / EXT)
    wait_for("installed extension registration", lambda: str(APP / EXT) in
             output("/usr/bin/pluginkit", "-mv", "-i", bundle + ".PacketTunnel"))


def provider_running():
    return str(APP / EXT / "Contents/MacOS/PacketTunnel") in output("/bin/ps", "-axo", "comm").splitlines()


class VPN:
    def __init__(self, service, bundle):
        self.service = str(service).upper()
        services = output("/usr/sbin/scutil", "--nc", "list")
        if f"{self.service} VPN ({bundle})" not in services:
            raise RuntimeError("Select the UUID of the installed QuantumCat VPN")
        status = self.command("status")
        self.connected = status.startswith("Connected\n")
        if self.connected:
            if not provider_running():
                raise RuntimeError("VPN is using a different provider build")
        elif not status.startswith("Disconnected\n") or provider_running():
            raise RuntimeError("Expected a stable connected or disconnected QuantumCat VPN")
        self.routes = self.settings(status)

    def command(self, verb):
        return output("/usr/sbin/scutil", "--nc", verb, self.service)

    @staticmethod
    def settings(status):
        return (set(re.findall(r"DestinationAddress : (\S+)", status)),
                set(re.findall(r"\b[\w.-]+\.qcat\.internal", status)))

    def stop(self):
        if not self.command("status").startswith("Disconnected\n"):
            self.command("stop")
        wait_for("VPN shutdown", lambda: self.command("status").startswith("Disconnected\n")
                 and not provider_running())

    def restore(self):
        if self.connected:
            wait_for("stable VPN state", lambda: self.command("status").splitlines()[0]
                     in ("Disconnected", "Connected"))
            if self.command("status").startswith("Disconnected\n"):
                self.command("start")

            def restored():
                state = self.command("status")
                return (state.startswith("Connected\n") and provider_running()
                        and self.settings(state) == self.routes)
            wait_for("original provider, routes and DNS", restored, 45)
        else:
            self.stop()


def run(args):
    if APP.is_symlink() or not os.access(APP.parent, os.W_OK):
        raise RuntimeError("Need a writable /Applications and a real QuantumCat.app")
    original = signature(APP)
    team, bundle = original[:2]
    VPN(args.service, bundle)  # Check the requested profile before starting a build.
    # Keep the original outside auto-purged temp directories. Never delete a
    # tree containing the user's original app, even on a failed restoration.
    # This exclusive directory is also a lock, independent of the app swap.
    work = Path.home() / ".quantumcat-signed-rekey"
    try:
        work.mkdir(mode=0o700)
    except FileExistsError:
        raise RuntimeError(f"Another run or recovery pending. Check {work} before proceeding.") from None
    built = work / "Derived/Build/Products/Debug/QuantumCat.app"
    saved = work / "saved.bundle"
    inode = identity(APP)
    test_inode = None
    switched = False
    try:
        print("Building temporary signed app in", work, flush=True)
        build(work, team, bundle)
        test = signature(built)
        if test[:2] != original[:2] or test[3] == original[3]:
            raise RuntimeError("Unexpected test signature")
        subprocess.run([work / "test", "-test.run=^TestSignedRekeyFixture$", "-test.timeout=45s"],
                       cwd=work, check=True)
        output("/usr/bin/ditto", built, saved)
        test_inode = identity(saved)
        if (signature(saved) != test or signature(APP) != original or identity(APP) != inode
                or saved.stat().st_dev != APP.stat().st_dev):
            raise RuntimeError("App changed or staging is on a different volume")
        vpn = VPN(args.service, bundle)
        (work / "recovery.txt").write_text(
            f"Original app CDHash {original[2]}\nOriginal extension CDHash {original[3]}\n"
            f"Test app CDHash {test[2]}\nTest extension CDHash {test[3]}\n"
            f"Service {vpn.service}\nInitially connected {vpn.connected}\n")
        print("Switching VPN temporarily. Original app will be at", saved, flush=True)
        switched = True
        vpn.stop()
        if identity(APP) != inode or signature(APP) != original:
            raise RuntimeError("Original app changed before swap")
        swap(saved, APP)
        register(bundle)
        if signature(APP) != test:
            raise RuntimeError("Test provider verification failed")
        env = dict(os.environ, QCAT_SIGNED_HELPER=str(built / "Contents/MacOS/QuantumCat"),
                   QCAT_SIGNED_SERVICE=vpn.service, QCAT_SIGNED_LONG="1" if args.long else "0")
        subprocess.run(["/usr/bin/caffeinate", "-i", work / "test", "-test.v",
                        "-test.run=^TestSignedRekey$", "-test.timeout=7m" if args.long else "-test.timeout=3m"],
                       cwd=work, env=env, check=True, timeout=440 if args.long else 200)
        if not (work / "signed-passed").is_file():
            raise RuntimeError("Signed test skipped or did not complete")
    finally:
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        try:
            if test_inode is not None and identity(saved) == inode:
                try:
                    vpn.stop()
                finally:
                    if identity(APP) != test_inode or signature(APP) != test:
                        raise RuntimeError("Installed app changed during the test")
                    swap(saved, APP)
        finally:
            if built.exists():
                for cmd in (("/usr/bin/pluginkit", "-r", built / EXT), (REGISTER, "-u", built)):
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        output(*cmd)
            if identity(APP) != inode or signature(APP) != original:
                raise RuntimeError(
                    f"Could not verify original app. Inspect {APP} and {saved} against "
                    f"{work / 'recovery.txt'} before moving or removing either bundle.")
            try:
                if built.exists() or switched:
                    try:
                        register(bundle)
                    except (RuntimeError, OSError, subprocess.SubprocessError):
                        time.sleep(1)
                        register(bundle)
            finally:
                if switched:
                    time.sleep(1)
                    vpn.restore()
                    print("Verified original app, provider and VPN state.", flush=True)
            if test_inode is not None and (identity(saved) != test_inode or signature(saved) != test):
                raise RuntimeError(f"Unexpected app left at {saved}. Check it before cleanup.")
            shutil.rmtree(work)


def interrupted(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=UUID, required=True,
                        help="QuantumCat UUID from scutil --nc list. Temporarily interrupts this VPN.")
    parser.add_argument("--long", action="store_true", help="outlast the initial WireGuard keys")
    options = parser.parse_args()
    os.umask(0o077)
    os.environ.setdefault("DEVELOPER_DIR", "/Applications/Xcode.app/Contents/Developer")
    os.environ["TS_DISABLE_PORTMAPPER"] = "true"
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupted)
    run(options)
