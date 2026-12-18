"""Exercise the runner's rollback paths with fake bundles, no VPN or signing."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import run


class Rollback(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.work = self.home / ".quantumcat-signed-rekey"
        self.app = self.home / "QuantumCat.app"
        self.app.write_text("original")
        self.inode = run.identity(self.app)
        self.args = SimpleNamespace(service="unused", long=False)
        self.mock(run, "APP", self.app)
        self.mock(Path, "home", return_value=self.home)
        self.mock(run, "signature", side_effect=lambda p: ("team", "bundle", "host", p.read_text()))
        self.mock(run, "build", side_effect=self.build)
        self.mock(run, "output", side_effect=self.output)
        self.mock(run.signal, "signal")
        self.mock(run.time, "sleep")
        self.mock(run, "register")
        self.mock(run, "print", create=True)
        self.vpn = self.mock(run, "VPN").return_value
        self.process = self.mock(run.subprocess, "run")
        # Use real renamex_np on macOS. Model the same swap on other systems.
        if not hasattr(run.ctypes.CDLL(None), "renamex_np"):
            self.mock(run, "swap", side_effect=self.exchange)

    def mock(self, obj, name, *args, **kwargs):
        change = patch.object(obj, name, *args, **kwargs)
        self.addCleanup(change.stop)
        return change.start()

    def build(self, work, team, bundle):
        test = work / "Derived/Build/Products/Debug/QuantumCat.app"
        test.parent.mkdir(parents=True)
        test.write_text("test")

    def output(self, name, *args):
        if name == "/usr/bin/ditto":
            shutil.copyfile(*args)

    def exchange(self, a, b):
        temp = self.home / "swap"
        a.rename(temp)
        b.rename(a)
        temp.rename(b)

    def check_restored(self):
        self.assertEqual(run.identity(self.app), self.inode)
        self.assertFalse(self.work.exists())
        self.vpn.restore.assert_called_once()

    def test_interrupt(self):
        self.process.side_effect = [None, KeyboardInterrupt]
        with self.assertRaises(KeyboardInterrupt):
            run.run(self.args)
        self.check_restored()

    def test_failed_stop(self):
        self.vpn.stop.side_effect = [None, subprocess.TimeoutExpired("stop", 1)]
        with self.assertRaises(subprocess.TimeoutExpired):
            run.run(self.args)
        self.check_restored()

    def test_missing_pass_marker(self):
        with self.assertRaisesRegex(RuntimeError, "skipped"):
            run.run(self.args)
        self.check_restored()

    def test_existing_work_directory(self):
        self.work.mkdir()
        with self.assertRaisesRegex(RuntimeError, "recovery pending"):
            run.run(self.args)
        self.vpn.stop.assert_not_called()

    def test_registration_failure_still_reconnects(self):
        run.register.side_effect = [None, OSError(), OSError()]
        with self.assertRaises(OSError):
            run.run(self.args)
        self.assertEqual(run.identity(self.app), self.inode)
        self.vpn.restore.assert_called_once()

    def test_other_installer(self):
        def replace(cmd, **kwargs):
            if cmd[0] == "/usr/bin/caffeinate":
                other = self.home / "updated"
                other.write_text("updated")
                other.replace(self.app)

        self.process.side_effect = replace
        with self.assertRaisesRegex(RuntimeError, "Inspect"):
            run.run(self.args)
        self.assertEqual(self.app.read_text(), "updated")
        self.assertEqual(run.identity(self.work / "saved.bundle"), self.inode)


if __name__ == "__main__":
    unittest.main()
