"""Regression tests for the shared monitor/route_watcher PID identity logic.

Both workers used to parse their process command lines with slightly different
code.  The Windows invalid-quote fallback, ``--root=`` spelling and macOS
symlinked-root tolerance are pinned here for both callers.  POSIX ``ps`` /
symlinked-root semantics are exercised on POSIX hosts only, since pathlib's
PosixPath cannot be instantiated on Windows.
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import monitor
import pid_identity
import route_watcher as w


class PidIdentityTests(unittest.TestCase):
    @staticmethod
    def _posix_command(command: str):
        return subprocess.CompletedProcess([], 0, stdout=command, stderr="")

    @staticmethod
    def _windows_os():
        return SimpleNamespace(name="nt")

    def test_windows_invalid_quote_falls_back_to_exact_raw_checks(self):
        # A path containing an unmatched quote makes shlex.split(..., posix=False)
        # split mid-token (Windows ps/PEB output is not shell-quoted), so the
        # exact raw-command fallback must still recognize the worker.
        root = Path("C:/Users/tester/root's data")
        line = f'python monitor.py --worker --root {root} --interval 60'
        fake_os = self._windows_os()
        with mock.patch.object(pid_identity, "os", fake_os), \
             mock.patch("engine.win_process_command_line", return_value=line):
            self.assertTrue(monitor._pid_matches(1234, root))
        # Foreign roots and a missing --worker flag must never match the fallback.
        with mock.patch.object(pid_identity, "os", fake_os), \
             mock.patch("engine.win_process_command_line", return_value=line):
            self.assertFalse(monitor._pid_matches(1234, Path("C:/Users/tester/other's data")))
        foreign = "python monitor.py --root " + str(root) + " --interval 60"
        with mock.patch.object(pid_identity, "os", fake_os), \
             mock.patch("engine.win_process_command_line", return_value=foreign):
            self.assertFalse(monitor._pid_matches(1234, root))

    def test_windows_root_equals_form_matches_quoted_root(self):
        root = Path("C:/Users/tester/root with space")
        line = f'python monitor.py --worker "--root={root}" --interval 60'
        fake_os = self._windows_os()
        with mock.patch.object(pid_identity, "os", fake_os), \
             mock.patch("engine.win_process_command_line", return_value=line):
            self.assertTrue(monitor._pid_matches(1234, root))
        foreign = f'python monitor.py --worker "--root={root}-foreign" --interval 60'
        with mock.patch.object(pid_identity, "os", fake_os), \
             mock.patch("engine.win_process_command_line", return_value=foreign):
            self.assertFalse(monitor._pid_matches(1234, root))

    @unittest.skipIf(os.name == "nt", "POSIX ps/root semantics")
    def test_posix_root_equals_form_and_symlinked_root_match_both_callers(self):
        # On macOS the root may be spawned via /var/folders/... while resolve()
        # yields /private/var/folders/....
        symlinked = Path("/var/folders/abc/root")
        real = Path("/private/var/folders/abc/root")
        line = f"python monitor.py --worker --root={symlinked} --interval 60"
        with mock.patch.object(monitor.subprocess, "run",
                               return_value=self._posix_command(line)):
            self.assertTrue(monitor._pid_matches(1234, real))
        watcher_line = (
            f"python {Path(w.__file__).resolve()} --worker "
            f"--root={symlinked} --interval 2.0"
        )
        with mock.patch.object(w.subprocess, "run",
                               return_value=self._posix_command(watcher_line)):
            self.assertTrue(w._pid_matches(real, 4242))
        # A prefix impostor is still rejected.
        prefix_line = f"python monitor.py --worker --root={symlinked}-foreign --interval 60"
        with mock.patch.object(monitor.subprocess, "run",
                               return_value=self._posix_command(prefix_line)):
            self.assertFalse(monitor._pid_matches(1234, real))

    @unittest.skipIf(os.name == "nt", "POSIX ps/root semantics")
    def test_posix_invalid_quote_falls_back_without_accepting_prefix_impostors(self):
        root = Path("/tmp/root's data")
        resolved = root.resolve()
        line = f"python monitor.py --worker --root {resolved} --interval 60"
        with mock.patch.object(monitor.subprocess, "run",
                               return_value=self._posix_command(line)):
            self.assertTrue(monitor._pid_matches(1234, root))
        prefix = f"python monitor.py --worker --root {resolved}-foreign --interval 60"
        with mock.patch.object(monitor.subprocess, "run",
                               return_value=self._posix_command(prefix)):
            self.assertFalse(monitor._pid_matches(1234, root))

    def test_watcher_and_monitor_share_the_same_identity_helper(self):
        self.assertIs(monitor.pid_identity, pid_identity)
        self.assertIs(w.pid_identity, pid_identity)


if __name__ == "__main__":
    unittest.main()
