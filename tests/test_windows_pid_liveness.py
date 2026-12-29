"""Windows PID-liveness and ownership regression tests.

On Windows ``os.kill(pid, 0)`` is ``TerminateProcess``, not a liveness probe,
and ``os.geteuid`` does not exist.  These tests pin the non-signalling paths
that replace them, and keep the POSIX behaviour unchanged.

The platform branch is driven by patching the module's ``os`` with a tiny
stand-in instead of patching ``os.name`` globally: pathlib reads ``os.name``
too, so a global patch would turn ``Path`` into the wrong flavour.
"""
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import engine
import monitor
import pid_identity
import route_watcher as w


class HandBackOwnershipTests(unittest.TestCase):
    def test_hand_back_ownership_is_a_noop_without_geteuid(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker"
            marker.write_text("x")
            chown = mock.Mock()
            fake_os = SimpleNamespace(chown=chown, environ={})
            with mock.patch.object(w, "os", fake_os):
                w._hand_back_ownership(marker)
            chown.assert_not_called()

    def test_hand_back_ownership_skips_non_root(self):
        chown = mock.Mock()
        fake_os = SimpleNamespace(geteuid=lambda: 1000, chown=chown, environ={})
        with mock.patch.object(w, "os", fake_os):
            w._hand_back_ownership(Path("/nonexistent"))
        chown.assert_not_called()

    def test_hand_back_ownership_still_chowns_for_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker"
            marker.write_text("x")
            chown = mock.Mock()
            fake_os = SimpleNamespace(
                geteuid=lambda: 0, chown=chown, environ={"SUDO_UID": "1000", "SUDO_GID": "1000"},
            )
            with mock.patch.object(w, "os", fake_os):
                w._hand_back_ownership(marker)
            chown.assert_called_once_with(marker, 1000, 1000)


class RouteWatcherPidRunningTests(unittest.TestCase):
    def test_windows_pid_running_never_calls_os_kill(self):
        kill = mock.Mock()
        fake_os = SimpleNamespace(name="nt", kill=kill)
        with mock.patch.object(w, "os", fake_os), \
             mock.patch.object(w, "_pid_matches", return_value=True):
            self.assertTrue(w._pid_running(4321, Path("/tmp/router")))
        kill.assert_not_called()

    def test_windows_pid_running_rejects_foreign_pid_without_kill(self):
        kill = mock.Mock()
        fake_os = SimpleNamespace(name="nt", kill=kill)
        with mock.patch.object(w, "os", fake_os), \
             mock.patch.object(w, "_pid_matches", return_value=False):
            self.assertFalse(w._pid_running(4321, Path("/tmp/router")))
        kill.assert_not_called()

    def test_posix_pid_running_keeps_signal_zero_probe(self):
        kill = mock.Mock()
        fake_os = SimpleNamespace(name="posix", kill=kill)
        with mock.patch.object(w, "os", fake_os), \
             mock.patch.object(w, "_pid_matches", return_value=True):
            self.assertTrue(w._pid_running(4321, Path("/tmp/router")))
        kill.assert_called_once_with(4321, 0)

    def test_posix_pid_running_reports_dead_pid(self):
        kill = mock.Mock(side_effect=ProcessLookupError)
        fake_os = SimpleNamespace(name="posix", kill=kill)
        with mock.patch.object(w, "os", fake_os), \
             mock.patch.object(w, "_pid_matches", return_value=True):
            self.assertFalse(w._pid_running(4321, Path("/tmp/router")))

    def test_engine_pid_alive_windows_uses_native_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            w.engine_pid_file(root).write_text("4321")
            kill = mock.Mock()
            fake_os = SimpleNamespace(name="nt", kill=kill)
            with mock.patch.object(w, "os", fake_os), \
                 mock.patch.object(engine, "win_pid_alive", return_value=True) as alive:
                self.assertTrue(w.engine_pid_alive(root))
            alive.assert_called_once_with(4321)
            kill.assert_not_called()

    def test_engine_pid_alive_windows_reports_dead_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            w.engine_pid_file(root).write_text("4321")
            kill = mock.Mock()
            fake_os = SimpleNamespace(name="nt", kill=kill)
            with mock.patch.object(w, "os", fake_os), \
                 mock.patch.object(engine, "win_pid_alive", return_value=False):
                self.assertFalse(w.engine_pid_alive(root))
            kill.assert_not_called()

    def test_engine_pid_alive_posix_keeps_permission_means_alive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            w.engine_pid_file(root).write_text("4321")
            fake_os = SimpleNamespace(name="posix", kill=mock.Mock(side_effect=PermissionError))
            with mock.patch.object(w, "os", fake_os):
                self.assertTrue(w.engine_pid_alive(root))


class MonitorPidTests(unittest.TestCase):
    def test_windows_pid_running_uses_native_probe(self):
        kill = mock.Mock()
        fake_os = SimpleNamespace(name="nt", kill=kill)
        with mock.patch.object(monitor, "os", fake_os), \
             mock.patch.object(engine, "win_pid_alive", return_value=True) as alive:
            self.assertTrue(monitor._pid_running(4321))
        alive.assert_called_once_with(4321)
        kill.assert_not_called()

    def test_windows_pid_running_reports_dead_pid(self):
        kill = mock.Mock()
        fake_os = SimpleNamespace(name="nt", kill=kill)
        with mock.patch.object(monitor, "os", fake_os), \
             mock.patch.object(engine, "win_pid_alive", return_value=False):
            self.assertFalse(monitor._pid_running(4321))
        kill.assert_not_called()

    def test_windows_pid_matches_reads_command_line_from_engine(self):
        root = Path("/tmp/proxy-router-monitor")
        line = f"python monitor.py --worker --root {root.resolve()} --interval 60"
        fake_os = SimpleNamespace(name="nt")
        # monitor._pid_matches delegates to pid_identity, so the Windows branch
        # is driven by pid_identity.os (patching monitor.os alone leaves POSIX
        # CI probing `ps` instead of the mocked engine PEB lookup).
        with mock.patch.object(pid_identity, "os", fake_os), \
             mock.patch.object(monitor, "os", fake_os), \
             mock.patch.object(engine, "win_process_command_line", return_value=line):
            self.assertTrue(monitor._pid_matches(1234, root))

    def test_windows_pid_matches_rejects_foreign_root(self):
        root = Path("/tmp/proxy-router-monitor")
        line = "python monitor.py --worker --root /tmp/other --interval 60"
        fake_os = SimpleNamespace(name="nt")
        with mock.patch.object(pid_identity, "os", fake_os), \
             mock.patch.object(monitor, "os", fake_os), \
             mock.patch.object(engine, "win_process_command_line", return_value=line):
            self.assertFalse(monitor._pid_matches(1234, root))

    def test_windows_pid_matches_rejects_missing_command_line(self):
        fake_os = SimpleNamespace(name="nt")
        with mock.patch.object(pid_identity, "os", fake_os), \
             mock.patch.object(monitor, "os", fake_os), \
             mock.patch.object(engine, "win_process_command_line", return_value=None):
            self.assertFalse(monitor._pid_matches(1234, Path("/tmp/proxy-router-monitor")))


if __name__ == "__main__":
    unittest.main()
