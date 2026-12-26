"""Regression tests for Windows backend latency, locking, and freeze fixes."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dashboard_profile_manager
import engine
import network_control
import worker_lock

ROOT = Path(__file__).resolve().parents[1]


class WindowsBackendPerfTests(unittest.TestCase):
    def test_win_subprocess_kwargs_suppresses_console_window_on_nt(self):
        with mock.patch.object(engine.os, "name", "nt"):
            plain = engine.win_subprocess_kwargs()
            self.assertEqual(plain, {"creationflags": engine.CREATE_NO_WINDOW})
            detached = engine.win_subprocess_kwargs(detached=True)
            self.assertEqual(
                detached,
                {"creationflags": engine.CREATE_NO_WINDOW | engine.CREATE_NEW_PROCESS_GROUP},
            )
        with mock.patch.object(engine.os, "name", "posix"):
            self.assertEqual(engine.win_subprocess_kwargs(), {})
            self.assertEqual(
                engine.win_subprocess_kwargs(detached=True),
                {"start_new_session": True},
            )

    def test_windows_engine_command_matching_handles_backslashes_spaces_and_case(self):
        with mock.patch.object(engine.os, "name", "nt"):
            engine._argv_cache = None
            expected_cmd = engine.expected_engine_command(
                lambda: r"C:\Users\John Doe\AppData\Local\proxy-router\bin\sing-box.exe",
                r"C:\Users\John Doe\AppData\Local\proxy-router\sing-box.json",
            )
            argv = engine.expected_engine_argv(expected_cmd)
            self.assertIsNotNone(argv)
            actual = (
                r'"c:\users\john doe\appdata\local\proxy-router\bin\sing-box.exe" '
                r'run -c "C:\Users\John Doe\AppData\Local\proxy-router\sing-box.json"'
            )
            self.assertTrue(engine.command_is_our_engine(actual, argv))
            wrong = (
                r'"C:\Users\John Doe\AppData\Local\proxy-router\bin\sing-box.exe" '
                r'run -c "C:\Other\sing-box.json"'
            )
            self.assertFalse(engine.command_is_our_engine(wrong, argv))
            engine._argv_cache = None

    def test_dashboard_read_cli_does_not_block_on_engine_lock(self):
        with tempfile.TemporaryDirectory(prefix="pr-win-lock-") as tmp:
            root = Path(tmp)
            (root / "state").mkdir(parents=True, exist_ok=True)
            (root / "router.json").write_text(
                json.dumps({"port": 2080, "providers": {}, "routes": [], "vpn": {}}),
                encoding="utf-8",
            )
            env = {**os.environ, "PROXY_ROUTER_ROOT": str(root)}
            with worker_lock.exclusive(root / "state" / "engine.lock", timeout=1.0):
                for subcmd in ("state", "exit-map"):
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "router.py"), "dashboard", subcmd],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        env=env,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    payload = json.loads(result.stdout)
                    self.assertIsInstance(payload, dict)

    def test_validate_config_reuses_cached_router_without_reexecuting(self):
        with tempfile.TemporaryDirectory(prefix="pr-win-val-") as tmp:
            root = Path(tmp)
            cfg = {"port": 2080, "providers": {}, "routes": [], "vpn": {}}
            dashboard_profile_manager._validate_config(root, cfg)
            with mock.patch.object(
                dashboard_profile_manager.importlib.util,
                "spec_from_file_location",
                side_effect=AssertionError("router.py must not be re-imported per save"),
            ):
                dashboard_profile_manager._validate_config(root, cfg)

    def test_network_probe_preserves_injected_win32_runner_contract(self):
        calls = []

        def fake_runner(cmd, **kwargs):
            calls.append(cmd)
            if cmd[0] == "powershell.exe":
                return subprocess.CompletedProcess(cmd, 0, stdout='[{"Status":"Up"}]', stderr="")
            return subprocess.CompletedProcess(
                cmd, 0, stdout="    State : connected\n    SSID : OfficeWiFi\n", stderr=""
            )

        with tempfile.TemporaryDirectory(prefix="pr-win-net-") as tmp:
            res = network_control.probe(Path(tmp), runner=fake_runner, platform="win32")
        self.assertTrue(res["supported"])
        self.assertTrue(res["connected"])
        self.assertEqual(res["ssid"], "OfficeWiFi")
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
