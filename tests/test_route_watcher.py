import contextlib
import io
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import route_watcher as w


class RouteWatcherTests(unittest.TestCase):
    def test_parse_ansi_target_and_client_lines(self):
        target = w.parse_line(
            "\x1b[36mINFO\x1b[0m[0020] inbound/mixed[local-proxy]: "
            "inbound connection to opencode.ai:443"
        )
        self.assertIsNotNone(target)
        assert target is not None
        self.assertEqual(target["kind"], "target")
        self.assertEqual(target["host"], "opencode.ai")
        self.assertFalse(target["failure"])

        client = w.parse_line(
            "INFO inbound/mixed[local-proxy]: inbound connection from 127.0.0.1:55180"
        )
        self.assertEqual(client, {
            "kind": "client",
            "source": "127.0.0.1",
            "line": "INFO inbound/mixed[local-proxy]: inbound connection from 127.0.0.1:55180",
        })

    def test_parse_provider_tag_from_endpoint_and_failure(self):
        event = w.parse_line(
            "ERROR endpoint/wireguard[cloudflare]: open connection to discord.com:443: TLS handshake timeout"
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event["provider"], "cloudflare")
        event = w.parse_line(
            "ERROR using outbound/wireguard[proton2]: open connection to discord.com:443: connection reset"
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event["provider"], "proton2")

    def test_parse_context_canceled_transport_candidate(self):
        event = w.parse_line(
            "ERROR connection: open connection to opencode.ai:443 using "
            "outbound/wireguard[proton]: context canceled"
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertTrue(event["failure"])
        self.assertEqual(event["failure_kind"], "context-canceled")
        self.assertEqual(event["provider"], "proton")

        info = w.parse_line(
            "INFO connection: open connection to opencode.ai:443 using "
            "outbound/wireguard[proton]: context canceled"
        )
        self.assertIsNotNone(info)
        assert info is not None
        self.assertFalse(info["failure"])
        self.assertNotIn("failure_kind", info)

    def test_context_canceled_requires_exact_target_confirmation(self):
        event = {
            "host": "opencode.ai",
            "failure": True,
            "failure_kind": "context-canceled",
        }
        with mock.patch.object(
            w,
            "probe_target",
            return_value={"host": "opencode.ai", "transport_failure": False, "status": 200},
        ) as probe, mock.patch.object(w, "append_event") as append:
            self.assertFalse(w.confirm_context_cancellation(Path("/tmp"), event))
        probe.assert_called_once_with(Path("/tmp"), "opencode.ai")
        append.assert_called_once()
        self.assertEqual(append.call_args.args[1]["kind"], "probe-confirmation")

    def test_parse_transport_failure(self):
        event = w.parse_line(
            "ERROR connection: open connection to opencode.ai:443: "
            "TLS handshake timeout"
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event["host"], "opencode.ai")
        self.assertTrue(event["failure"])

    def test_guard_requires_two_failures_and_cooldown(self):
        guard = w.RotationGuard()
        self.assertFalse(guard.record_transport_failure(100.0))
        self.assertTrue(guard.record_transport_failure(101.0))
        self.assertFalse(guard.record_transport_failure(102.0))
        self.assertFalse(guard.record_transport_failure(222.0))
        self.assertTrue(guard.record_transport_failure(223.0))

    def test_guard_discards_old_failures(self):
        guard = w.RotationGuard()
        self.assertFalse(guard.record_transport_failure(100.0))
        self.assertFalse(guard.record_transport_failure(161.0))

    def test_probe_http_failure_is_not_transport_failure(self):
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(returncode=0, stdout="503", stderr="")

        result = w.probe_target(Path("/tmp"), "opencode.ai", runner=fake_runner)
        self.assertFalse(result["transport_failure"])
        self.assertEqual(result["status"], 503)
        self.assertTrue(result["ok"])

    def test_probe_transport_failure_is_rotation_signal(self):
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(returncode=35, stdout="000", stderr="SSL_ERROR_SYSCALL")

        result = w.probe_target(Path("/tmp"), "opencode.ai", runner=fake_runner)
        self.assertTrue(result["transport_failure"])
        self.assertFalse(result["ok"])

    def _watcher_state(self):
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name)
        w.state_dir(root).mkdir(parents=True)
        w.pid_file(root).write_text("4242", encoding="ascii")
        w.enabled_file(root).write_text("enabled\n", encoding="ascii")
        return temp, root

    def test_stop_waits_until_matching_worker_exits(self):
        temp, root = self._watcher_state()
        self.addCleanup(temp.cleanup)
        with mock.patch.object(w, "_pid_running", side_effect=[True, True, False]), \
             mock.patch.object(w.os, "kill") as kill, \
             mock.patch.object(w.time, "sleep"):
            result = w.stop(root, timeout=1.0, poll_interval=0.01)
        kill.assert_called_once_with(4242, w.signal.SIGTERM)
        self.assertTrue(result["stopped"])
        self.assertFalse(w.pid_file(root).exists())
        self.assertFalse(w.enabled_file(root).exists())

    def test_stop_preserves_state_when_matching_worker_times_out(self):
        temp, root = self._watcher_state()
        self.addCleanup(temp.cleanup)
        clock = [0.0]

        def sleep(seconds):
            clock[0] += seconds

        with mock.patch.object(w, "_pid_running", return_value=True), \
             mock.patch.object(w.os, "kill") as kill, \
             mock.patch.object(w.time, "monotonic", side_effect=lambda: clock[0]), \
             mock.patch.object(w.time, "sleep", side_effect=sleep):
            result = w.stop(root, timeout=0.2, poll_interval=0.1)
        kill.assert_called_once_with(4242, w.signal.SIGTERM)
        self.assertFalse(result["stopped"])
        self.assertTrue(w.pid_file(root).exists())
        self.assertTrue(w.enabled_file(root).exists())
        self.assertIn("timeout", result["error"])

    def test_stop_never_signals_pid_when_command_identity_mismatches(self):
        temp, root = self._watcher_state()
        self.addCleanup(temp.cleanup)
        foreign_root = root.parent / "foreign-root"
        foreign = SimpleNamespace(
            returncode=0,
            stdout=f"python route_watcher.py --worker --root {foreign_root.resolve()}",
            stderr="",
        )
        with mock.patch.object(w.subprocess, "run", return_value=foreign), \
             mock.patch.object(w.os, "kill") as kill:
            self.assertFalse(w._pid_matches(root, 4242))
            result = w.stop(root)
        kill.assert_not_called()
        self.assertTrue(result["stopped"])
        self.assertTrue(result["stale"])
        self.assertFalse(w.pid_file(root).exists())
        self.assertFalse(w.enabled_file(root).exists())

    def _assert_special_root_stops(self, dirname):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / dirname
        w.state_dir(root).mkdir(parents=True)
        w.pid_file(root).write_text("4242", encoding="ascii")
        w.enabled_file(root).write_text("enabled\n", encoding="ascii")
        matching_line = (f"python {Path(w.__file__).resolve()} --worker "
                         f"--root {root.resolve()} --interval 2.0")
        matching = SimpleNamespace(returncode=0, stdout=matching_line, stderr="")
        gone = SimpleNamespace(returncode=1, stdout="", stderr="")
        if os.name == "nt":
            # Windows reads the command line through engine (ctypes), and the
            # identity check alone proves liveness: no os.kill(pid, 0) probe.
            seen = {"n": 0}

            def cmdline(pid):
                seen["n"] += 1
                return matching_line if seen["n"] <= 2 else None

            with mock.patch("engine.win_process_command_line", side_effect=cmdline), \
                 mock.patch.object(w.os, "kill") as kill:
                self.assertTrue(w._pid_matches(root, 4242))
                result = w.stop(root)
            self.assertTrue(result["stopped"])
            self.assertIn(mock.call(4242, w.signal.SIGTERM), kill.call_args_list)
            self.assertNotIn(mock.call(4242, 0), kill.call_args_list)
        else:
            with mock.patch.object(
                w.subprocess, "run", side_effect=[matching, matching, gone]
            ), mock.patch.object(w.os, "kill") as kill:
                self.assertTrue(w._pid_matches(root, 4242))
                result = w.stop(root)
            self.assertTrue(result["stopped"])
            self.assertIn(mock.call(4242, 0), kill.call_args_list)
            self.assertIn(mock.call(4242, w.signal.SIGTERM), kill.call_args_list)
        self.assertFalse(w.pid_file(root).exists())
        self.assertFalse(w.enabled_file(root).exists())

    def test_stop_matches_and_signals_worker_with_spaced_root(self):
        self._assert_special_root_stops("root with space")

    def test_stop_matches_and_signals_worker_with_quote_in_root(self):
        self._assert_special_root_stops("root's data")

    def test_stop_cleans_already_stale_state_without_signal(self):
        temp, root = self._watcher_state()
        self.addCleanup(temp.cleanup)
        with mock.patch.object(w, "_pid_running", return_value=False), \
             mock.patch.object(w.os, "kill") as kill:
            result = w.stop(root)
        kill.assert_not_called()
        self.assertTrue(result["stopped"])
        self.assertTrue(result["stale"])
        self.assertFalse(w.pid_file(root).exists())
        self.assertFalse(w.enabled_file(root).exists())

    def test_cli_off_returns_nonzero_when_stop_times_out(self):
        with mock.patch.object(w, "stop", return_value={
            "stopped": False,
            "pid": 4242,
            "error": "timeout waiting for watcher",
        }), io.StringIO() as output, contextlib.redirect_stdout(output):
            rc = w.main(["off"], root=Path("/tmp/test-watcher-root"))
            payload = json.loads(output.getvalue())
        self.assertEqual(rc, 1)
        self.assertFalse(payload["stopped"])

    def test_start_redirects_worker_stderr_to_worker_log(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        captured: dict = {}

        def fake_popen(command, **kwargs):
            captured["stderr"] = kwargs.get("stderr")
            return SimpleNamespace(pid=4242)

        with mock.patch.object(w.subprocess, "Popen", side_effect=fake_popen):
            result = w.start(root)
        self.assertTrue(result["started"])
        log = w.worker_log_file(root)
        self.assertTrue(log.is_file())
        self.assertEqual(result["log"], str(log))
        self.assertEqual(captured["stderr"].name, str(log), "worker stderr must ride worker.log")

    def test_worker_exits_after_engine_down_grace(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        with mock.patch.object(w, "engine_pid_alive", return_value=False):
            rc = w.worker(root, interval=0.05, sleep=lambda _: None)
        self.assertEqual(rc, 0)
        self.assertFalse(w.enabled_file(root).exists(), "worker must clean up its markers")
        self.assertFalse(w.pid_file(root).exists())

    def test_worker_rejects_invalid_config_before_starting(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "router.json").write_text("{")

        with self.assertRaisesRegex(w.RouterConfigError, "invalid router.json"):
            w.worker(root, interval=0.05, sleep=lambda _: None)

        self.assertFalse(w.enabled_file(root).exists())
        self.assertFalse(w.pid_file(root).exists())

    def test_worker_rejects_invalid_port_before_starting(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "router.json").write_text(json.dumps({
            "routes": [{"domains": ["example.com"]}],
            "port": "2081",
        }))

        with self.assertRaisesRegex(w.RouterConfigError, "port must be an integer"):
            w.worker(root, interval=0.05, sleep=lambda _: None)

        self.assertFalse(w.enabled_file(root).exists())
        self.assertFalse(w.pid_file(root).exists())

    def test_worker_keeps_running_while_engine_alive(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        ticks = 0

        def fake_sleep(_):
            nonlocal ticks
            ticks += 1
            if ticks >= 3:
                w.enabled_file(root).unlink(missing_ok=True)

        with mock.patch.object(w, "engine_pid_alive", return_value=True):
            rc = w.worker(root, interval=0.05, sleep=fake_sleep)
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(ticks, 3)

    def test_worker_rotates_after_context_canceled_probe_confirmation(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        w.state_dir(root).mkdir(parents=True)
        (root / "router.json").write_text(json.dumps({
            "routes": [{"id": "opencode", "domains": ["opencode.ai"], "provider": "proton"}],
        }))
        lines = [
            "ERROR connection: open connection to opencode.ai:443 using "
            "outbound/wireguard[proton]: context canceled\n",
            "ERROR connection: open connection to opencode.ai:443 using "
            "outbound/wireguard[proton]: context canceled\n",
        ]
        reads = [0]
        calls = []

        def fake_read(_path, offset):
            if reads[0] == 0:
                reads[0] += 1
                return offset, lines
            return offset, []

        def stop_after_tick(_seconds):
            w.enabled_file(root).unlink(missing_ok=True)

        with mock.patch.object(w, "engine_pid_alive", return_value=True), \
             mock.patch.object(w, "_read_new_lines", side_effect=fake_read), \
             mock.patch.object(w, "client_snapshot", return_value=[]), \
             mock.patch.object(w, "_network_check_hop"), \
             mock.patch.object(w, "_underlay_healthy", return_value=True), \
             mock.patch.object(w, "probe_target", return_value={
                 "host": "opencode.ai", "transport_failure": True,
                 "error": "SSL_ERROR_SYSCALL",
             }), \
             mock.patch.object(w, "rotate_provider", side_effect=lambda *args, **kwargs: calls.append(args) or {"rotated": True}):
            rc = w.worker(root, interval=0.05, sleep=stop_after_tick)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [(root.resolve(), "proton")])

    def test_worker_log_rotation_defers_when_underlay_down(self):
        """#176: the log-driven rotation path must honor the same underlay gate
        as the probe-driven path — a Wi-Fi flap must not rotate the WG lane."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        w.state_dir(root).mkdir(parents=True)
        (root / "router.json").write_text(json.dumps({
            "routes": [{"id": "opencode", "domains": ["opencode.ai"], "provider": "proton"}],
        }))
        lines = [
            "ERROR connection: open connection to opencode.ai:443 using "
            "outbound/wireguard[proton]: context canceled\n",
            "ERROR connection: open connection to opencode.ai:443 using "
            "outbound/wireguard[proton]: context canceled\n",
        ]
        reads = [0]
        calls = []

        def fake_read(_path, offset):
            if reads[0] == 0:
                reads[0] += 1
                return offset, lines
            return offset, []

        def stop_after_tick(_seconds):
            w.enabled_file(root).unlink(missing_ok=True)

        with mock.patch.object(w, "engine_pid_alive", return_value=True), \
             mock.patch.object(w, "_read_new_lines", side_effect=fake_read), \
             mock.patch.object(w, "client_snapshot", return_value=[]), \
             mock.patch.object(w, "_network_check_hop"), \
             mock.patch.object(w, "_underlay_healthy", return_value=False), \
             mock.patch.object(w, "probe_target", return_value={
                 "host": "opencode.ai", "transport_failure": True,
                 "error": "SSL_ERROR_SYSCALL",
             }), \
             mock.patch.object(w, "rotate_provider", side_effect=lambda *args, **kwargs: calls.append(args) or {"rotated": True}):
            rc = w.worker(root, interval=0.05, sleep=stop_after_tick)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [], "log-driven rotation must defer when underlay is down")

    def test_log_deferral_does_not_consume_failure_counter(self):
        """Deploy seat P1: a Wi-Fi flap that defers rotation must NOT consume the
        two-failure counter — a genuine dead exit right after must still rotate."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        w.state_dir(root).mkdir(parents=True)
        (root / "router.json").write_text(json.dumps({
            "routes": [{"id": "discord", "domains": ["discord.com"], "provider": "cloudflare"}],
        }))
        line = ("ERROR using outbound/wireguard[cloudflare]: open connection to "
                "discord.com:443: connection reset\n")
        reads = [0]

        def fake_read(_path, offset):
            if reads[0] == 0:
                reads[0] += 1
                return offset, [line, line]
            return offset, []

        def stop(_seconds):
            w.enabled_file(root).unlink(missing_ok=True)

        with mock.patch.object(w, "engine_pid_alive", return_value=True), \
             mock.patch.object(w, "_read_new_lines", side_effect=fake_read), \
             mock.patch.object(w, "client_snapshot", return_value=[]), \
             mock.patch.object(w, "_network_check_hop"), \
             mock.patch.object(w, "_underlay_healthy", return_value=False), \
             mock.patch.object(w, "probe_target", return_value={"transport_failure": False}), \
             mock.patch.object(w.RotationGuard, "record_transport_failure", return_value=False) as spy:
            w.worker(root, interval=0.05, sleep=stop)
        # A down underlay must defer BEFORE touching the failure counter, so the
        # two-failure budget survives for a genuine dead exit after the flap.
        spy.assert_not_called()
        # The deferral must be observable in the event log.
        events = [json.loads(line) for line in
                  (w.events_file(root).read_text().splitlines() if w.events_file(root).exists() else [])]
        self.assertTrue(any(e.get("kind") == "rotation_deferred" for e in events), events)

    def test_worker_rotates_provider_from_outbound_tag(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        w.state_dir(root).mkdir(parents=True)
        (root / "router.json").write_text(json.dumps({
            "routes": [{"id": "discord", "domains": ["discord.com"], "provider": "cloudflare"}],
            "routing": {"mode": "vpn-list", "vpn_domains": ["discord.com"]},
        }))
        lines = [
            "ERROR using outbound/wireguard[cloudflare]: open connection to discord.com:443: connection reset\n",
            "ERROR using outbound/wireguard[cloudflare]: open connection to discord.com:443: connection reset\n",
        ]
        reads = [0]
        calls = []

        def fake_read(_path, offset):
            if reads[0] == 0:
                reads[0] += 1
                return offset, lines
            return offset, []

        def stop_after_tick(_seconds):
            w.enabled_file(root).unlink(missing_ok=True)

        with mock.patch.object(w, "engine_pid_alive", return_value=True), \
             mock.patch.object(w, "_read_new_lines", side_effect=fake_read), \
             mock.patch.object(w, "client_snapshot", return_value=[]), \
             mock.patch.object(w, "_network_check_hop"), \
             mock.patch.object(w, "_underlay_healthy", return_value=True), \
             mock.patch.object(w, "probe_target", return_value={"transport_failure": False}), \
             mock.patch.object(w, "rotate_provider", side_effect=lambda *args, **kwargs: calls.append(args) or {"rotated": False}):
            rc = w.worker(root, interval=0.05, sleep=stop_after_tick)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [(root.resolve(), "cloudflare")])

    def test_worker_sigterm_self_cleans_markers_after_exit(self):
        """AC4: a SIGTERM'd worker exits through its finally and removes its
        own markers; nobody has to unlink state under a live process.

        The real signal handler raises SystemExit from inside the sleep call;
        simulate it inline (spawning a real worker subprocess is blocked by
        the test safety harness) with a sleep that raises on the first tick.
        """
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        # Give the worker a live engine pid so it does NOT hit the
        # ENGINE_DOWN_GRACE exit and self-terminate before our simulated
        # SIGTERM lands.
        (root / "sing-box.pid").write_text(str(os.getpid()))
        with mock.patch.object(w, "engine_pid_alive", return_value=True):
            with self.assertRaises(SystemExit):
                w.worker(root, interval=0.05, sleep=lambda _: (_ for _ in ()).throw(SystemExit(0)))
        self.assertFalse(w.pid_file(root).exists(), "worker must clean pid marker")
        self.assertFalse(w.enabled_file(root).exists(), "worker must clean enabled marker")

    def test_stop_waits_for_exit_and_cleans_only_after_confirmed(self):
        """AC3+AC4: stop() is synchronous - it signals, waits for the worker to
        actually exit, and removes markers only after that exit is confirmed.

        Worker spawns are blocked by the test safety harness, so simulate the
        synchronous wait with a mocked _pid_running that goes live -> gone.
        """
        temp, root = self._watcher_state()
        self.addCleanup(temp.cleanup)
        with mock.patch.object(w, "_pid_running", side_effect=[True, True, False]), \
             mock.patch.object(w.os, "kill") as kill:
            result = w.stop(root)
        self.assertTrue(result["stopped"])
        kill.assert_called_once_with(4242, w.signal.SIGTERM)
        self.assertFalse(w.pid_file(root).exists())
        self.assertFalse(w.enabled_file(root).exists())

    def test_stop_never_signals_foreign_pid(self):
        """AC3: a stale/foreign pid file must never cause signal delivery to an
        unrelated process; stale markers are still cleaned up."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        victim = subprocess.Popen(["sleep", "30"])
        # LIFO cleanups: signal first, then reap. A kill-only cleanup races
        # the safety harness's teardown check, which polls the child right
        # after the test and reports a just-killed-but-unreaped PID as a leak.
        self.addCleanup(victim.wait)
        self.addCleanup(victim.kill)
        (root / "sing-box.pid").write_text(str(victim.pid))
        w.pid_file(root).parent.mkdir(parents=True, exist_ok=True)
        w.pid_file(root).write_text(str(victim.pid))
        w.enabled_file(root).write_text("enabled\n")

        result = w.stop(root)
        self.assertTrue(result["stopped"])
        self.assertEqual(victim.poll(), None, "foreign process must survive stop()")
        self.assertFalse(w.pid_file(root).exists(), "stale markers are removed")
        self.assertFalse(w.enabled_file(root).exists())

    def test_missing_router_config_uses_explicit_first_run_port(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.assertEqual(w.router_port(root), 2080)

    def test_router_port_rejects_wrong_field_type(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "router.json").write_text(json.dumps({"port": "2081"}))
        with self.assertRaisesRegex(w.RouterConfigError, "port must be an integer"):
            w.router_port(root)

    def test_start_rejects_invalid_router_port_before_marking_or_spawning(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "router.json").write_text(json.dumps({"port": "2081"}))

        with mock.patch.object(w.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(w.RouterConfigError, "port must be an integer"):
                w.start(root)

        popen.assert_not_called()
        self.assertFalse(w.enabled_file(root).exists())
        self.assertFalse(w.pid_file(root).exists())

    def test_router_port_reads_custom_port(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "router.json").write_text(json.dumps({"port": 2081}))
        self.assertEqual(w.router_port(root), 2081)

    def test_client_snapshot_uses_configured_port(self):
        """AC6: client_snapshot must probe the configured listener port, not a
        hardcoded 2080."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "router.json").write_text(json.dumps({"port": 2081}))
        captured: dict = {}

        def fake_runner(args, **kwargs):
            captured["args"] = args
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(w.sys, "platform", "darwin"):
            w.client_snapshot(root, runner=fake_runner)
        self.assertIn("-iTCP:2081", captured["args"], f"args: {captured['args']}")

    def test_probe_target_uses_configured_port(self):
        """AC6: probe_target must route through the configured port."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "router.json").write_text(json.dumps({"port": 2081}))
        captured: dict = {}

        def fake_runner(args, **kwargs):
            captured["args"] = args
            return SimpleNamespace(returncode=0, stdout="200", stderr="")

        result = w.probe_target(root, "opencode.ai", runner=fake_runner)
        self.assertTrue(result["ok"])
        self.assertIn("--proxy", captured["args"])
        self.assertIn("http://127.0.0.1:2081", captured["args"])

    def test_append_event_hands_ownership_back_to_sudo_user(self):
        """AC5: a root-owned worker hands fresh event files back to the user
        that elevated it, instead of stranding a 0600 root file."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        chowned: list[tuple] = []

        # create=True: Windows has no geteuid/chown, the sudo hand-back is POSIX-only.
        with mock.patch.object(os, "geteuid", return_value=0, create=True), \
             mock.patch.dict(os.environ, {"SUDO_UID": "501", "SUDO_GID": "20"}), \
             mock.patch.object(os, "chown", side_effect=lambda path, uid, gid: chowned.append((path, uid, gid)), create=True):
            w.append_event(root, {"kind": "probe", "host": "opencode.ai"})
        self.assertEqual(len(chowned), 1)
        path, uid, gid = chowned[0]
        self.assertEqual(str(path), str(w.events_file(root)))
        self.assertEqual(uid, 501)
        self.assertEqual(gid, 20)

    def test_append_event_enforces_event_line_cap(self):
        """EVENT_MAX_LINES is declared but must actually bound events.jsonl.

        The byte cap rotates the whole file, but a trickle of small events can
        exceed 5000 lines while staying far below EVENT_MAX_BYTES. Keep the
        newest EVENT_MAX_LINES lines and drop the oldest.
        """
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        path = w.events_file(root)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "".join(
                json.dumps({"kind": "old", "n": i}, separators=(",", ":")) + "\n"
                for i in range(w.EVENT_MAX_LINES + 20)
            ),
            encoding="utf-8",
        )

        w.append_event(root, {"kind": "new", "host": "opencode.ai"})

        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), w.EVENT_MAX_LINES)
        self.assertIn('"kind":"new"', lines[-1])
        self.assertNotIn('{"kind":"old","n":0}', lines)

    def test_append_event_does_not_touch_ownership_as_user(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        with mock.patch.object(os, "geteuid", return_value=501, create=True), \
             mock.patch.object(os, "chown", side_effect=AssertionError("must not chown as user"), create=True):
            w.append_event(root, {"kind": "probe", "host": "opencode.ai"})
        self.assertTrue(w.events_file(root).is_file())


class EngineEnsureManualOffTests(unittest.TestCase):
    """AC1: manual-off is quiescent, not healthy - ensure must report a
    distinct code so supervisors stop maintenance instead of probing a
    deliberately disconnected tunnel."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "state").mkdir(parents=True)

    def tearDown(self):
        self._tmp.cleanup()

    def _write_marker(self):
        (self.root / "state" / "manual-off").write_text("manual stop\n")

    def test_ensure_returns_quiescent_code_under_manual_off(self):
        import router as r
        # Patch module paths like the router test suite does.
        r.ROOT = self.root.resolve()
        r.MANUAL_OFF_FILE = self.root / "state" / "manual-off"
        self._write_marker()
        self.assertEqual(r.engine_ensure(), 3,
                         "manual-off must read as quiescent (3), not healthy (0)")


if __name__ == "__main__":
    unittest.main()


class ProviderForHostTests(unittest.TestCase):
    def _root_with_routes(self, routes, routing=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        data = {"routes": routes}
        if routing is not None:
            data["routing"] = routing
        (root / "router.json").write_text(json.dumps(data))
        return root

    def test_missing_router_config_uses_explicit_first_run_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(w.critical_domains(Path(tmp)), ("opencode.ai",))

    def test_malformed_router_json_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "router.json").write_text("{")
            with self.assertRaisesRegex(w.RouterConfigError, "invalid router.json"):
                w.critical_domains(root)

    def test_existing_empty_routes_do_not_guess_a_critical_domain(self):
        root = self._root_with_routes([])
        self.assertEqual(w.critical_domains(root), ())

    def test_maps_host_to_its_route_provider(self):
        root = self._root_with_routes([
            {"id": "twitch", "domains": ["twitch.tv"], "provider": "proton"},
            {"id": "school", "domains": ["discord.com"], "provider": "cloudflare"},
        ])
        self.assertEqual(w.provider_for_host(root, "discord.com"), "cloudflare")
        self.assertEqual(w.provider_for_host(root, "www.twitch.tv"), "proton")

    def test_vpn_list_ignores_unlisted_routes(self):
        root = self._root_with_routes([
            {"id": "direct", "domains": ["direct.example"], "provider": "proton"},
            {"id": "discord", "domains": ["discord.com"], "provider": "cloudflare"},
        ], {"mode": "vpn-list", "vpn_domains": ["discord.com"]})
        self.assertIsNone(w.provider_for_host(root, "direct.example"))
        self.assertEqual(w.provider_for_host(root, "discord.com"), "cloudflare")
        self.assertEqual(w.critical_domains(root), ("discord.com",))

    def test_empty_vpn_list_has_no_critical_targets(self):
        root = self._root_with_routes([
            {"id": "direct", "domains": ["direct.example"], "provider": "proton"},
        ], {"mode": "vpn-list", "vpn_domains": []})
        self.assertIsNone(w.provider_for_host(root, "direct.example"))
        self.assertEqual(w.critical_domains(root), ())

    def test_actual_outbound_provider_is_parsed(self):
        event = w.parse_line(
            "ERROR connection: open connection to discord.com:443 using "
            "outbound/wireguard[proton2]: connection reset"
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event["provider"], "proton2")

    def test_first_matching_route_wins(self):
        root = self._root_with_routes([
            {"id": "a", "domains": ["x.com"], "provider": "proton"},
            {"id": "b", "domains": ["x.com"], "provider": "cloudflare"},
        ])
        self.assertEqual(w.provider_for_host(root, "x.com"), "proton")

    def test_unmatched_host_returns_none(self):
        root = self._root_with_routes([
            {"id": "a", "domains": ["x.com"], "provider": "proton"},
        ])
        self.assertIsNone(w.provider_for_host(root, "other.com"))

    def test_unreadable_config_returns_none(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.assertIsNone(w.provider_for_host(Path(tmp.name), "x.com"))

    def test_provider_for_host_follows_active_fallback(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "state" / "fallback").mkdir(parents=True)
        (root / "router.json").write_text(json.dumps({
            "providers": {
                "proton": {"fallback_providers": ["cloudflare"]},
                "cloudflare": {},
            },
            "routes": [{"id": "discord", "domains": ["discord.com"], "provider": "proton"}],
        }))
        (root / "state" / "fallback" / "proton.json").write_text(
            json.dumps({"provider": "cloudflare"})
        )
        assert w.provider_for_host(root, "discord.com") == "cloudflare"

    def test_provider_for_host_rejects_path_like_provider_names(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "router.json").write_text(json.dumps({
            "providers": {"../../outside": {}},
            "routes": [{"id": "bad", "domains": ["discord.com"],
                        "provider": "../../outside"}],
        }))
        assert w.provider_for_host(root, "discord.com") is None

    def test_underlay_check_reads_connected_flag(self):
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(returncode=0, stdout='{"connected": true}', stderr="")
        self.assertTrue(w._underlay_healthy(Path("/tmp"), runner=fake_runner))

    def test_underlay_check_defers_when_disconnected(self):
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(returncode=1, stdout='{"connected": false}', stderr="")
        self.assertFalse(w._underlay_healthy(Path("/tmp"), runner=fake_runner))

    def test_underlay_check_defers_on_unavailable_or_malformed(self):
        def boom(*args, **kwargs):
            raise OSError("no controller")
        self.assertFalse(w._underlay_healthy(Path("/tmp"), runner=boom))
        def malformed(*args, **kwargs):
            return SimpleNamespace(returncode=0, stdout="not json", stderr="")
        self.assertFalse(w._underlay_healthy(Path("/tmp"), runner=malformed))

    def test_underlay_check_defers_when_probe_unavailable(self):
        """#176: a fail-open probe (connected=true, supported=false,
        identity=unavailable) is UNKNOWN, not healthy. Rotating on it reloads
        the WireGuard lane during a missing/unknown underlay."""
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(
                returncode=0,
                stdout='{"connected": true, "supported": false, "identity": "unavailable"}',
                stderr="",
            )
        self.assertFalse(w._underlay_healthy(Path("/tmp"), runner=fake_runner))

    def test_rotation_deferred_preserves_failure_evidence(self):
        """#176: an underlay flap must not consume the two-failure counter."""
        guard = w.RotationGuard()
        self.assertFalse(guard.record_transport_failure(100.0, "opencode.ai"))
        # Deferral path (as in watch_worker) does not call the guard at all.
        self.assertFalse(w._underlay_healthy(Path("/tmp"),
                         runner=lambda *a, **k: SimpleNamespace(returncode=1, stdout="{}", stderr="")))
        self.assertTrue(guard.record_transport_failure(101.0, "opencode.ai"))

    def test_explicit_underlay_signal_detected_in_probe_error(self):
        """#176: no-route/unreachable curl stderr is tagged as underlay."""
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(returncode=7, stdout="000",
                                   stderr="curl: (7) Failed to connect: network is unreachable")
        result = w.probe_target(Path("/tmp"), "opencode.ai", runner=fake_runner)
        self.assertTrue(result["transport_failure"])
        self.assertTrue(result["underlay_signal"])

    def test_ordinary_transport_failure_is_not_underlay(self):
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(returncode=35, stdout="000",
                                   stderr="curl: (35) TLS handshake failure")
        result = w.probe_target(Path("/tmp"), "opencode.ai", runner=fake_runner)
        self.assertTrue(result["transport_failure"])
        self.assertFalse(result["underlay_signal"])

    def test_no_route_to_host_is_underlay(self):
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(returncode=7, stdout="000",
                                   stderr="curl: (7) no route to host")
        result = w.probe_target(Path("/tmp"), "opencode.ai", runner=fake_runner)
        self.assertTrue(result["underlay_signal"])

    def test_tunnel_not_ready_signal_defers_in_probe_and_log(self):
        """#176: explicit tunnel-not-ready signals defer rotation rather than rotating."""
        def fake_runner(*args, **kwargs):
            return SimpleNamespace(returncode=7, stdout="000",
                                   stderr="curl: (7) wireguard tunnel not ready")
        result = w.probe_target(Path("/tmp"), "discord.com", runner=fake_runner)
        self.assertTrue(result["transport_failure"])
        self.assertTrue(result["underlay_signal"])

        event = w.parse_line(
            "ERROR open connection to discord.com:443 using outbound/wireguard[proton2]: tunnel-not-ready"
        )
        self.assertIsNotNone(event)
        self.assertTrue(event["failure"])
        self.assertTrue(event["underlay_signal"])

    def test_underlay_check_treats_stale_or_future_timestamp_as_unknown(self):
        """#176: stale or future network-health timestamps read as unknown."""
        stale = json.dumps({
            "connected": True, "supported": True, "identity": "available",
            "checked_at": int(time.time()) - 300,
        })
        future = json.dumps({
            "connected": True, "supported": True, "identity": "available",
            "checked_at": int(time.time()) + 300,
        })
        fresh = json.dumps({
            "connected": True, "supported": True, "identity": "available",
            "checked_at": int(time.time()),
        })
        self.assertFalse(w._underlay_healthy(
            Path("/tmp"), runner=lambda *a, **k: SimpleNamespace(returncode=0, stdout=stale, stderr="")
        ))
        self.assertFalse(w._underlay_healthy(
            Path("/tmp"), runner=lambda *a, **k: SimpleNamespace(returncode=0, stdout=future, stderr="")
        ))
        self.assertTrue(w._underlay_healthy(
            Path("/tmp"), runner=lambda *a, **k: SimpleNamespace(returncode=0, stdout=fresh, stderr="")
        ))

    def test_issue_176_isolated_port_2281_acceptance_matrix(self):
        """#176 acceptance matrix on isolated root + non-production port 2281 (never 2080)."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "state").mkdir()
            (root / "logs").mkdir()
            (root / "router.json").write_text(json.dumps({
                "port": 2281,
                "providers": {"proton2": {"directory": "providers/proton2"}},
                "routes": [{"id": "discord", "provider": "proton2", "domains": ["discord.com"]}],
            }))
            (root / "logs" / "sing-box.log").write_text("")

            probed_proxies: list[str] = []
            rotations: list[tuple[str, str | None]] = []
            underlay_state = {"healthy": False}
            ticks = {"n": 0}

            def fake_probe(r, host, **kw):
                probed_proxies.append(f"http://127.0.0.1:{w.router_port(r)}")
                if ticks["n"] == 1:
                    return {"ok": False, "transport_failure": True, "underlay_signal": True,
                            "error": "tunnel-not-ready", "host": host}
                return {"ok": False, "transport_failure": True, "underlay_signal": False,
                        "error": "tls handshake reset", "host": host}

            def fake_rotate(r, provider, host=None):
                rotations.append((provider, host))
                return {"ok": True, "provider": provider, "host": host}

            def fake_sleep(_sec):
                ticks["n"] += 1
                clock["t"] += float(w.PROBE_EVERY_SECONDS + 1.0)
                if ticks["n"] == 3:
                    assert rotations == [], f"unexpected rotation during underlay outage: {rotations}"
                    underlay_state["healthy"] = True
                if ticks["n"] >= 6:
                    w.enabled_file(root).unlink(missing_ok=True)

            clock = {"t": 1000.0}

            with mock.patch.object(w, "engine_pid_alive", return_value=True), \
                 mock.patch.object(w, "_underlay_healthy", side_effect=lambda *_a, **_k: underlay_state["healthy"]), \
                 mock.patch.object(w, "probe_target", side_effect=fake_probe), \
                 mock.patch.object(w, "rotate_provider", side_effect=fake_rotate), \
                 mock.patch.object(w, "_network_check_hop", return_value=None), \
                 mock.patch.object(w, "client_snapshot", return_value=[]), \
                 mock.patch.object(w.signal, "signal", return_value=None), \
                 mock.patch.object(w.time, "monotonic", side_effect=lambda: clock["t"]):
                w.worker(root, interval=0.5, sleep=fake_sleep)

            self.assertTrue(probed_proxies)
            self.assertTrue(all(p == "http://127.0.0.1:2281" for p in probed_proxies))
            self.assertFalse(any("2080" in p for p in probed_proxies))
            self.assertEqual(rotations, [("proton2", "discord.com")])
            events = [json.loads(line) for line in w.events_file(root).read_text().splitlines() if line.strip()]
            reasons = {e.get("reason") for e in events if e.get("kind") == "rotation_deferred"}
            self.assertIn("underlay_unavailable", reasons)
            self.assertIn("explicit_underlay_signal", reasons)
