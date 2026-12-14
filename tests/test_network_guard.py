"""Regression tests for the Wi-Fi loss guard policy and worker hardening.

``network_guard.py`` is operator-local and not part of this checkout; on main
the canonical guard worker is ``network_control.py``. These tests pin the one
policy constant both guards must share, the per-iteration config cache, and the
private no-follow worker log.
"""
import errno
import os
import stat
from unittest import mock

import pytest

import network_control as net


def _lost():
    return {"connected": False, "supported": True}


def _connected():
    return {"connected": True, "supported": True}


def test_loss_policy_is_single_sourced():
    assert net.DISCONNECT_AFTER_LOSSES == 2
    guard = net.Guard()
    assert guard.action(_lost(), enabled=True, manual_off=False, network_off=False) is None
    assert (
        guard.action(_lost(), enabled=True, manual_off=False, network_off=False)
        == "network-disconnect"
    )


def test_guard_reads_the_shared_loss_constant(monkeypatch):
    monkeypatch.setattr(net, "DISCONNECT_AFTER_LOSSES", 3)
    guard = net.Guard()
    assert guard.action(_lost(), enabled=True, manual_off=False, network_off=False) is None
    assert guard.action(_lost(), enabled=True, manual_off=False, network_off=False) is None
    assert (
        guard.action(_lost(), enabled=True, manual_off=False, network_off=False)
        == "network-disconnect"
    )


def test_reconnect_policy_uses_shared_return_constant(monkeypatch):
    assert net.RECONNECT_AFTER_RETURNS == 2
    monkeypatch.setattr(net, "RECONNECT_AFTER_RETURNS", 3)
    guard = net.Guard()
    for _ in range(2):
        assert (
            guard.action(_connected(), enabled=True, manual_off=False, network_off=True)
            is None
        )
    assert (
        guard.action(_connected(), enabled=True, manual_off=False, network_off=True)
        == "network-reconnect"
    )


def test_cached_json_reparses_only_when_the_file_changes(tmp_path):
    path = tmp_path / "router.json"
    path.write_text('{"a": 1}')
    cache = net.CachedJson()
    first = cache.read(path)
    assert first == {"a": 1}

    with mock.patch.object(net, "read_json", wraps=net.read_json) as reader:
        assert cache.read(path) is first
        reader.assert_not_called()

    path.write_text('{"a": 2, "b": 3}')  # different size guarantees a new key
    assert cache.read(path) == {"a": 2, "b": 3}

    path.unlink()
    assert cache.read(path) == {}


def test_worker_reads_unchanged_preferences_once(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    net.write_json(state / "network-preferences.json", {"disconnect_on_loss": True})
    preference_reads = []
    real_read_json = net.read_json
    ticks = 0

    def counting_read(path):
        if str(path).endswith("network-preferences.json"):
            preference_reads.append(path)
        return real_read_json(path)

    def sleep(_seconds):
        nonlocal ticks
        ticks += 1
        if ticks == 3:
            (state / "manual-off").touch()

    with mock.patch.object(
        net, "probe", side_effect=lambda root: _connected()
    ), mock.patch.object(net, "native_ssid", return_value=None), mock.patch.object(
        net, "read_json", side_effect=counting_read
    ), mock.patch.object(
        net.time, "sleep", side_effect=sleep
    ):
        net.worker(tmp_path)
    assert len(preference_reads) == 1


def test_worker_sees_preferences_rewritten_between_ticks(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    net.write_json(state / "network-preferences.json", {"disconnect_on_loss": True})
    preference_reads = []
    real_read_json = net.read_json
    ticks = 0

    def counting_read(path):
        if str(path).endswith("network-preferences.json"):
            preference_reads.append(path)
        return real_read_json(path)

    def sleep(_seconds):
        nonlocal ticks
        ticks += 1
        if ticks == 2:
            net.write_json(state / "network-preferences.json", {"disconnect_on_loss": False})
        if ticks == 3:
            (state / "manual-off").touch()

    with mock.patch.object(
        net, "probe", side_effect=lambda root: _connected()
    ), mock.patch.object(net, "native_ssid", return_value=None), mock.patch.object(
        net, "read_json", side_effect=counting_read
    ), mock.patch.object(
        net.time, "sleep", side_effect=sleep
    ):
        net.worker(tmp_path)
    assert len(preference_reads) == 2


@pytest.mark.skipif(
    not hasattr(os, "O_NOFOLLOW") or os.name == "nt",
    reason="symlink refusal needs O_NOFOLLOW",
)
def test_worker_log_is_private_and_never_follows_a_symlink(tmp_path):
    log = net.worker_log_path(tmp_path)
    log.parent.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "target.log"
    target.write_text("kept")
    os.chmod(target, 0o644)
    log.symlink_to(target)

    with pytest.raises(OSError) as caught:
        net.open_worker_log(log)
    assert caught.value.errno == errno.ELOOP
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert target.read_text() == "kept"

    log.unlink()
    with net.open_worker_log(log) as handle:
        handle.write("line\n")
    assert stat.S_IMODE(log.stat().st_mode) == 0o600

    os.chmod(log, 0o644)
    with net.open_worker_log(log):
        pass
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_start_sends_worker_output_to_the_private_log(tmp_path):
    (tmp_path / "state").mkdir()
    with mock.patch.object(net.subprocess, "Popen") as popen:
        net.start(tmp_path)
    popen.assert_called_once()
    kwargs = popen.call_args.kwargs
    assert kwargs["stdout"] is kwargs["stderr"]
    assert kwargs["stdin"] is net.subprocess.DEVNULL
    assert net.worker_log_path(tmp_path).exists()
    assert stat.S_IMODE(net.worker_log_path(tmp_path).stat().st_mode) == 0o600
