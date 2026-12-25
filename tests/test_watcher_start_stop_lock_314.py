"""#314: route_watcher.start() and stop() must serialize on start.lock."""
from __future__ import annotations

import threading

import route_watcher as w
import worker_lock


def test_stop_holds_start_lock_when_stopping(tmp_path, monkeypatch):
    """A concurrent start must not publish markers while stop unlinks them.

    Hold start.lock from a separate thread, call stop(), and assert stop
    contends on the exact same lock rather than proceeding unguarded.
    """
    lock_path = w.state_dir(tmp_path) / "start.lock"
    real_exclusive = worker_lock.exclusive
    calls = []

    def observe_exclusive(path, **kwargs):
        calls.append((path, kwargs))
        return real_exclusive(path, **kwargs)

    monkeypatch.setattr(w.worker_lock, "exclusive", observe_exclusive)

    entered = threading.Event()
    release = threading.Event()
    stop_done = threading.Event()

    def holder():
        with real_exclusive(lock_path, timeout=5):
            entered.set()
            release.wait(5)

    def stopper():
        w.stop(tmp_path, timeout=0.05, poll_interval=0.01)
        stop_done.set()

    t_holder = threading.Thread(target=holder)
    t_stop = threading.Thread(target=stopper)
    t_holder.start()
    try:
        assert entered.wait(2), "lock holder never acquired start.lock"
        t_stop.start()
        assert not stop_done.wait(0.3), "stop() ignored start.lock"
    finally:
        release.set()
        t_holder.join(3)
        t_stop.join(3)

    assert stop_done.is_set()
    assert calls, "stop() never called worker_lock.exclusive"
    assert all(path == lock_path for path, _ in calls), calls


def test_stop_reports_lock_timeout_without_clearing_markers(tmp_path, monkeypatch):
    pid_file = w.pid_file(tmp_path)
    enabled = w.enabled_file(tmp_path)
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text("999999\n")
    enabled.write_text("enabled\n")

    monkeypatch.setattr(
        w.worker_lock, "exclusive",
        lambda *args, **kwargs: (_ for _ in ()).throw(TimeoutError("start lock busy")),
    )

    result = w.stop(tmp_path)
    assert result["stopped"] is False
    assert "start lock busy" in result["error"]
    assert pid_file.read_text().strip() == "999999"
    assert enabled.exists()
