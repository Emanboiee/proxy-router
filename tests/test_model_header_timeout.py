"""Exercise production header timing against an isolated loopback upstream."""
import contextlib
import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock

import pytest

from model_relay import ModelRelay, RouterRecovery
from tests.test_model_relay import setup_router

pytestmark = [pytest.mark.enable_socket, pytest.mark.allow_hosts(["127.0.0.1"])]


@pytest.fixture
def header_path(monkeypatch):
    delays = []
    attempts = []
    tunnels = []
    result = b'data: {"choices":[{"delta":{"content":"OK"}}]}\n\ndata: [DONE]\n\n'

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            attempts.append(self.rfile.read(int(self.headers["Content-Length"])))
            entry = delays.pop(0)
            header_delay, body_delay = entry[:2]
            status = entry[2] if len(entry) > 2 else 200
            time.sleep(header_delay)
            with contextlib.suppress(OSError):
                self.send_response(status)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(result)))
                self.end_headers()
                time.sleep(body_delay)
                self.wfile.write(result)

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    upstream = Server(("127.0.0.1", 0), Upstream)

    class LocalConnection(http.client.HTTPConnection):
        # Keep production connect/request/getresponse/socket handling, replacing
        # only the CONNECT/TLS boundary with a local cleartext test upstream.
        def __init__(self, host, port, *, timeout):
            super().__init__(*upstream.server_address, timeout=timeout)

        def set_tunnel(self, host, port):
            tunnels.append((host, port))

    monkeypatch.setattr(http.client, "HTTPSConnection", LocalConnection)
    recovery = Mock()
    recovery.snapshot.return_value = ("primary", "primary", "first")
    recovery.recover_transport.return_value = True
    relay = ModelRelay(("127.0.0.1", 0), "https://model.test/v1", 1234, recovery,
                       header_timeout=0.05, timeout=1, retry_window=0.3, max_retries=2)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (upstream, relay)]
    for thread in threads:
        thread.start()

    def request(model="test-free", cancel=False):
        conn = http.client.HTTPConnection(*relay.server_address, timeout=2)
        conn.request("POST", "/v1/chat/completions", json.dumps({
            "model": model, "messages": [{"role": "user", "content": "SECRET-PROMPT"}],
            "stream": True}), {"Content-Type": "application/json", "Authorization": "Bearer SECRET-TOKEN"})
        if cancel:
            conn.close()
            return None
        response = conn.getresponse()
        request.last_headers = {key.lower(): value for key, value in response.getheaders()}
        output = response.status, response.read(), response.getheader("X-Proxy-Router-Retries")
        conn.close()
        return output

    yield request, delays, attempts, recovery, relay, result, tunnels
    for server in (relay, upstream):
        server.shutdown()
        server.server_close()
    for thread in threads:
        thread.join(timeout=3)


def test_hanging_headers_rotate_before_retry_window_without_replaying_output(header_path, caplog):
    request, delays, attempts, recovery, relay, result, tunnels = header_path
    # Widen the window so a loaded runner can never let the retry deadline
    # (not the 0.05s header budget) decide the outcome.
    relay.retry_window = 2
    relay.timeout = 2
    delays.extend([(0.2, 0), (0, 0)])
    started = time.monotonic()
    assert request() == (200, result, "1")
    # Two attempts, each cut at the header budget, finish in ~0.1s. One
    # second keeps a wide scheduling margin while still failing if the relay
    # waits out the retry window instead of rotating early.
    assert time.monotonic() - started < 1
    assert len(attempts) == 2
    assert attempts[0] == attempts[1]
    recovery.recover_transport.assert_called_once()
    recovery.recover.assert_not_called()
    assert tunnels == [("model.test", 443)] * 2
    assert "SECRET-PROMPT" not in caplog.text
    assert "SECRET-TOKEN" not in caplog.text


def test_header_timeout_retry_shares_the_transport_retry_counter(header_path):
    """A header-timeout re-attempt spends the same transport budget as a 5xx."""
    request, delays, attempts, recovery, relay, _, _ = header_path
    relay.transport_retries = 1
    delays.extend([(0.2, 0), (0, 0, 503)])
    assert request()[0] == 503
    assert len(attempts) == 2
    recovery.recover_transport.assert_called_once()
    assert request.last_headers["x-proxy-router-transport-retries"] == "1"
    assert request.last_headers["x-proxy-router-retry-exhausted"] == "transport"


def test_delayed_headers_restore_longer_stream_idle_timeout(header_path):
    request, delays, attempts, recovery, relay, result, _ = header_path
    # Leave room for CI scheduling/TCP latency while still making the body
    # arrive after the header budget and before the stream idle timeout.
    relay.header_timeout = 0.5
    relay.retry_window = 2
    relay.timeout = 2
    delays.append((0.02, 0.7))
    assert request() == (200, result, "0")
    assert len(attempts) == 1
    recovery.recover_transport.assert_not_called()


@pytest.mark.parametrize("available", [True, False])
def test_failed_headers_close_and_bound_attempts(header_path, available):
    request, delays, attempts, recovery, relay, _, _ = header_path
    recovery.recover_transport.return_value = available
    # Widen the window so the attempt count is bounded by max_retries, not by
    # a retry deadline a loaded runner can cross mid-test.
    relay.retry_window = 2
    relay.timeout = 2
    delays.extend([(0.2, 0)] * 3)
    started = time.monotonic()
    status, body, _ = request()
    assert status == 504
    assert json.loads(body)["error"]["code"] == "upstream_header_timeout"
    assert len(attempts) == (3 if available else 1)
    # Three header-budget waits worst case (~0.15s) still finish well inside
    # one second; the bound catches an unbounded retry loop, not scheduling.
    assert time.monotonic() - started < 1


def test_remaining_window_caps_a_single_header_wait(header_path):
    request, delays, attempts, recovery, relay, _, _ = header_path
    relay.header_timeout = 1
    relay.retry_window = 0.04
    delays.append((0.2, 0))
    started = time.monotonic()
    assert request()[0] == 504
    assert time.monotonic() - started < 0.2
    assert len(attempts) == 1
    recovery.recover_transport.assert_not_called()


def test_paid_model_is_not_automatically_replayed(header_path):
    request, delays, attempts, recovery, *_ = header_path
    delays.append((0.2, 0))
    assert request(model="paid-model")[0] == 504
    recovery.recover_transport.assert_not_called()


def test_cancelled_client_does_not_rotate_or_retry(header_path):
    request, delays, attempts, recovery, *_ = header_path
    delays.append((0.2, 0))
    request(cancel=True)
    time.sleep(0.3)
    assert len(attempts) <= 1
    recovery.recover_transport.assert_not_called()


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_invalid_header_budget_rejected_before_binding(timeout):
    with pytest.raises(ValueError, match="header timeout"):
        ModelRelay(("127.0.0.1", 0), "https://model.test/v1", 1234, Mock(), header_timeout=timeout)


def test_transport_recovery_does_not_record_quota_exhaustion(tmp_path, monkeypatch):
    router, paths = setup_router(tmp_path, monkeypatch)
    monkeypatch.setattr(router, "response_provider_for_host", lambda host: "proton")
    monkeypatch.setattr(router, "_automatic_proxy_mode", lambda: True)
    recovery = RouterRecovery(router, "model.test")
    snapshot = recovery.snapshot()
    assert recovery.recover_transport(snapshot, timeout=1)
    assert recovery.snapshot() != snapshot
    assert router.is_cooled_down("proton", paths[0])
    assert not router.egress_is_exhausted("proton", paths[0])
