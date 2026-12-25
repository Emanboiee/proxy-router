"""429 recovery belongs below model clients; no prompts or model changes on retry."""
from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from model_relay import ModelRelay, RelayHandler, RouterRecovery, read_prefix
from tests.test_proxy_provider import load_router, proxy_config, write_conf

pytestmark = [pytest.mark.enable_socket, pytest.mark.allow_hosts(['127.0.0.1'])]


@pytest.fixture
def relay_path():
    attempts = []
    statuses = []
    body = b'data: {"choices":[{"delta":{"content":"hello"}}]}\n\ndata: [DONE]\n\n'

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            attempts.append((self.path, self.rfile.read(int(self.headers['Content-Length'])),
                             self.headers.get('Authorization')))
            status = statuses.pop(0)
            response = extra = None
            if isinstance(status, tuple):
                status, response, *rest = status
                extra = rest[0] if rest else None
            if response is None:
                response = b'{"error":{"type":"RateLimitError"}}' if status == 429 else body
            self.send_response(status)
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.send_header('Content-Type', 'text/event-stream' if status == 200 else 'application/json')
            self.send_header('Content-Length', str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    class Recovery:
        def __init__(self):
            self.exit = 0
            self.switches = 0
            self.available = True
            self.deadlines = []

        def snapshot(self):
            return self.exit

        def recover(self, expected, deadline=None):
            assert expected == self.exit
            self.switches += 1
            self.deadlines.append(deadline)
            if self.available:
                self.exit += 1
            return self.available

    upstream = ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    recovery = Recovery()
    relay = ModelRelay(('127.0.0.1', 0), 'https://example.test/zen/v1', 1, recovery, max_retries=3)

    def open_upstream(method, path, data, headers, *, remaining=None):
        conn = http.client.HTTPConnection(*upstream.server_address, timeout=3)
        conn.request(method, '/zen/v1' + path, data, headers)
        return conn, conn.getresponse()

    relay.open_upstream = open_upstream
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (upstream, relay)]
    for t in threads:
        t.start()

    def request(model='test-free', *, stream=True, kind=None):
        payload = json.dumps({'model': model, 'messages': [{'role': 'user', 'content': 'unchanged'}],
                              'stream': stream}).encode()
        headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer test-only'}
        if kind is not None:
            headers['X-Proxy-Router-Request-Kind'] = kind
        conn = http.client.HTTPConnection(*relay.server_address, timeout=5)
        conn.request('POST', '/v1/chat/completions', payload, headers)
        response = conn.getresponse()
        request.last_headers = {k.lower(): v for k, v in response.getheaders()}
        result = response.status, response.read(), response.getheader('X-Proxy-Router-Retries')
        request.last_content_type = response.getheader('Content-Type')
        conn.close()
        return result

    request.relay = relay
    yield request, statuses, attempts, recovery, body
    for s in (relay, upstream):
        s.shutdown()
        s.server_close()
    for t in threads:
        t.join(timeout=3)


def test_partial_request_headers_close_within_header_budget(relay_path):
    """A client that never finishes HTTP headers must not hold a relay thread."""
    request, *_ = relay_path
    request.relay.header_timeout = 0.3
    with socket.create_connection(request.relay.server_address, timeout=2) as conn:
        conn.sendall(b'POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n')
        started = time.monotonic()
        assert conn.recv(1) == b''
        assert time.monotonic() - started < 2


def test_silent_client_closes_within_header_budget(relay_path):
    """#310: the deadline is armed before the first header byte is read."""
    request, *_ = relay_path
    request.relay.header_timeout = 0.3
    with socket.create_connection(request.relay.server_address, timeout=2) as conn:
        started = time.monotonic()
        assert conn.recv(1) == b''
        assert time.monotonic() - started < 2


def test_429s_rotate_and_replay_same_model_before_streaming(relay_path):
    request, statuses, attempts, recovery, body = relay_path
    statuses.extend([429, 429, 200])
    assert request() == (200, body, '2')
    assert recovery.switches == 2
    assert attempts[0] == attempts[1] == attempts[2]
    assert attempts[0][0] == '/zen/v1/chat/completions'


def test_relay_429_threads_the_upstream_retry_after_into_recovery(relay_path):
    """The relay observes the 429 first: the reset it names reaches recovery."""
    request, statuses, _attempts, recovery, _body = relay_path
    statuses.extend([(429, b'{"error":{"type":"RateLimitError"}}',
                      {'Retry-After': '31036'}), 200])
    request()
    assert recovery.switches == 1
    assert len(recovery.deadlines) == 1
    assert abs(recovery.deadlines[0] - (time.time() + 31036)) <= 60


def test_relay_429_without_a_retry_after_passes_no_deadline(relay_path):
    """No header is not a deadline: recovery keeps the policy duration."""
    request, statuses, _attempts, recovery, _body = relay_path
    statuses.extend([429, 200])
    request()
    assert recovery.switches == 1
    assert recovery.deadlines == [None]


def test_exhaustion_exposes_final_429_and_bounds_retries(relay_path):
    request, statuses, attempts, recovery, _ = relay_path
    statuses.extend([429, 429, 429, 429])
    assert request()[0::2] == (429, '3')
    assert len(attempts) == 4
    recovery.available = False
    statuses.append(429)
    assert request()[0::2] == (429, '0')


def test_transport_backoff_doubles_then_caps(relay_path):
    request, *_ = relay_path
    relay = request.relay
    assert [relay.transport_delay(n) for n in range(6)] == [0.25, 0.5, 1.0, 2.0, 4.0, 4.0]


def test_repeated_503_is_bounded_by_transport_retries_and_surfaces_exhaustion(relay_path):
    """#311: a permanently failing upstream must not consume the whole window."""
    request, statuses, attempts, recovery, _ = relay_path
    request.relay.transport_retries = 2
    statuses.extend([503, 503, 503])
    started = time.monotonic()
    status, _, _ = request()
    assert status == 503
    assert len(attempts) == 3
    assert attempts[0] == attempts[1] == attempts[2]
    assert recovery.switches == 0
    assert request.last_headers['x-proxy-router-transport-retries'] == '2'
    assert request.last_headers['x-proxy-router-retry-exhausted'] == 'transport'
    # 0.25s + 0.5s of backoff really elapsed, and the request stayed bounded.
    assert 0.7 <= time.monotonic() - started < request.relay.retry_window


def test_503_then_success_replays_the_same_request(relay_path):
    request, statuses, attempts, _, body = relay_path
    statuses.extend([503, 200])
    assert request() == (200, body, '0')
    assert len(attempts) == 2
    assert attempts[0] == attempts[1]
    assert request.last_headers['x-proxy-router-transport-retries'] == '1'
    assert 'x-proxy-router-retry-exhausted' not in request.last_headers


@pytest.mark.parametrize('status', [502, 504])
def test_other_transport_statuses_are_retried_too(relay_path, status):
    request, statuses, attempts, _, _ = relay_path
    request.relay.transport_retries = 1
    statuses.extend([status, 200])
    assert request()[0] == 200
    assert len(attempts) == 2


def test_zero_transport_retries_disables_5xx_replay(relay_path):
    request, statuses, attempts, _, _ = relay_path
    request.relay.transport_retries = 0
    statuses.append(503)
    assert request()[0] == 503
    assert len(attempts) == 1
    assert 'x-proxy-router-transport-retries' not in request.last_headers


def test_disconnected_client_skips_5xx_backoff_and_retry(relay_path, monkeypatch):
    """A client that left before the 5xx must not pay the backoff sleep."""
    request, statuses, attempts, _, _ = relay_path
    request.relay.transport_retries = 3
    statuses.append(503)
    calls = []

    def disconnected(self):
        calls.append(1)
        return len(calls) > 1

    monkeypatch.setattr(RelayHandler, '_client_disconnected', disconnected)
    started = time.monotonic()
    assert request()[0] == 503
    assert len(attempts) == 1
    assert time.monotonic() - started < 0.25


def test_paid_model_5xx_is_not_replayed(relay_path):
    request, statuses, attempts, _, _ = relay_path
    statuses.append(503)
    assert request('paid-model')[0] == 503
    assert len(attempts) == 1


@pytest.mark.parametrize('value', [-1, 17])
def test_transport_retry_cap_is_validated(value):
    with pytest.raises(ValueError, match='transport retries'):
        ModelRelay(('127.0.0.1', 0), 'https://example.test/zen/v1', 1, object(),
                   transport_retries=value)


def test_paid_model_generic_429_does_not_rotate(relay_path):
    request, statuses, attempts, recovery, _ = relay_path
    statuses.append(429)
    assert request('paid-model')[0] == 429
    assert recovery.switches == 0


def test_http_200_raw_free_limit_recovers_before_adapter_translation(relay_path):
    request, statuses, attempts, recovery, body = relay_path
    statuses.extend([(200, b'{"error":{"type":"FreeUsageLimitError"}}'), 200])
    assert request() == (200, body, '1')
    assert recovery.switches == 1
    assert attempts[0] == attempts[1]


def test_normal_json_success_is_preserved_without_recovery(relay_path):
    request, statuses, _, recovery, _ = relay_path
    body = b'{"choices":[{"message":{"content":"FreeUsageLimitError is a word"}}]}'
    statuses.append((200, body))
    assert request() == (200, body, '0')
    assert recovery.switches == 0


def test_fragmented_json_limit_preamble_is_detected(relay_path, monkeypatch):
    request, statuses, attempts, recovery, body = relay_path
    read1 = http.client.HTTPResponse.read1
    # Force byte-sized reads so whitespace arrives separately from the JSON.
    monkeypatch.setattr(http.client.HTTPResponse, 'read1', lambda response, size=-1: read1(response, 1))
    statuses.extend([(200, b' \n {"error":{"type":"FreeUsageLimitError"}}'), 200])
    assert request() == (200, body, '1')
    assert recovery.switches == 1
    assert attempts[0] == attempts[1]


def test_large_unterminated_sse_event_streams_within_time_bound(relay_path):
    """#307: a huge unterminated event streams instead of being rescanned per read."""
    request, statuses, _, _, _ = relay_path
    payload = b'data: {"choices":[{"delta":{"content":"' + b"x" * (24 * 1024 * 1024)
    statuses.append((200, payload))
    started = time.monotonic()
    assert request()[:2] == (200, payload)
    assert time.monotonic() - started < 5


def test_whitespace_preamble_scan_work_is_linear():
    """#307: each read scans only new bytes, never the whole buffered prefix."""
    class Counting(bytes):
        examined = 0

        def strip(self, *args):
            type(self).examined += len(self)
            return super().strip(*args)

    class Trickle:
        def __init__(self, total):
            self.left = total

        def read1(self, size=-1):
            if not self.left:
                return b""
            self.left -= 1
            return Counting(b" ")

    total = 32 * 1024
    assert read_prefix(Trickle(total)) == b" " * total
    assert Counting.examined <= 2 * total


def test_json_error_body_under_sse_content_type_stays_valid_json(relay_path):
    """#326: a JSON error body is never handed to the client as SSE framing."""
    request, statuses, _, recovery, _ = relay_path
    recovery.available = False
    statuses.append((200, b'{"error":{"type":"FreeUsageLimitError"}}'))
    status, body, _ = request()
    assert status == 429
    assert json.loads(body) == {"error": {"type": "FreeUsageLimitError"}}
    assert request.last_content_type == 'application/json'


def setup_router(tmp_path, monkeypatch):
    r = load_router(tmp_path)
    conf = proxy_config()
    conf['providers']['proton']['fallback_providers'] = ['warp-proxy']
    conf['providers']['warp-proxy'].pop('fallback_providers')
    paths = [write_conf(tmp_path / 'providers/proton', stem) for stem in ('a', 'b')]
    r.CONFIG_FILE.write_text(json.dumps(conf))
    assert r.load_config() == 0
    monkeypatch.setattr(r, '_profile_error', lambda p: None)
    monkeypatch.setattr(r, 'engine_alive', lambda: False)
    monkeypatch.setattr(r, 'listener_up', lambda: False)
    monkeypatch.setattr(r, 'engine_reload', lambda *a, **k: 0)
    monkeypatch.setattr(r, 'current_mode', lambda: 'proxy')
    r.set_active('proton', paths[0])
    return r, paths


def test_429_on_serving_fallback_forces_primary_restore(tmp_path, monkeypatch):
    """#219: a 429 while a fallback serves forces the healthy primary back
    within the same request, bypassing the two-win gate."""
    r, paths = setup_router(tmp_path, monkeypatch)
    fb = r._fallback_state_path('proton')
    fb.parent.mkdir(parents=True, exist_ok=True)
    fb.write_text(json.dumps({'provider': 'warp-proxy', 'reason': 'confirmed-stall'}))
    # setup_router's proton provider has real profiles; ensure active set and fallback seen
    r.set_active('proton', paths[0])
    monkeypatch.setattr(r, 'response_provider_for_host', lambda h: 'proton')
    monkeypatch.setattr(r, '_diagnostic_host_is_routed', lambda h: True)
    monkeypatch.setattr(r, 'probe_egress',
                        lambda **kw: {'status': 200, 'error': None, 'latency_ms': 5.0,
                                      'block_reason': None})
    recovery = RouterRecovery(r, 'opencode.ai')
    before = recovery.snapshot()
    assert before is not None
    # Wire verification: recover() must invoke force restore on the primary.
    called = []
    def fake_restore(name, host, **kw):
        called.append((name, host, kw))
        # simulate a successful forced restore by clearing the fallback marker
        r._fallback_state_path('proton').unlink(missing_ok=True)
        return 0
    monkeypatch.setattr(r, 'restore_fallback', fake_restore)
    assert recovery.recover(before)
    assert called and called[0][0] == 'proton' and called[0][2].get('force') is True, called


def test_router_cooldown_fallback_and_late_response_attribution(tmp_path, monkeypatch):
    r, paths = setup_router(tmp_path, monkeypatch)
    recovery = RouterRecovery(r, 'opencode.ai')
    first = recovery.snapshot()
    assert recovery.recover(first)
    second = recovery.snapshot()
    assert first != second
    assert r.is_cooled_down('proton', paths[0])
    assert recovery.recover(first)  # concurrent response from old exit
    assert recovery.snapshot() == second
    assert not r.is_cooled_down('proton', paths[1])
    assert recovery.recover(second)
    assert recovery.snapshot()[1:] == ('warp-proxy', 'socks')
    assert not recovery.recover(recovery.snapshot())
    assert r.is_cooled_down('warp-proxy', r.proxy_profile_key('warp-proxy'))


def test_recover_extends_the_429_marker_to_the_upstream_reset(tmp_path, monkeypatch):
    """A fresh 429's Retry-After is threaded through rotate() into the marker."""
    import datetime
    r, paths = setup_router(tmp_path, monkeypatch)
    r._error_policy = {"429": {"action": "exhaust", "seconds": 900}}
    recovery = RouterRecovery(r, 'opencode.ai')
    first = recovery.snapshot()
    reset = int(time.time()) + 31036
    assert recovery.recover(first, deadline=reset)
    record = r.read_egress('proton', paths[0])
    until = int(datetime.datetime.fromisoformat(record['exhausted_until']).timestamp())
    assert abs(until - reset) <= 2
    assert r.is_cooled_down('proton', paths[0])


def test_recover_without_a_deadline_keeps_the_policy_cooldown(tmp_path, monkeypatch):
    import datetime
    r, paths = setup_router(tmp_path, monkeypatch)
    r._error_policy = {"429": {"action": "exhaust", "seconds": 900}}
    recovery = RouterRecovery(r, 'opencode.ai')
    first = recovery.snapshot()
    now = int(time.time())
    assert recovery.recover(first)
    record = r.read_egress('proton', paths[0])
    until = int(datetime.datetime.fromisoformat(record['exhausted_until']).timestamp())
    assert abs(until - (now + 900)) <= 5


def test_routing_allow_list_controls_response_attribution(tmp_path, monkeypatch):
    r, _ = setup_router(tmp_path, monkeypatch)
    config = json.loads(r.CONFIG_FILE.read_text())
    config['routing'] = {'mode': 'vpn-list', 'vpn_domains': ['school.example']}
    r.CONFIG_FILE.write_text(json.dumps(config))
    assert RouterRecovery(r, 'opencode.ai').snapshot() is None
    config['routing']['vpn_domains'].append('opencode.ai')
    r.CONFIG_FILE.write_text(json.dumps(config))
    assert RouterRecovery(r, 'opencode.ai').snapshot()[0] == 'proton'


def test_lock_failure_never_reports_success(tmp_path, monkeypatch):
    r, _ = setup_router(tmp_path, monkeypatch)
    recovery = RouterRecovery(r, 'opencode.ai')
    monkeypatch.setattr(r, '_with_lock', lambda *a, **k: 1)
    assert recovery.recover(recovery.snapshot()) is False


@pytest.mark.parametrize('host', ['host.ts.net', 'host.local', 'magicdns', '100.64.1.2', 'fd7a:115c:a1e0::1'])
def test_private_bypass_is_never_charged_to_safe_list_default(tmp_path, monkeypatch, host):
    r, _ = setup_router(tmp_path, monkeypatch)
    r._vpn = {'public_dns': {'server': '1.1.1.1'}, 'tailscale_bypass': True}
    r._routing = {'mode': 'safe-list', 'default_provider': 'proton'}
    assert r.response_provider_for_host(host) is None


def test_missing_provider_route_does_not_hide_later_live_route(tmp_path, monkeypatch):
    r, _ = setup_router(tmp_path, monkeypatch)
    r._providers['missing'] = {'directory': 'providers/missing'}
    r._routes.insert(0, {'id': 'missing', 'provider': 'missing', 'domains': ['opencode.ai']})
    assert r.response_provider_for_host('opencode.ai') == 'proton'
