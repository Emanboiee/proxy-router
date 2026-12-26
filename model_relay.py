"""Local OpenAI-compatible relay; retry IP-scoped free-model 429s below clients."""
from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import math
import re
import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from types import SimpleNamespace

import egress

log = logging.getLogger("proxy-router.model-relay")
HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"}
MAX_BODY = 32 * 1024 * 1024
PREAMBLE_LIMIT = 64 * 1024


def read_prefix(response, limit=PREAMBLE_LIMIT):
    """Read at most ``limit`` bytes, stopping at the first non-whitespace byte.

    Only newly read bytes are inspected, so an upstream that trickles
    whitespace cannot make the whole buffered prefix be rescanned on every
    read (#307). The limit caps how much is ever buffered.
    """
    buffer = bytearray()
    while len(buffer) < limit:
        chunk = response.read1(limit - len(buffer))
        if not chunk:
            break
        buffer.extend(chunk)
        if chunk.strip():
            return bytes(buffer)
    if len(buffer) >= limit and not bytes(buffer).strip():
        raise http.client.HTTPException("oversized response preamble")
    return bytes(buffer)


def route_decision(namespace: dict, host: str) -> dict:
    """Attribute ``host`` exactly as real traffic is routed.

    Returns ``provider`` (the primary route provider or ``None``), the winning
    ``route``/``domain`` when a rule matched, a machine-readable ``reason``, and
    ``overlaps``: every later matching rule in the same effective order, with
    ``available`` recording whether that route's provider could serve traffic.
    Diagnostics call this instead of re-deriving attribution, so they cannot
    disagree with the proxy.
    """
    router = SimpleNamespace(**namespace)
    host = str(host or "").strip().lower().rstrip(".")
    routing = router.routing_state()

    def decision(provider, *, reason, route=None, domain=None, overlaps=()):
        return {"provider": provider, "route": route, "domain": domain,
                "reason": reason, "overlaps": list(overlaps)}

    if routing["mode"] == "safe-list" and any(
        router._response_host_matches(host, d) for d in routing["direct_domains"]
    ):
        return decision(None, reason="direct-domain")
    public_dns = router._vpn.get("public_dns")
    private = public_dns.get("private_domains", ["local", "ts.net"]) if public_dns else []
    if public_dns and "." not in host.rstrip("."):
        return decision(None, reason="bypass")
    bypass = list(private) + (router._TAILSCALE_DOMAINS if router._vpn.get("tailscale_bypass") else [])
    if any(router._response_host_matches(host, d) for d in bypass):
        return decision(None, reason="bypass")
    if router._vpn.get("tailscale_bypass"):
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if any(address in ipaddress.ip_network(cidr) for cidr in router._TAILSCALE_CIDRS):
                return decision(None, reason="bypass")
    routes = router._routes_with_autodetected_domains(router._routes)
    selected = {n: p for n in router._providers if not router.is_proxy_provider(n)
                and not router.active_fallback(n) and (p := router._usable_profile(n)) is not None}
    proxy_live = router.active_proxy_providers()

    def available(provider):
        leaf = router._effective_route_provider(provider)
        return leaf == "direct" or leaf in selected or leaf in proxy_live

    if routing.get("health_order") and selected:
        routes = router._routes_by_health_order(routes, selected)
    matches: list[dict] = []
    for route in routes:
        provider = route.get("provider")
        if not isinstance(provider, str):
            continue
        domains = route.get("domains", [])
        if routing["mode"] == "vpn-list":
            domains = router._vpn_list_intersection(domains, router._effective_vpn_domains(routing))
        for domain in domains:
            if router._response_host_matches(host, domain):
                matches.append({"route": route, "domain": domain, "provider": provider,
                                "available": available(provider)})
                break
    for index, match in enumerate(matches):
        if match["available"]:
            return decision(match["provider"], reason="matched",
                            route=match["route"], domain=match["domain"],
                            overlaps=matches[index + 1:])
    default = routing["default_provider"]
    if routing["mode"] == "safe-list" and available(default):
        return decision(default, reason="default", overlaps=matches)
    return decision(None, reason="no-rule", overlaps=matches)


def route_provider(namespace: dict, host: str) -> str | None:
    """Return the enabled route provider responsible for ``host``."""
    return route_decision(namespace, host)["provider"]


class RouterRecovery:
    """Serialize response attribution and exit changes with the engine controller."""

    def __init__(self, router, host):
        self.router, self.host = router, host
        self.lock = threading.RLock()
        self.model_exit_cooldowns = {}

    def _model_controller(self):
        import model_selector
        r = self.router
        options = model_selector.settings(getattr(r, "_vpn", {}), getattr(r, "_providers", {}),
                                          getattr(r, "_port", 2080))
        if not options or not model_selector.matches(options, self.host):
            return None
        try:
            credential = model_selector.secret(r.ROOT / "state" / "model-selector.secret")
        except (OSError, ValueError) as exc:
            raise OSError("invalid model selector credential") from exc
        return model_selector.Controller(options, credential)

    def _snapshot(self):
        r = self.router
        if (r.load_config() != 0 or r.MANUAL_OFF_FILE.exists()
                or r.network_off_marker().exists()):
            return None
        controller = self._model_controller()
        if controller:
            try:
                provider = controller.current()["now"]
            except (OSError, ValueError):
                return None  # Control failure must never fall back to global rotation.
            if r.is_proxy_provider(provider):
                return controller.options["providers"][0], provider, r._PROXY_PROFILE_STEM
            profile = r.persisted_active(provider)
            return (controller.options["providers"][0], provider, profile.stem) if profile else None
        primary = r.response_provider_for_host(self.host)
        if not primary:
            return None
        effective = r._effective_route_provider(primary)
        if effective == "direct":
            return primary, effective, "direct"
        if r.is_proxy_provider(effective):
            return primary, effective, r._PROXY_PROFILE_STEM
        profile = r.persisted_active(effective) or r.resolve_active(effective)
        return (primary, effective, profile.stem) if profile else None

    def snapshot(self):
        with self.lock:
            return self._snapshot()

    def recover_transport(self, expected, *, timeout=45):
        """Rotate a stalled primary without charging it a quota failure."""
        if timeout <= 0:
            return False
        with self.lock:
            def apply():
                current = self._snapshot()
                if not expected or not current:
                    return False
                if current != expected:
                    return True
                _, effective, _ = current
                r = self.router
                if effective == "direct" or r.is_proxy_provider(effective):
                    return False
                if r.rotate(effective, reason="timeout", automatic=True, probe=False) != 0:
                    return False
                return self._snapshot() not in (None, current)
            return self.router._with_lock(apply, timeout=min(45, timeout)) is True

    def recover(self, expected, deadline=None):
        """Charge a 429 to the exit that served it and move the lane.

        ``deadline`` is the upstream reset instant from ``Retry-After`` (epoch
        seconds), when observed: it extends the exit's cooldown beyond the
        policy duration, never shortens it, and an absent value keeps policy.
        """
        with self.lock:
            controller = self._model_controller()
            if controller:
                try:
                    return self._recover_selector(controller, expected, deadline=deadline)
                except (OSError, ValueError):
                    log.warning("model selector control unavailable; shared engine unchanged")
                    return False
            return self._recover_global(expected, deadline=deadline)

    def _recover_selector(self, controller, expected, *, deadline=None):
        with self.lock:
            if (not self.router._automatic_proxy_mode() or not expected
                    or self._snapshot() is None):
                return False
            current = controller.current()
            if current["now"] != expected[1]:
                return True
            now = time.monotonic()
            epoch = int(time.time())
            if deadline is None:
                deadline = getattr(self, "deadline", None)
            resolved, _source = egress.validated_deadline(deadline, now=epoch)
            hold = controller.options["cooldown_seconds"]
            if resolved is not None:
                hold = max(hold, resolved - epoch)
            self.model_exit_cooldowns[current["now"]] = now + hold
            for candidate in controller.options["providers"]:
                if (candidate in current["all"] and candidate != current["now"]
                        and self.model_exit_cooldowns.get(candidate, 0) <= now):
                    # Selector control is a local API call, not a tunnel reload:
                    # it does not drain the shared upstream gate.
                    controller.select(candidate)
                    log.info("model-only selector changed exit; shared engine unchanged")
                    return True
            return False

    def _recover_global(self, expected, *, deadline=None):
        with self.lock:
            def apply():
                current = self._snapshot()
                if not expected or not current:
                    return False
                if current != expected:
                    # Another request already switched this exit. Never charge its
                    # late 429 to the newly selected server.
                    return True
                r = self.router
                primary, effective, _ = current
                # #219: a 429 on a serving automatic fallback means the model
                # lane has no quota there. Try an immediate forced restore of a
                # healthy primary within this request budget instead of waiting
                # for the two-win/cooldown path (which keeps serving 429s).
                if effective != primary and r.active_fallback(primary) is not None:
                    if r.restore_fallback(primary, self.host, automatic=True, force=True) == 0:
                        return self._snapshot() not in (None, current)
                if effective == "direct":
                    return False
                if r.is_proxy_provider(effective):
                    r._apply_upstream_failure(effective, r.proxy_profile_key(effective), "429", 60,
                                              deadline=deadline)
                    rotated = False
                else:
                    rotated = r.rotate(effective, reason="429", deadline=deadline) == 0
                if not rotated:
                    # Follow the live leaf, including nested provider fallbacks.
                    switched = False
                    for candidate in r.configured_fallbacks(effective):
                        leaf = r._effective_route_provider(candidate)
                        profile = (r.proxy_profile_key(leaf) if r.is_proxy_provider(leaf)
                                   else r._usable_profile(leaf))
                        if leaf != "direct" and (profile is None or r.is_cooled_down(leaf, profile)
                                                  or r.egress_is_blocked(leaf, profile)):
                            continue
                        if r.activate_fallback(effective, target=candidate, reason="429") == 0:
                            switched = True
                            break
                    if not switched:
                        return False
                return self._snapshot() not in (None, current)
            return self.router._with_lock(apply, timeout=45) is True


class RelayEvidence:
    """Keep bounded, request-separated failure metadata, never payloads or headers."""
    def __init__(self):
        self.lock = threading.Lock()
        self.last_failure = None
        self.failures_by_kind = {}

    @staticmethod
    def exit_fields(snapshot):
        if not isinstance(snapshot, tuple) or len(snapshot) != 3:
            return None
        if not all(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value)
                   for value in snapshot):
            return None
        return dict(zip(("primary", "provider", "profile"), snapshot))

    def failure(self, snapshot, **fields):
        allowed = {"failure_class", "phase", "request_kind", "attempt", "elapsed_seconds",
                   "remaining_seconds", "quota_retries", "transport_retries", "upstream_status"}
        event = {key: value for key, value in fields.items() if key in allowed}
        if event.get("request_kind") not in {"stream", "nonstream", "models", "chat", "auxiliary"}:
            event["request_kind"] = "unknown"
        event["exit"] = self.exit_fields(snapshot)
        with self.lock:
            self.last_failure = (time.monotonic(), event)
            self.failures_by_kind[event["request_kind"]] = self.last_failure
        log.warning("model upstream failure: %s", json.dumps(event, sort_keys=True))

    def view(self):
        with self.lock:
            now = time.monotonic()

            def recent(record):
                if record is None:
                    return None
                when, event = record
                return {**event, "seconds_ago": round(max(0, now - when), 1)}

            return {"last_failure": recent(self.last_failure),
                    "failures_by_kind": {kind: recent(record) for kind, record in self.failures_by_kind.items()}}


class UpstreamHeaderTimeout(TimeoutError):
    """An upstream accepted the request but did not return response headers."""


class ModelRelay(ThreadingHTTPServer):
    daemon_threads = True

    TRANSPORT_BACKOFF_BASE = 0.25
    TRANSPORT_BACKOFF_LIMIT = 4.0

    def __init__(self, address, upstream, proxy_port, recovery, *, max_retries=32,
                 timeout=180, header_timeout=25, retry_window=180, transport_retries=3,
                 free_models=()):
        parsed = urlsplit(upstream)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("upstream must be an HTTPS API base URL")
        if address[0] != "127.0.0.1":
            raise ValueError("model relay must listen on 127.0.0.1")
        if not math.isfinite(header_timeout) or header_timeout <= 0:
            raise ValueError("header timeout must be finite and positive")
        if not 0 <= transport_retries <= 16:
            raise ValueError("transport retries must be between 0 and 16")
        self.upstream = parsed
        self.header_timeout = header_timeout
        self.proxy_port = proxy_port
        self.recovery = recovery
        self.max_retries, self.timeout, self.retry_window = max_retries, timeout, retry_window
        self.transport_retries = transport_retries
        self.free_models = set(free_models)
        self.evidence = RelayEvidence()
        super().__init__(address, RelayHandler)

    def transport_delay(self, attempt):
        """Backoff before the next same-exit transport retry: 0.25s doubling to 4s."""
        return min(self.TRANSPORT_BACKOFF_LIMIT,
                   self.TRANSPORT_BACKOFF_BASE * (2 ** min(attempt, 4)))

    def open_upstream(self, method, path, body, headers, *, remaining=None):
        # Explicit CONNECT ignores ambient proxy/no_proxy settings. TLS verifies
        # the upstream hostname; this relay needs no interception certificate.
        budget = min(self.timeout, self.header_timeout,
                     remaining if remaining is not None else self.header_timeout)
        if budget <= 0:
            raise TimeoutError("recovery window expired")
        deadline = time.monotonic() + budget
        conn = http.client.HTTPSConnection("127.0.0.1", self.proxy_port, timeout=budget)
        conn.set_tunnel(self.upstream.hostname, self.upstream.port or 443)
        try:
            conn.connect()
            upstream_socket = conn.sock
            wait = deadline - time.monotonic()
            if wait <= 0:
                raise TimeoutError("connection exhausted attempt budget")
            upstream_socket.settimeout(wait)
            conn.request(method, self.upstream.path.rstrip("/") + path, body, headers)
            wait = deadline - time.monotonic()
            if wait <= 0:
                raise TimeoutError("request exhausted attempt budget")
            upstream_socket.settimeout(wait)
            try:
                response = conn.getresponse()
            except TimeoutError as exc:
                raise UpstreamHeaderTimeout("upstream response headers timed out") from exc
            # Generations that have sent headers keep the normal stream idle
            # timeout; the short header budget must not truncate slow output.
            upstream_socket.settimeout(self.timeout)
            return conn, response
        except Exception:
            conn.close()
            raise


class RelayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        # Bound the client header phase. _relay restores the longer stream
        # idle timeout once request headers have been parsed.
        self.connection.settimeout(self.server.header_timeout)

    def log_message(self, *_):
        # Model requests, credentials, and prompts never enter access logs.
        pass

    def do_GET(self):
        if self.path == "/health":
            return self._json(200, {"service": "proxy-router-model-relay", "ok": True,
                                    **self.server.evidence.view()})
        self._relay()

    def do_POST(self):
        self._relay()

    def _client_disconnected(self):
        try:
            readable, _, _ = select.select([self.connection], [], [], 0)
            return bool(readable) and not self.connection.recv(1, socket.MSG_PEEK)
        except OSError:
            return True

    def _json(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(body)

    def _relay(self):
        server = self.server
        path = urlsplit(self.path)
        allowed = {("GET", "/v1/models"), ("POST", "/v1/chat/completions")}
        if path.scheme or path.netloc or path.query or (self.command, path.path) not in allowed:
            return self._json(404, {"error": {"message": "Unknown model endpoint"}})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if self.headers.get("Transfer-Encoding") or not 0 <= length <= MAX_BODY:
            return self._json(413, {"error": {"message": "Invalid or oversized request body"}})
        self.connection.settimeout(server.timeout)
        body = self.rfile.read(length) if length else None
        model = ""
        request_kind = "models"
        if self.command == "POST":
            try:
                payload = json.loads(body or b"")
                model = payload.get("model", "")
                request_kind = "stream" if payload.get("stream") is True else "nonstream"
                if not isinstance(model, str):
                    raise ValueError("model must be a string")
            except (ValueError, AttributeError):
                return self._json(400, {"error": {"message": "Invalid model request"}})
        declared_kind = self.headers.get("X-Proxy-Router-Request-Kind")
        if declared_kind in {"chat", "auxiliary"}:
            request_kind = declared_kind
        free = model.endswith(("-free", ":free")) or model in server.free_models
        blocked = HOP_HEADERS | {h.strip().lower() for h in self.headers.get("Connection", "").split(",")}
        blocked.add("x-proxy-router-request-kind")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in blocked}
        headers["Accept-Encoding"] = "identity"
        started = time.monotonic()
        deadline = started + server.retry_window
        retries = quota_retries = transport_retries = 0
        headers_sent = False
        exit_before = None

        def record(failure_class, phase, status=None):
            now = time.monotonic()
            server.evidence.failure(
                exit_before, failure_class=failure_class, phase=phase,
                request_kind=request_kind, attempt=retries + 1,
                elapsed_seconds=round(now - started, 3),
                remaining_seconds=round(max(0, deadline - now), 3),
                quota_retries=quota_retries, transport_retries=transport_retries,
                upstream_status=status)

        try:
            while True:
                if self._client_disconnected():
                    record("client_cancelled", "before_attempt")
                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise UpstreamHeaderTimeout("recovery window expired")
                exit_before = server.recovery.snapshot()
                try:
                    conn, response = server.open_upstream(
                        self.command, path.path[3:], body, headers,
                        remaining=deadline - time.monotonic())
                except UpstreamHeaderTimeout:
                    record("upstream_header_timeout", "response_headers")
                    # Transport stalls are not quota evidence. Do not mark an
                    # exit exhausted or replay any output already delivered.
                    if (self._client_disconnected() or self.command != "POST" or not free
                            or retries >= server.max_retries or time.monotonic() >= deadline):
                        raise
                    if not server.recovery.recover_transport(
                            exit_before, timeout=deadline - time.monotonic()):
                        raise
                    retries += 1
                    transport_retries += 1
                    continue
                try:
                    prefix = b""
                    failed_body = response.read(MAX_BODY + 1) if response.status == 429 else None
                    status = response.status
                    # The upstream's own reset hint, captured while the 429
                    # response is still open; absent on non-429s by definition.
                    retry_after = response.getheader("Retry-After") if status == 429 else None
                    json_error_body = False
                    if status == 200 and self.command == "POST":
                        # Some Zen rejections arrive as raw JSON under HTTP 200,
                        # even with an SSE content type. Inspect the first
                        # meaningful byte before committing headers; normal SSE
                        # stays live even when its first chunk is fragmented.
                        prefix = read_prefix(response)
                        if prefix.lstrip().startswith(b"{"):
                            prefix += response.read(MAX_BODY + 1 - len(prefix))
                            if len(prefix) > MAX_BODY:
                                raise http.client.HTTPException("oversized JSON response")
                            try:
                                error = json.loads(prefix).get("error", {})
                                kind = error.get("type") if isinstance(error, dict) else None
                            except (ValueError, AttributeError):
                                kind = None
                            if kind == "FreeUsageLimitError" or free and kind == "RateLimitError":
                                status, failed_body = 429, prefix
                                prefix = b""
                                json_error_body = True
                    if status in (502, 503, 504) and self.command == "POST" and free:
                        delay = server.transport_delay(transport_retries)
                        if (transport_retries < server.transport_retries
                                and time.monotonic() + delay < deadline
                                and not self._client_disconnected()):
                            # Same exit, bounded attempts with backoff: close the
                            # rejected socket before sleeping so a permanently
                            # failing upstream cannot hold it across the wait.
                            response.close()
                            conn.close()
                            transport_retries += 1
                            log.info("model upstream %d: transport retry %d", status, transport_retries)
                            time.sleep(delay)
                            continue
                    semantic_free = failed_body is not None and b"freeusagelimiterror" in failed_body.lower()
                    if status >= 400:
                        record("quota_unavailable" if status == 429 else "upstream_rejected",
                               "response_headers", status)
                    if (status == 429 and (free or semantic_free)
                            and retries < server.max_retries and time.monotonic() < deadline):
                        # Close rejected sockets before reloading the network engine.
                        response.close()
                        conn.close()
                        reset = egress.parse_retry_after(retry_after, now=time.time())
                        if server.recovery.recover(exit_before, deadline=reset):
                            retries += 1
                            quota_retries += 1
                            log.info("free-model 429: exit changed; retry %d", retries)
                            if time.monotonic() < deadline:
                                continue
                    self.send_response(status)
                    blocked = HOP_HEADERS | {h.strip().lower() for h in response.getheader("Connection", "").split(",")}
                    for k, v in response.getheaders():
                        if k.lower() not in blocked and not (json_error_body and k.lower() == "content-type"):
                            self.send_header(k, v)
                    if json_error_body:
                        # The body is the raw JSON error captured above, even
                        # when the upstream labeled its 200 as SSE (#326).
                        self.send_header("Content-Type", "application/json")
                    self.send_header("X-Proxy-Router-Retries", str(retries))
                    if transport_retries:
                        self.send_header("X-Proxy-Router-Transport-Retries", str(transport_retries))
                        if status in (502, 503, 504):
                            self.send_header("X-Proxy-Router-Retry-Exhausted", "transport")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    headers_sent = True
                    self.close_connection = True
                    if failed_body is not None:
                        self.wfile.write(failed_body)
                    else:
                        if prefix:
                            self.wfile.write(prefix)
                            self.wfile.flush()
                        # Once success/SSE headers are sent, never replay a partial
                        # completion or tool call. Only rejected 429s and pre-header
                        # 5xx responses are retryable.
                        while chunk := response.read1(64 * 1024):
                            self.wfile.write(chunk)
                            self.wfile.flush()
                    return
                finally:
                    response.close()
                    conn.close()
        except (OSError, http.client.HTTPException) as exc:
            cancelled = self._client_disconnected()
            failure_class = "transport_failed"
            phase = "stream" if headers_sent else "connect_or_response"
            if isinstance(exc, UpstreamHeaderTimeout):
                failure_class = "upstream_header_timeout"
                phase = "response_headers"
            if cancelled:
                failure_class = "client_cancelled"
            record(failure_class, phase)
            if not headers_sent and not cancelled:
                if isinstance(exc, UpstreamHeaderTimeout):
                    self._json(504, {"error": {"message": "Model upstream response headers timed out",
                                               "type": "upstream_error", "code": "upstream_header_timeout"}})
                else:
                    self._json(502, {"error": {"message": "Model upstream connection failed"}})


def serve(router, args):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    host = urlsplit(args.upstream).hostname
    recovery = RouterRecovery(router, host)
    with ModelRelay(("127.0.0.1", args.port), args.upstream, router._port, recovery,
                    max_retries=args.max_retries, free_models=args.free_model,
                    timeout=args.timeout, header_timeout=args.header_timeout,
                    retry_window=args.retry_window,
                    transport_retries=args.transport_retries) as server:
        log.info("listening on 127.0.0.1:%d; upstream %s", args.port, host)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
