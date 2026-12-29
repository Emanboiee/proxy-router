#!/usr/bin/env python3
"""Standalone watcher for domains observed through proxy-router.

This process is deliberately independent from Hermes. It tails sing-box's
connection log, records which routed targets are active, attributes current
localhost:2080 clients when macOS exposes them through ``lsof``, and probes a
critical routed domain after it is observed. It rotates the provider only for
persistent destination-specific transport failures.

In proxy mode it can only observe traffic that uses 127.0.0.1:2080. In route-
based TUN mode it can observe routed destinations from sing-box logs even when
applications bypass the proxy; client attribution remains unavailable.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import ipaddress
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Iterable

import worker_lock

ROOT = Path(os.environ.get("PROXY_ROUTER_ROOT") or Path(__file__).resolve().parent).resolve()
LOG_FILE_NAME = "logs/sing-box.log"
STATE_DIR_NAME = "state/route-watcher"
PID_NAME = "pid"
ENABLED_NAME = "enabled"
EVENTS_NAME = "events.jsonl"
WORKER_LOG_NAME = "worker.log"
ENGINE_PID_NAME = "sing-box.pid"
DEFAULT_INTERVAL = 2.0
LIFECYCLE_LOCK_TIMEOUT = 5.0
# The worker cleans up its own markers on exit. When a stopper already holds
# the lifecycle lock it will clear them itself, so the child never waits on
# the process that is waiting for the child to exit.
WORKER_CLEANUP_LOCK_TIMEOUT = 0.05
DEFAULT_ROUTER_PORT = 2080
DEFAULT_CRITICAL_DOMAINS = ("opencode.ai",)
ENGINE_DOWN_GRACE_TICKS = 3
TARGET_IDLE_SECONDS = 60.0
PROBE_EVERY_SECONDS = 10.0
# #315: active subdomains are not bounded by the configured-domain prune, and
# each probe is a serial curl with an 8s timeout. Cap both the retained target
# set and the probes launched per tick so a burst of hosts cannot stall the 2s
# watcher loop.
LAST_TARGET_CAP = 32
PROBES_PER_TICK = 4
CLIENT_SNAPSHOT_EVERY_SECONDS = 5.0
FAILURE_WINDOW_SECONDS = 60.0
MIN_TRANSPORT_FAILURES = 2
ROTATE_COOLDOWN_SECONDS = 120.0
RESTORE_COOLDOWN_SECONDS = 300.0
NETWORK_CHECK_EVERY_SECONDS = 30.0
EVENT_MAX_LINES = 5000
EVENT_MAX_BYTES = 2_000_000
TARGET_RE = re.compile(
    r"(?:inbound connection to|outbound connection to|open connection to)\s+"
    r"(?P<host>[^\s:]+)(?::(?P<port>\d+))?",
    re.IGNORECASE,
)
CLIENT_RE = re.compile(r"inbound connection from\s+(?P<host>[^\s:]+)", re.IGNORECASE)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
FAILURE_RE = re.compile(
    r"\b(?:timeout|timed out|connection refused|connection reset|unexpected eof|"
    r"tls|ssl|eof|network is unreachable|no route to host|i/o timeout)\b",
    re.IGNORECASE,
)
# #176: explicit underlay & tunnel-not-ready signals. Rotating then reloads
# the WireGuard lane and cancels live sessions without addressing the cause.
UNDERLAY_RE = re.compile(
    r"\b(?:network is unreachable|no route to host|network unreachable|"
    r"tunnel[- ]not[- ]ready|wireguard.{0,40}not ready)\b",
    re.IGNORECASE,
)
UNDERLAY_MAX_AGE_SECONDS = 60
_CONTEXT_CANCEL_RE = re.compile(r"\bcontext\s+cancel(?:ed|led)\b", re.IGNORECASE)


class RouterConfigError(ValueError):
    """The existing router.json cannot safely guide watcher decisions."""


def state_dir(root: Path | None = None) -> Path:
    return (Path(root) if root is not None else ROOT) / STATE_DIR_NAME


def pid_file(root: Path | None = None) -> Path:
    return state_dir(root) / PID_NAME


def enabled_file(root: Path | None = None) -> Path:
    return state_dir(root) / ENABLED_NAME


def events_file(root: Path | None = None) -> Path:
    return state_dir(root) / EVENTS_NAME


def worker_log_file(root: Path | None = None) -> Path:
    return state_dir(root) / WORKER_LOG_NAME


def engine_pid_file(root: Path | None = None) -> Path:
    return (Path(root) if root is not None else ROOT) / ENGINE_PID_NAME


def normalize_host(host: str) -> str:
    return host.rstrip(".").lower().strip("[]")


def domain_matches(host: str, domain: str) -> bool:
    host = normalize_host(host)
    domain = normalize_host(domain)
    return host == domain or host.endswith("." + domain)


PROVIDER_RE = re.compile(
    r"(?:endpoint|using outbound)/wireguard\[(?P<provider>[A-Za-z0-9_.-]{1,64})\]",
    re.IGNORECASE,
)
PROVIDER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


def _provider_from_line(line: str) -> str | None:
    match = PROVIDER_RE.search(line)
    return match.group("provider") if match else None


def _transport_failure_kind(line: str) -> str | None:
    """Classify a sing-box open-connection error without trusting a client abort.

    ``context canceled`` is emitted when an upstream attempt is torn down, but
    it can also follow a caller abandoning a request.  The worker therefore
    treats this kind as a candidate and confirms the exact target separately
    before rotating; ordinary transport errors retain the existing path.
    """
    lowered = line.lower()
    if "open connection to" not in lowered:
        return None
    if _CONTEXT_CANCEL_RE.search(line):
        if not re.search(r"\b(?:error|fatal)\b", line, re.IGNORECASE):
            return None
        return "context-canceled"
    if UNDERLAY_RE.search(line):
        return "underlay"
    if FAILURE_RE.search(line):
        return "transport"
    return None


def parse_line(line: str) -> dict | None:
    """Parse a sing-box connection line, including a safe provider tag."""
    clean = ANSI_RE.sub("", line).strip()
    provider = _provider_from_line(clean)
    target = TARGET_RE.search(clean)
    if target:
        failure_kind = _transport_failure_kind(clean)
        event = {
            "kind": "target",
            "host": normalize_host(target.group("host")),
            "port": int(target.group("port") or 443),
            "failure": failure_kind is not None,
            "line": clean[-400:],
        }
        if failure_kind:
            event["failure_kind"] = failure_kind
            if failure_kind == "underlay":
                event["underlay_signal"] = True
        if provider:
            event["provider"] = provider
        return event
    client = CLIENT_RE.search(clean)
    if client:
        event = {"kind": "client", "source": client.group("host"), "line": clean[-300:]}
        if provider:
            event["provider"] = provider
        return event
    return None


def _read_router_config(root: Path) -> dict | None:
    """Read router.json, keeping missing first-run config distinct from bad data."""
    path = Path(root) / "router.json"
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as exc:
        raise RouterConfigError(f"cannot read router.json: {exc}") from exc
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RouterConfigError(
            f"invalid router.json: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc
    if not isinstance(config, dict):
        raise RouterConfigError("invalid router.json: top level must be an object")
    return config


def critical_domains(root: Path) -> tuple[str, ...]:
    """Read configured *tunneled* domains for transparent-mode observation.

    In ``vpn-list`` mode route declarations can be broader than the active
    allow-list. Observing those direct domains could trigger an unrelated
    provider rotation, so only domains covered by ``vpn_domains`` are watched.
    """
    config = _read_router_config(root)
    if config is None:
        return DEFAULT_CRITICAL_DOMAINS

    mode: str | None = None
    vpn_domains: list[str] = []
    if "routing" in config:
        routing = config["routing"]
        if not isinstance(routing, dict):
            raise RouterConfigError("invalid router.json: routing must be an object")
        if "mode" in routing:
            mode = routing["mode"]
            if not isinstance(mode, str):
                raise RouterConfigError("invalid router.json: routing.mode must be a string")
        vpn_domains_value = routing.get("vpn_domains", [])
        if not isinstance(vpn_domains_value, list) or any(
            not isinstance(domain, str) for domain in vpn_domains_value
        ):
            raise RouterConfigError("invalid router.json: routing.vpn_domains must be an array of strings")
        vpn_domains = [normalize_host(domain) for domain in vpn_domains_value if domain.strip()]

    def allowed(domain: str) -> bool:
        if mode != "vpn-list":
            return True
        return any(domain_matches(domain, vpn) or domain_matches(vpn, domain)
                   for vpn in vpn_domains)

    routes = config.get("routes", [])
    if not isinstance(routes, list):
        raise RouterConfigError("invalid router.json: routes must be an array")
    domains: list[str] = []
    for route in routes:
        if not isinstance(route, dict):
            raise RouterConfigError("invalid router.json: each route must be an object")
        route_domains = route.get("domains", [])
        if not isinstance(route_domains, list) or any(
            not isinstance(domain, str) for domain in route_domains
        ):
            raise RouterConfigError("invalid router.json: route domains must be an array of strings")
        for domain in route_domains:
            domain = normalize_host(domain)
            if domain and allowed(domain):
                domains.append(domain)
    return tuple(dict.fromkeys(domains))


def _owned_pid(root: Path) -> int | None:
    try:
        return int((Path(root) / "sing-box.pid").read_text().strip())
    except (OSError, ValueError):
        return None


def router_port(root: Path | None = None) -> int:
    """Read the listener port, using 2080 only when config or port is absent."""
    root = Path(root) if root is not None else ROOT
    config = _read_router_config(root)
    if config is None:
        return DEFAULT_ROUTER_PORT
    port = config.get("port", DEFAULT_ROUTER_PORT)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise RouterConfigError("invalid router.json: port must be an integer from 1 to 65535")
    return port


def _hand_back_ownership(*paths: Path) -> None:
    """Make root-created watcher markers readable by the invoking user."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0:
        # Windows has no geteuid, and no root/SUDO_UID hand-back to do.
        return
    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")
    if not uid or not gid:
        return
    try:
        owner = (int(uid), int(gid))
    except ValueError:
        return
    for path in paths:
        try:
            os.chown(path, *owner)
        except OSError:
            pass


def client_snapshot(root: Path, runner: Callable = subprocess.run) -> list[dict]:
    """Return current processes with sockets attached to the local proxy.

    ``lsof -F`` is macOS-native and keeps this dependency-free. Command names
    only are persisted; command lines may contain secrets and are never saved.
    """
    if sys.platform != "darwin":
        return []
    try:
        result = runner(
            ["lsof", "-nP", "-a", f"-iTCP:{router_port(root)}", "-F", "pcn"],
            capture_output=True, text=True, timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []
    owned = _owned_pid(root)
    records: list[dict] = []
    current: dict | None = None
    for line in result.stdout.splitlines():
        if line.startswith("p"):
            if current and current.get("pid") != owned:
                records.append(current)
            try:
                current = {"pid": int(line[1:]), "command": "", "connections": []}
            except ValueError:
                current = None
        elif current is not None and line.startswith("c"):
            current["command"] = line[1:]
        elif current is not None and line.startswith("n"):
            current["connections"].append(line[1:])
    if current and current.get("pid") != owned:
        records.append(current)
    return records


def _rotate_events(path: Path) -> None:
    try:
        if path.stat().st_size < EVENT_MAX_BYTES:
            return
        archive = Path(str(path) + ".1")
        archive.unlink(missing_ok=True)
        path.rename(archive)
        # The archive inherits the old (possibly root) ownership; hand it back
        # so a later `watcher logs` can still rotate/read it as the user.
        _hand_back_ownership(archive)
    except OSError:
        pass


def _enforce_event_line_cap(path: Path) -> None:
    """Keep the newest EVENT_MAX_LINES events, independent of the byte cap.

    A slow trickle of small events can outgrow the line count while staying
    well under EVENT_MAX_BYTES, so the declared cap must be applied here too.
    """
    try:
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        if len(lines) <= EVENT_MAX_LINES:
            return
        path.write_text("".join(lines[-EVENT_MAX_LINES:]), encoding="utf-8")
        os.chmod(path, 0o600)
    except OSError:
        pass


@contextlib.contextmanager
def _events_lock(root: Path):
    """Serialize watcher writers of events.jsonl across processes.

    Start/stop locking covers only the spawn window; two workers can overlap
    for the brief cleanup window. The lock file is persistent: unlinking it on
    release would let a waiter guard an orphaned inode while a fresh opener
    locks a new file at the same path.
    """
    path = state_dir(root) / "events.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        fd = os.open(str(path), os.O_CREAT | os.O_RDWR)
        handle = os.fdopen(fd, "r+b")
    else:
        handle = path.open("a")
    try:
        # A sudo-started worker creates this persistent lock root-owned 0644.
        # A later non-root worker opens the same path; without world-write its
        # open raises PermissionError and append_event silently drops the event.
        os.chmod(path, 0o666)
    except OSError:
        pass
    try:
        if os.name == "nt":
            import msvcrt

            if os.fstat(handle.fileno()).st_size == 0:
                try:
                    handle.seek(0)
                    handle.write(b"0")
                    handle.flush()
                except OSError:
                    pass
            deadline = time.monotonic() + 5.0
            while True:
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise OSError("events lock busy")
                    time.sleep(0.05)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            handle.close()


def append_event(root: Path, event: dict) -> None:
    path = events_file(root)
    try:
        # #332 P1: two watcher workers can overlap during stop/start, so the
        # non-atomic line-cap trim must not run while the other appends.
        with _events_lock(root):
            path.parent.mkdir(parents=True, exist_ok=True)
            _rotate_events(path)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, separators=(",", ":")) + "\n")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            _enforce_event_line_cap(path)
            # A root-owned worker (sudo-start path) must hand events back to
            # the invoking user; otherwise `watcher logs` fails on a 0600 file.
            _hand_back_ownership(path)
    except OSError as exc:
        # An unwritable/starved log (e.g. root-owned from an elevated reload)
        # must never kill the watcher loop; drop the event with a trace.
        print(f"route-watcher: append_event skipped ({exc})", file=sys.stderr)



class RotationGuard:
    """Persistent-failure guard used by the standalone worker."""

    def __init__(self) -> None:
        self.failure_times: dict[str, collections.deque[float]] = {}
        self.last_rotate: dict[str, float] = {}

    def record_transport_failure(self, now: float, target: str = "*") -> bool:
        target = normalize_host(target) or "*"
        failures = self.failure_times.setdefault(target, collections.deque())
        while failures and now - failures[0] > FAILURE_WINDOW_SECONDS:
            failures.popleft()
        failures.append(now)
        if len(failures) < MIN_TRANSPORT_FAILURES:
            return False
        last_rotate = self.last_rotate.get(target, 0.0)
        if last_rotate and now - last_rotate < ROTATE_COOLDOWN_SECONDS:
            failures.clear()
            return False
        self.last_rotate[target] = now
        failures.clear()
        return True


_HOSTNAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z")


def valid_probe_host(host: str) -> bool:
    """Only a bare DNS name / IP may be interpolated into a probe URL.

    Connection-log hosts are attacker-influenced: an ``@`` turns the host into
    curl userinfo, and ``/``/``?``/``#`` rewrite the request target. Reject
    anything that is not exactly one hostname or one IP literal.
    """
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    if host.startswith("["):
        if not host.endswith("]"):
            return False
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return False
        return True
    if _HOSTNAME_RE.fullmatch(host):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def probe_target(root: Path, host: str, *, runner: Callable = subprocess.run) -> dict:
    """Probe the exact routed target through the local proxy.

    HTTP responses prove the route reached the destination, even 401/429/5xx.
    A curl transport failure (exit code != 0) is the signal used for rotation;
    upstream HTTP errors are recorded but do not cause blind exit churn.
    """
    if not valid_probe_host(host):
        # Not a transport failure — a malformed target must never trigger rotation.
        return {"ok": False, "transport_failure": False, "underlay_signal": False,
                "error": "invalid target host", "host": host}
    url = f"https://{host}/zen/v1/models" if domain_matches(host, "opencode.ai") else f"https://{host}/"
    try:
        result = runner(
            ["curl", "--proxy", f"http://127.0.0.1:{router_port(root)}", "--noproxy", "",
             "--silent", "--show-error", "--output", "/dev/null",
             "--write-out", "%{http_code}", "--connect-timeout", "4",
             "--max-time", "8", url],
            capture_output=True, text=True, timeout=10,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "transport_failure": True, "underlay_signal": False,
                "error": "curl timeout", "host": host}
    except OSError as exc:
        return {"ok": False, "transport_failure": True, "underlay_signal": False,
                "error": type(exc).__name__, "host": host}
    code = (result.stdout or "").strip()
    if result.returncode != 0:
        error = (result.stderr or "curl failed")[-200:]
        return {"ok": False, "transport_failure": True,
                "underlay_signal": bool(UNDERLAY_RE.search(error)),
                "error": error, "host": host}
    try:
        status = int(code)
    except ValueError:
        status = 0
    return {
        "ok": 100 <= status < 600,
        "transport_failure": False,
        "status": status,
        "blocked": status in {403, 1010},
        "host": host,
    }


def confirm_context_cancellation(root: Path, event: dict) -> bool:
    """Require an exact target probe before acting on ``context canceled``.

    sing-box uses that message both for upstream teardown and for a caller
    abandoning a request.  A second, current transport failure through the
    same local proxy is the evidence that justifies rotation.
    """
    if event.get("failure_kind") != "context-canceled":
        return True
    host = normalize_host(str(event.get("host") or ""))
    if not host:
        return False
    result = probe_target(root, host)
    append_event(root, {
        "kind": "probe-confirmation",
        "reason": "context-canceled",
        "observed_at": time.time(),
        **result,
    })
    return bool(result.get("transport_failure"))


def _effective_provider(root: Path, provider: str, providers: dict) -> str:
    """Follow active fallback markers for watcher attribution.

    A connection log without an outbound tag identifies only the destination,
    so the configured primary would otherwise be returned even while its
    traffic is served by a fallback. Follow only configured, active markers and
    stop on malformed state or cycles; attribution must never guess.
    """
    current = provider
    seen: set[str] = set()
    while current not in seen:
        if not PROVIDER_NAME_RE.fullmatch(current):
            return current
        seen.add(current)
        entry = providers.get(current)
        if not isinstance(entry, dict):
            return current
        raw = entry.get("fallback_providers")
        if raw is None:
            raw = entry.get("fallback_provider")
        targets = raw if isinstance(raw, list) else [raw]
        targets = [target for target in targets
                   if isinstance(target, str) and PROVIDER_NAME_RE.fullmatch(target)
                   and target != current and target in providers]
        if not targets:
            return current
        try:
            marker = json.loads(
                (Path(root) / "state" / "fallback" / f"{current}.json").read_text()
            )
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return current
        active = marker.get("provider") if isinstance(marker, dict) else None
        if active not in targets:
            return current
        current = active
    return current


def provider_for_host(root: Path, host: str) -> str | None:
    """Map a failing host to the effective active route provider.

    The lookup mirrors sing-box's route order and ``vpn-list`` scope. Log lines
    that name an outbound provider take precedence in the worker because they
    prove what actually carried the connection; this is the fallback path for
    inbound/probe lines without an outbound tag.
    """
    try:
        config = json.loads((Path(root) / "router.json").read_text())
    except (OSError, ValueError, TypeError):
        return None
    providers = config.get("providers") or {}
    if not isinstance(providers, dict):
        providers = {}
    normalized = normalize_host(str(host))
    routing = config.get("routing") or {}
    mode = routing.get("mode") if isinstance(routing, dict) else None
    vpn_domains = [normalize_host(str(domain)) for domain in
                   (routing.get("vpn_domains") or [] if isinstance(routing, dict) else [])
                   if str(domain).strip()]
    for route in config.get("routes", []):
        domains = [normalize_host(str(domain)) for domain in (route.get("domains") or [])]
        if not any(domain_matches(normalized, domain) for domain in domains):
            continue
        if mode == "vpn-list" and not any(
            domain_matches(normalized, vpn) or domain_matches(vpn, normalized)
            for vpn in vpn_domains
        ):
            continue
        provider = route.get("provider")
        if not isinstance(provider, str) or not PROVIDER_NAME_RE.fullmatch(provider):
            return None
        return _effective_provider(Path(root), provider, providers)
    return None


def _underlay_healthy(root: Path, *, runner: Callable = subprocess.run) -> bool:
    """Bounded default-network check before a provider rotation (#176).

    A short Wi-Fi/DNS flap can produce TLS resets while the tunnel is still
    recovering; rotating then reloads the WireGuard lane and cancels live
    sessions. Ask the controller for a cheap underlay verdict and defer when
    the answer is explicitly unavailable. Unknown/errored checks defer too.
    """
    try:
        result = runner(
            [sys.executable, str(Path(root) / "router.py"), "network-status", "--json"],
            cwd=str(root), capture_output=True, text=True, timeout=8,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if result.returncode != 0:
        return False
    try:
        payload = json.loads(result.stdout or "{}")
    except ValueError:
        return False
    # #176: controller's network probe fails open with supported=false /
    # identity="unavailable" when underlay is unknown; stale/malformed
    # checked_at timestamps also read as unknown.
    if not isinstance(payload, dict):
        return False
    checked_at = payload.get("checked_at")
    if checked_at is not None:
        if isinstance(checked_at, bool) or not isinstance(checked_at, (int, float)):
            return False
        if not (-5 <= (time.time() - float(checked_at)) <= UNDERLAY_MAX_AGE_SECONDS):
            return False
    return bool(
        payload.get("connected")
        and payload.get("supported") is not False
        and payload.get("identity") != "unavailable"
    )


def route_provider_for_host(root: Path, host: str) -> str | None:
    """Configured route provider, before any active fallback rewrites it."""
    try:
        config = json.loads((Path(root) / "router.json").read_text())
    except (OSError, ValueError, TypeError):
        return None
    normalized = normalize_host(str(host))
    routing = config.get("routing") or {}
    mode = routing.get("mode") if isinstance(routing, dict) else None
    vpn_domains = [normalize_host(str(domain)) for domain in
                   (routing.get("vpn_domains") or [] if isinstance(routing, dict) else [])
                   if str(domain).strip()]
    for route in config.get("routes", []):
        domains = [normalize_host(str(domain)) for domain in (route.get("domains") or [])]
        if not any(domain_matches(normalized, domain) for domain in domains):
            continue
        if mode == "vpn-list" and not any(
                domain_matches(normalized, vpn) or domain_matches(vpn, normalized)
                for vpn in vpn_domains):
            continue
        provider = route.get("provider")
        if isinstance(provider, str) and PROVIDER_NAME_RE.fullmatch(provider):
            return provider
    return None


def rotate_provider(root: Path, provider: str = "proton", *, host: str | None = None,
                    runner: Callable = subprocess.run) -> dict:
    """Ask the controller to confirm failures and recover the affected route."""
    command = (["failover", provider, "recover", "--host", host] if host else
               ["rotate", provider, "--reason", "timeout", "--automatic"])
    try:
        result = runner(
            [sys.executable, str(Path(root) / "router.py"), *command],
            cwd=str(root), capture_output=True, text=True, timeout=180 if host else 50,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"rotated": False, "error": type(exc).__name__}
    return {"rotated": result.returncode == 0, "returncode": result.returncode,
            "output": (result.stderr or result.stdout or "")[-300:]}


def restore_provider(root: Path, provider: str, host: str,
                     runner: Callable = subprocess.run) -> dict:
    """Ask the controller to test and, when stable, restore the primary VPN."""
    try:
        result = runner(
            [sys.executable, str(Path(root) / "router.py"), "failover", provider,
             "restore", "--host", host, "--automatic"],
            cwd=str(root), capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"restored": False, "error": type(exc).__name__}
    return {"restored": result.returncode == 0, "returncode": result.returncode,
            "output": (result.stderr or result.stdout or "")[-300:]}


def _read_new_lines(path: Path, offset: int) -> tuple[int, list[str]]:
    try:
        size = path.stat().st_size
        if size < offset:
            offset = 0
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(offset)
            lines = handle.readlines()
            return handle.tell(), lines
    except OSError:
        return offset, []


def _network_check_hop(root: Path) -> None:
    """Best-effort `router.py network-check` hop for the current Wi-Fi.

    Runs as a detached subprocess so the watcher stays independent of router
    internals. The command no-ops when network auto-switching is disabled or
    the mapped preset is already active.
    """
    try:
        result = subprocess.run(
            [sys.executable, str(Path(root) / "router.py"), "network-check"],
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"route-watcher: network-check unavailable: {type(exc).__name__}", file=sys.stderr)
        return
    if result.returncode != 0:
        print(
            f"route-watcher: network-check failed rc={result.returncode}: "
            f"{result.stderr.strip()[:200]}",
            file=sys.stderr,
        )


def _prune_last_targets(last_target: dict[str, float], domains: tuple[str, ...]) -> None:
    """Drop hosts no longer covered by a configured domain (#315).

    ``last_target`` is fed by log events seen under earlier router configs, so
    it grew without bound. Bounding it to the live domain set removes only
    entries the probe loop would skip once idle anyway; active hosts (including
    subdomains) are kept, so probe and restore decisions are unchanged.
    """
    for host in list(last_target):
        if not any(domain_matches(host, domain) for domain in domains):
            del last_target[host]
    if len(last_target) > LAST_TARGET_CAP:
        # Keep the most recently seen hosts (LRU by observation time); evict
        # the oldest so a burst of subdomains cannot grow the dict without
        # bound. ``last_target`` values are monotonic timestamps.
        for host, _ in sorted(last_target.items(), key=lambda item: item[1])[
                :len(last_target) - LAST_TARGET_CAP]:
            del last_target[host]


def worker(root: Path, interval: float = DEFAULT_INTERVAL, *, sleep: Callable = time.sleep) -> int:
    root = Path(root).resolve()
    domains = critical_domains(root)
    router_port(root)
    state_dir(root).mkdir(parents=True, exist_ok=True)

    def _on_sigterm(signum: int, frame: object) -> None:
        # Exit through the loop's finally so the worker removes its own
        # markers; `stop` waits for that confirmed exit instead of unlinking
        # state files under a live process. Raising (not flagging) also
        # interrupts an in-flight time.sleep promptly (PEP 475 would otherwise
        # retry the syscall and delay shutdown by a full interval).
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _on_sigterm)
    pid_file(root).write_text(str(os.getpid()), encoding="ascii")
    enabled_file(root).write_text("enabled\n", encoding="ascii")
    os.chmod(pid_file(root), 0o600)
    os.chmod(enabled_file(root), 0o600)
    _hand_back_ownership(pid_file(root), enabled_file(root))
    log_path = root / LOG_FILE_NAME
    offset = log_path.stat().st_size if log_path.exists() else 0
    last_target: dict[str, float] = {}
    last_probe: dict[str, float] = {}
    clients: list[dict] = []
    clients_at = 0.0
    guard = RotationGuard()
    last_provider: dict[str, str] = {}
    last_network_check = -NETWORK_CHECK_EVERY_SECONDS
    last_restore: dict[str, float] = {}
    engine_down_ticks = 0
    try:
        while enabled_file(root).is_file():
            # Grace before exit covers engine_switch's stop/start gap.
            if not engine_pid_alive(root):
                engine_down_ticks += 1
                if engine_down_ticks >= ENGINE_DOWN_GRACE_TICKS:
                    print(f"route-watcher: engine dead for {engine_down_ticks} ticks; exiting", file=sys.stderr)
                    break
            else:
                engine_down_ticks = 0
            # Routes can be added while the watcher is running. Refresh the
            # target set each tick so transparent capture starts observing a
            # newly configured domain without requiring a router restart.
            domains = critical_domains(root)
            _prune_last_targets(last_target, domains)
            router_port(root)
            # Probe one representative per configured lane even before a slow
            # connection timeout produces its first log line.
            representatives: set[str] = set()
            for host in domains:
                provider = provider_for_host(root, host)
                if provider and provider not in representatives:
                    representatives.add(provider)
                    last_target[host] = time.monotonic()
                    last_provider[host] = provider
                if len(representatives) >= 3:
                    break
            offset, lines = _read_new_lines(log_path, offset)
            for line in lines:
                event = parse_line(line)
                if not event:
                    continue
                now = time.monotonic()
                host = event.get("host", "")
                if event["kind"] == "target":
                    is_critical = any(domain_matches(host, d) for d in domains)
                    if now - clients_at >= CLIENT_SNAPSHOT_EVERY_SECONDS:
                        clients = client_snapshot(root)
                        clients_at = now
                    event.update({
                        "critical": is_critical,
                        "observed_at": time.time(),
                        "clients": clients,
                    })
                    append_event(root, event)
                    if is_critical:
                        last_target[host] = now
                        provider = event.get("provider") or provider_for_host(root, host)
                        if provider:
                            last_provider[host] = provider
                        if event.get("failure") and (
                            event.get("underlay_signal") or not _underlay_healthy(root)
                        ):  # #176: defer before consuming the counter
                            append_event(root, {"kind": "rotation_deferred", "observed_at": time.time(),
                                                "reason": "explicit_underlay_signal" if event.get("underlay_signal")
                                                          else "underlay_unavailable", "host": host})
                        elif (
                            event.get("failure")
                            and guard.record_transport_failure(now, host)
                            and confirm_context_cancellation(root, event)
                        ):
                            target = last_provider.get(host) or "proton"
                            result = rotate_provider(root, provider_for_host(root, host) or target, host=host)
                            append_event(root, {"kind": "rotation", "observed_at": time.time(), **result})
                elif event["kind"] == "client":
                    # Client lines are retained only as a bounded observation;
                    # exact app attribution is captured on target events.
                    append_event(root, {**event, "observed_at": time.time()})
            # Auto-switch the routing preset when the Wi-Fi network changed
            # (school/home etc). Cheap hop; commands no-op unless a mapping
            # applies and the preset actually changed.
            if time.monotonic() - last_network_check >= NETWORK_CHECK_EVERY_SECONDS:
                last_network_check = time.monotonic()
                _network_check_hop(root)
            now = time.monotonic()
            probes_this_tick = 0
            # #315: probe the least-recently-probed hosts first and stop after
            # the per-tick budget, so a slow host (8s curl timeout) cannot
            # delay the rest of the 2s watcher loop.
            probe_order = sorted(last_target, key=lambda h: last_probe.get(h, 0.0))
            for host in probe_order:
                seen_at = last_target.get(host)
                if seen_at is None or now - seen_at > TARGET_IDLE_SECONDS or now - last_probe.get(host, 0) < PROBE_EVERY_SECONDS:
                    continue
                if probes_this_tick >= PROBES_PER_TICK:
                    break
                probes_this_tick += 1
                last_probe[host] = now
                result = probe_target(root, host)
                provider = last_provider.get(host) or provider_for_host(root, host)
                if result.get("ok"):
                    guard.failure_times.pop(normalize_host(host), None)
                    route_provider = route_provider_for_host(root, host)
                    if route_provider and now - last_restore.get(
                            route_provider, -RESTORE_COOLDOWN_SECONDS) >= RESTORE_COOLDOWN_SECONDS:
                        restore = restore_provider(root, route_provider, host)
                        last_restore[route_provider] = now
                        if restore.get("returncode") is not None:
                            append_event(root, {"kind": "restore", "observed_at": time.time(),
                                                "provider": route_provider, "host": host, **restore})
                append_event(root, {"kind": "probe", "observed_at": time.time(), **result})
                if result.get("transport_failure") and (
                        result.get("underlay_signal") or not _underlay_healthy(root)):
                    append_event(root, {"kind": "rotation_deferred",
                                        "observed_at": time.time(),
                                        "reason": "underlay_unavailable" if not result.get("underlay_signal")
                                                  else "explicit_underlay_signal",
                                        "host": host})
                elif (result.get("transport_failure")
                      and guard.record_transport_failure(now, host)):
                    target = provider or "proton"
                    rotation = rotate_provider(root, provider or target, host=host)
                    append_event(root, {"kind": "rotation", "observed_at": time.time(), **rotation})
            sleep(max(0.5, float(interval)))
    finally:
        _cleanup_worker_state(root, os.getpid())
    return 0


def _pid_matches(root: Path, pid: int) -> bool:
    """Reject recycled/foreign PIDs before status or stop signals them."""
    if os.name == "nt":
        import engine

        command = (engine.win_process_command_line(pid) or "").strip()
        if not command:
            return False
    else:
        try:
            result = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True, text=True, timeout=3,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        command = result.stdout.strip()
    try:
        raw_argv = shlex.split(command, posix=(os.name != "nt"))
        argv = [
            tok[1:-1] if os.name == "nt" and len(tok) >= 2 and tok[0] == tok[-1] == '"' else tok
            for tok in raw_argv
        ]
    except ValueError:
        argv = []
    if argv:
        if "--worker" not in argv:
            return False
        if not any(Path(token).name == Path(__file__).resolve().name for token in argv):
            return False
    else:
        # An unquoted quote in a valid filesystem path can make shlex reject
        # macOS ps output. Keep exact raw identity checks available rather than
        # misclassifying the live worker as stale.
        if not re.search(r"(?:^|\s)--worker(?:\s|$)", command):
            return False
        script_name = re.escape(Path(__file__).resolve().name)
        if not re.search(rf"(?:^|[/\s]){script_name}(?:\s|$)", command):
            return False
    root_value = None
    for index, token in enumerate(argv):
        if token == "--root" and index + 1 < len(argv):
            root_value = argv[index + 1]
            break
        if token.startswith("--root="):
            root_value = token.split("=", 1)[1]
            break
    # The worker was spawned with the caller's root string, which on macOS may
    # be the symlinked path (/var/folders/...) while resolve() yields the real
    # path (/private/var/folders/...). Accept either spelling so a spawned
    # worker is still recognized as ours.
    expected_roots = {str(Path(root).resolve()), str(Path(root))}
    if root_value is not None and str(Path(root_value).resolve()) in expected_roots:
        return True
    # macOS `ps -o command=` joins argv without shell quoting, so a root with
    # spaces is split by shlex. start() always places --interval immediately
    # after --root, giving us an exact raw-command boundary without accepting
    # prefix impostors such as `<root>-foreign`.
    for expected_root in expected_roots:
        if (
            f"--root {expected_root} --interval " in command
            or f"--root={expected_root} --interval " in command
            or command.endswith(f"--root {expected_root}")
            or command.endswith(f"--root={expected_root}")
        ):
            return True
    return False


def _pid_running(pid: int, root: Path | None = None) -> bool:
    root = Path(root) if root is not None else ROOT
    if not _pid_matches(root, pid):
        return False
    if os.name == "nt":
        # os.kill(pid, 0) on Windows is TerminateProcess, not a probe: the
        # command-line identity check above already proved the PID is alive.
        return True
    try:
        os.kill(pid, 0)
    except (OSError, ProcessLookupError):
        return False
    return True


def engine_pid_alive(root: Path | None = None) -> bool:
    """True when root/sing-box.pid names a live process.

    The engine may be root-owned (tun mode) while the watcher runs as the
    regular user; PermissionError from kill(0) still means it is alive.
    On Windows os.kill(pid, 0) is TerminateProcess, not a probe, so the
    native engine.win_pid_alive check is used instead.
    """
    root = Path(root) if root is not None else ROOT
    try:
        pid = int(engine_pid_file(root).read_text().strip())
    except (OSError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        import engine

        return engine.win_pid_alive(pid)
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (ProcessLookupError, OSError):
        return False


def _cleanup_worker_state(root: Path, owner_pid: int) -> None:
    """Remove watcher markers only when they still belong to this worker."""
    try:
        with worker_lock.exclusive(state_dir(root) / "start.lock",
                                   timeout=WORKER_CLEANUP_LOCK_TIMEOUT):
            _unlink_worker_state(root, owner_pid)
    except TimeoutError:
        # A concurrent lifecycle call owns the markers; leave them alone.
        return


def _unlink_worker_state(root: Path, owner_pid: int) -> None:
    try:
        if pid_file(root).read_text().strip() != str(owner_pid):
            return
    except (OSError, ValueError):
        return
    pid_file(root).unlink(missing_ok=True)
    enabled_file(root).unlink(missing_ok=True)


def status(root: Path | None = None) -> dict:
    root = Path(root) if root is not None else ROOT
    try:
        pid = int(pid_file(root).read_text().strip())
    except (OSError, ValueError):
        pid = None
    try:
        mode = (root / "state" / "mode").read_text().strip()
    except OSError:
        mode = "proxy"
    scope = "tun + proxy-observable" if mode == "tun" else "proxy-observable only"
    return {"enabled": enabled_file(root).is_file(), "running": bool(pid and _pid_running(pid, root)), "pid": pid,
            "events": events_file(root).is_file(), "scope": scope, "targets": list(critical_domains(root))}


def start(root: Path | None = None, *, interval: float = DEFAULT_INTERVAL) -> dict:
    root = Path(root) if root is not None else ROOT
    try:
        with worker_lock.exclusive(state_dir(root) / "start.lock"):
            return _start_locked(root, interval)
    except TimeoutError as exc:
        return {"started": False, "error": str(exc)}


def _start_locked(root: Path, interval: float) -> dict:
    current = status(root)
    if current["running"]:
        return {"started": False, "already_running": True, "pid": current["pid"]}
    router_port(root)
    state_dir(root).mkdir(parents=True, exist_ok=True)
    # Publish the start intent before spawning so the child cannot observe a
    # missing enable marker and exit during the tiny parent/child race.
    enabled_file(root).write_text("enabled\n", encoding="ascii")
    os.chmod(enabled_file(root), 0o600)
    command = [sys.executable, str(Path(__file__).resolve()), "--worker", "--root", str(root), "--interval", str(interval)]
    worker_log = worker_log_file(root)
    try:
        log_handle = worker_log.open("ab")
    except OSError:
        log_handle = subprocess.DEVNULL
    try:
        import engine

        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=log_handle,
            **engine.win_subprocess_kwargs(detached=True),
        )
    except OSError as exc:
        enabled_file(root).unlink(missing_ok=True)
        if log_handle is not subprocess.DEVNULL:
            log_handle.close()
        return {"started": False, "error": f"{type(exc).__name__}: {exc}"}
    if log_handle is not subprocess.DEVNULL:
        log_handle.close()  # child inherited the fd; the parent must not hold it
    pid_file(root).write_text(str(proc.pid), encoding="ascii")
    os.chmod(pid_file(root), 0o600)
    os.chmod(enabled_file(root), 0o600)
    try:
        os.chmod(worker_log, 0o600)
        _hand_back_ownership(worker_log)
    except OSError:
        pass
    _hand_back_ownership(pid_file(root), enabled_file(root))
    return {"started": True, "pid": proc.pid, "interval": interval, "log": str(worker_log)}


def _wait_until_stopped(pid: int, root: Path, *, timeout: float = 3.0,
                        poll_interval: float = 0.1) -> bool:
    """Wait until *pid* no longer exists with this watcher's full identity."""
    deadline = time.monotonic() + max(0.0, timeout)
    while _pid_running(pid, root):
        now = time.monotonic()
        if now >= deadline:
            return False
        time.sleep(min(max(0.01, poll_interval), deadline - now))
    return True


def stop(root: Path | None = None, *, timeout: float = 5.0,
         kill_timeout: float = 2.0, poll_interval: float = 0.1) -> dict:
    """Stop only our worker; never signal arbitrary processes.

    Synchronous lifecycle: validate the recorded PID actually is our worker
    (``_pid_running`` includes an ownership check via ``ps``), SIGTERM, wait
    for a confirmed exit, and only escalate to SIGKILL - again after
    re-validating ownership so a recycled PID is never killed. Worker markers
    are removed only after the exit is confirmed, or when the recorded PID is
    stale/foreign (nothing live owns them).
    """
    root = Path(root) if root is not None else ROOT
    try:
        with worker_lock.exclusive(state_dir(root) / "start.lock",
                                   timeout=LIFECYCLE_LOCK_TIMEOUT):
            return _stop_locked(root, timeout=timeout, kill_timeout=kill_timeout,
                                poll_interval=poll_interval)
    except TimeoutError as exc:
        return {"stopped": False, "error": str(exc)}


def _stop_locked(root: Path, *, timeout: float, kill_timeout: float,
                 poll_interval: float) -> dict:
    try:
        pid = int(pid_file(root).read_text().strip())
    except (OSError, ValueError):
        pid = None
    had_state = pid_file(root).exists() or enabled_file(root).exists()
    if pid is None or not _pid_running(pid, root):
        pid_file(root).unlink(missing_ok=True)
        enabled_file(root).unlink(missing_ok=True)
        return {"stopped": True, "pid": pid, "stale": had_state}

    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        if _pid_running(pid, root):
            return {
                "stopped": False,
                "pid": pid,
                "error": f"failed to signal watcher: {type(exc).__name__}: {exc}",
            }

    if not _wait_until_stopped(pid, root, timeout=timeout, poll_interval=poll_interval):
        # Still alive after the SIGTERM grace: escalate only if it is
        # still provably our worker (never kill a recycled PID).
        if _pid_matches(root, pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            _wait_until_stopped(pid, root, timeout=kill_timeout, poll_interval=poll_interval)
        if _pid_running(pid, root):
            return {
                "stopped": False,
                "pid": pid,
                "error": f"timeout waiting for watcher PID {pid} to stop",
            }

    pid_file(root).unlink(missing_ok=True)
    enabled_file(root).unlink(missing_ok=True)
    return {"stopped": True, "pid": pid, "stale": False}


def main(argv: Iterable[str] | None = None, root: Path | None = None) -> int:
    global ROOT
    if root is not None:
        ROOT = Path(root).resolve()
    parser = argparse.ArgumentParser(prog="proxy-router watcher")
    parser.add_argument("action", nargs="?", choices=["status", "on", "off", "logs"])
    parser.add_argument("--root", default=None)
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL)
    parser.add_argument("--lines", type=int, default=20)
    parser.add_argument("--worker", action="store_true")
    argv = list(argv) if argv is not None else sys.argv[1:]
    if argv and argv[0] == "watcher":
        argv = argv[1:]
    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if args.root else ROOT
    if args.worker:
        return worker(root, args.interval)
    if args.action in (None, "status"):
        print(json.dumps(status(root), indent=2, sort_keys=True))
        return 0
    if args.action == "on":
        print(json.dumps(start(root, interval=args.interval), indent=2, sort_keys=True))
        return 0
    if args.action == "off":
        result = stop(root)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get("stopped") else 1
    path = events_file(root)
    if path.is_file():
        try:
            with path.open(encoding="utf-8") as handle:
                print("".join(collections.deque(handle, maxlen=max(1, min(args.lines, 100)))))
        except OSError:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
