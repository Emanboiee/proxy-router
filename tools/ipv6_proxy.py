#!/usr/bin/env python3
"""IPv6-preferring CONNECT proxy.

opencode-zen's free tier is quota'd per source IP. The home IPv4 address is
burned (429 FreeUsageLimitError) while the IPv6 lane still has quota — the
opencode CLI works because Node dials IPv6 first, hermes fails because Python
dials IPv4 first. This proxy lets any client (hermes) reach https endpoints
over IPv6, with IPv4 as fallback for hosts without AAAA records.

Usage: ipv6_proxy.py [port]   (default 2081, binds 127.0.0.1)
Point https_proxy at it; add NO_PROXY=127.0.0.1,localhost so local providers
(freellm, lami, zcode) bypass it.
"""

import ipaddress
import os
import socket
import sys
from pathlib import Path

if __name__ == "__main__":
    # tools/ sits one level below the repo root; make the shared leaf safety
    # module importable when this file runs as a script. Imports (tests load
    # this module by path) must not mutate sys.path.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import net_safety  # noqa: E402 - the script bootstrap above must run first

# Legacy IPv4 spellings (``127.1``, ``2130706433``, ``0x7f000001``,
# ``0177.0.0.1``) are accepted by the OS resolver but rejected by
# ipaddress.ip_address(). inet_aton parses them without DNS/network access.
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 2081
BUFSIZE = 65536
ALLOW_ENV = "IPV6_PROXY_ALLOW"


def parse_target(target: str) -> tuple[str, int]:
    """Split a CONNECT authority into (host, port).

    Bracketed IPv6 literals carry colons inside the host, so the port is
    peeled off the right and the host is read between the brackets.
    """
    if not isinstance(target, str) or not target:
        raise ValueError("empty CONNECT target")
    if target.startswith("["):
        end = target.find("]")
        if end < 0 or not target[end + 1:].startswith(":"):
            raise ValueError(f"malformed bracketed host: {target!r}")
        host = target[1:end]
        port_text = target[end + 2:]
    else:
        host, sep, port_text = target.rpartition(":")
        if not sep:
            raise ValueError(f"CONNECT target has no port: {target!r}")
    if not host:
        raise ValueError(f"CONNECT target has no host: {target!r}")
    try:
        port = int(port_text)
    except (TypeError, ValueError):
        raise ValueError(f"invalid CONNECT port: {port_text!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"CONNECT port out of range: {port}")
    return host, port


def _allowlist_entries() -> list[str]:
    """Normalized entries of IPV6_PROXY_ALLOW (empty when unset)."""
    raw = os.environ.get(ALLOW_ENV, "").strip()
    if not raw:
        return []
    return [entry.strip().lower().rstrip(".")
            for entry in raw.split(",") if entry.strip()]


def _allowlist_configured() -> bool:
    return bool(os.environ.get(ALLOW_ENV, "").strip())


def _as_network(entry: str):
    """Parse an allowlist entry as an IP/CIDR opt-in; None for hostnames."""
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None


def _allowlist_kind(host: str, literal: str | None) -> str | None:
    """Match ``host`` against IPV6_PROXY_ALLOW.

    Returns ``"address"`` for an explicit IP/CIDR entry covering ``literal``
    (a deliberate opt-in that may permit private destinations), ``"name"``
    for a hostname suffix match (scope only, never a private-address bypass),
    or None when unlisted.
    """
    for entry in _allowlist_entries():
        network = _as_network(entry)
        if network is not None:
            if literal is not None and ipaddress.ip_address(literal) in network:
                return "address"
            continue
        if host == entry or host.endswith("." + entry):
            return "name"
    return None


def _literal_address(host: str) -> str | None:
    """Normalize an IP literal, including legacy numeric IPv4 spellings.

    Returns None for a hostname (or anything inet_aton rejects).
    """
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except (OSError, UnicodeError):
        return None


def _resolved_addresses(host: str) -> list[str]:
    """Best-effort DNS resolution; empty list when the name does not resolve.

    Malformed IDNA labels surface as UnicodeError from the resolver; that is
    just another resolution failure here, and the gate then denies.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return []
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0]).strip("[]")
        if address not in addresses:
            addresses.append(address)
    return addresses


def _validated_addresses(host: str) -> list[str] | None:
    """Policy core: addresses that are safe to dial for ``host``.

    Returns a list for an allowed destination and None when denied. The
    allowlist only scopes names: an allowlisted hostname is still resolved
    and rejected when any answer is private, because the name is attacker-
    controlled and can be rebound. Only an explicit IP/CIDR allowlist entry
    opts a destination into private ranges.
    """
    host = host.lower().rstrip(".")
    literal = _literal_address(host)
    kind = _allowlist_kind(host, literal)
    if _allowlist_configured() and kind is None:
        return None  # allowlist configured: unlisted destinations are denied
    if host == "localhost" or host in net_safety.METADATA_HOSTNAMES:
        return None
    if kind == "address":
        return [literal] if literal is not None else None
    if literal is not None:
        return None if net_safety.addr_is_private(literal) else [literal]
    addresses = _resolved_addresses(host)
    if not addresses:
        return None  # fail closed: no answer means no destination to trust
    if any(net_safety.addr_is_private(address) for address in addresses):
        return None
    return addresses


def is_allowed(host: str) -> bool:
    """Gate CONNECT destinations.

    Default-deny loopback, private, link-local, reserved and cloud-metadata
    targets; ``IPV6_PROXY_ALLOW`` is the explicit allowlist (and, when set,
    the only way in). Hostnames are denied when ANY resolved address is
    private or when resolution fails, so a name cannot smuggle a LAN/metadata
    destination past the gate.
    """
    return _validated_addresses(host) is not None


def resolve_target(host: str, port: int) -> list[tuple] | None:
    """Resolve once and return only validated dial targets.

    Checking a name and then dialing it again is a DNS-rebinding window, so
    this resolves once, validates every answer, and hands the exact
    sockaddrs to ``_dial``. None means the destination is denied.
    """
    addresses = _validated_addresses(host)
    if addresses is None:
        return None
    targets = []
    for address in addresses:
        if ":" in address:
            targets.append((socket.AF_INET6, socket.SOCK_STREAM, 0, "",
                            (address, port, 0, 0)))
        else:
            targets.append((socket.AF_INET, socket.SOCK_STREAM, 0, "",
                            (address, port)))
    return targets


class Ipv6ConnectHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep stdout quiet
        pass

    def _dial(self, targets: list[tuple]) -> socket.socket | None:
        """Connect to pre-validated targets, IPv6 first (zen quota is per-IP;
        the IPv4 lane is burned). Never resolves again, and re-checks the
        connected peer so a socket cannot land on a private address."""
        for family, stype, proto, _, addr in targets:
            sock = None
            try:
                sock = socket.socket(family, stype, proto)
                sock.settimeout(10)
                sock.connect(addr)
                if net_safety.addr_is_private(sock.getpeername()[0]):
                    sock.close()
                    continue
                sock.settimeout(None)
                return sock
            except OSError:
                if sock is not None:
                    sock.close()
        return None

    def _pump(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(BUFSIZE)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def do_CONNECT(self):
        try:
            host, port = parse_target(self.path)
        except ValueError:
            self.send_error(400)
            return
        targets = resolve_target(host, port)
        if targets is None:
            self.send_error(403)
            return
        upstream = self._dial(targets)
        if upstream is None:
            self.send_error(502)
            return
        self.send_response(200, "Connection established")
        self.end_headers()
        # client -> upstream in a thread; upstream -> client inline
        threading.Thread(target=self._pump,
                         args=(self.connection, upstream), daemon=True).start()
        self._pump(upstream, self.connection)
        for s in (upstream, self.connection):
            try:
                s.close()
            except OSError:
                pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Ipv6ConnectHandler)
    print(f"ipv6-proxy on 127.0.0.1:{PORT}")
    server.serve_forever()
