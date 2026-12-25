"""Pure sing-box object shapes for attributed probe paths (issue #282).

The controller owns provider state and fallback markers. This leaf owns only
deterministic formatting: tag, port, inbound, route rule, and outbound objects
so generation and restore use identical identities without importing router.
"""
from __future__ import annotations

import os


# Dedicated block, clear of the local stack's fixed ports and of the OS
# ephemeral range (49152+ on macOS, 32768+ on Linux), so a probe inbound can
# never shadow another service or a client's outgoing socket.
PROBE_PORT_BASE = 21000

# Fixed ports this stack already owns. The router listener is passed in
# separately (it is configurable), so it is checked at allocation time too.
#   2082 model relay loopback
#   2084 model-selector control
#   8090 OC2API adapter
#   8091 dashboard/control helper
RESERVED_STACK_PORTS = frozenset({2082, 2084, 8090, 8091})


def effective_uid() -> int:
    """Return the effective uid where the platform exposes POSIX ids."""
    getter = getattr(os, "geteuid", None)
    return int(getter()) if getter is not None else -1


def probe_tag(name: str) -> str:
    return f"probe-{name}"


def probe_ports(providers: dict) -> dict[str, int]:
    """Allocate one stable probe port per provider, skipping stack-owned ports.

    Allocation is sequential over the provider order, so two providers can
    never be handed the same port after a reserved-port skip. A port may
    still equal the router listener; ``probe_port`` rejects that one.
    """
    ports: dict[str, int] = {}
    candidate = PROBE_PORT_BASE
    for name in providers:
        while candidate in RESERVED_STACK_PORTS:
            candidate += 1
        if candidate > 65535:
            break
        ports[name] = candidate
        candidate += 1
    return ports


def probe_port(providers: dict, name: str, listen_port: int) -> int | None:
    """Return a stable probe port, or None on a listener collision or overflow."""
    if name not in providers:
        return None
    port = probe_ports(providers).get(name)
    return None if port is None or port == listen_port else port


def probe_inbound(name: str, port: int) -> dict:
    return {"type": "mixed", "tag": probe_tag(name),
            "listen": "127.0.0.1", "listen_port": port}


def probe_socks_outbound(name: str, host: str, port: int) -> dict:
    return {"type": "socks", "tag": probe_tag(name),
            "server": host, "server_port": port, "version": "5"}


def probe_rule(name: str) -> dict:
    tag = probe_tag(name)
    return {"inbound": [tag], "outbound": tag}


def build_probe_objects(providers: dict, listen_port: int, *, is_tun: bool,
                        is_parked, is_proxy, proxy_upstream, usable_profile, parse_wg,
                        active: dict, proxy_outbounds: list) -> tuple[list, list]:
    """Append probe-only objects for parked providers and return inbounds/rules."""
    inbounds: list[dict] = []
    rules: list[dict] = []
    if is_tun:
        return inbounds, rules
    for name in providers:
        if not is_parked(name):
            continue
        port = probe_port(providers, name, listen_port)
        if port is None:
            continue
        if is_proxy(name):
            host, upstream = proxy_upstream(name)
            proxy_outbounds.append(probe_socks_outbound(name, host, upstream))
        else:
            profile = usable_profile(name)
            if profile is None:
                continue
            try:
                endpoint = parse_wg(profile)
            except (SystemExit, KeyError, ValueError, OSError):
                continue
            endpoint["tag"] = probe_tag(name)
            active[endpoint["tag"]] = endpoint
        inbounds.append(probe_inbound(name, port))
        rules.append(probe_rule(name))
    return inbounds, rules
