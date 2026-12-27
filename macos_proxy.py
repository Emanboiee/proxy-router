"""macOS proxy and network-service introspection helpers.

Pure parsers plus subprocess-injected readers extracted from router.py
(issue #66). Nothing here imports router; callers pass a runner so tests stay
hermetic and the router remains the composition layer.
"""
from __future__ import annotations

import ipaddress
import re
import subprocess
import urllib.parse

import net_safety

_REAL_SUBPROCESS_RUN = subprocess.run


def run_result(runner, command: list[str], **kwargs):
    """Call an injected subprocess runner without coupling helpers to globals."""
    return runner(command, **kwargs)


def parse_networksetup_proxy(text: str | None) -> dict:
    """Parse one ``networksetup -get*proxy`` response strictly.

    ``networksetup`` prints a human-readable record.  Keep this parser small
    and key based so unrelated lines (including authenticated proxy fields)
    can never be mistaken for the endpoint we own.
    """
    values: dict[str, str] = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip()
        if key in {"Enabled", "Server", "Port"}:
            values[key] = value.strip()
    enabled = values.get("Enabled")
    port = values.get("Port")
    server = values.get("Server")
    if server and "@" in server:
        # Defensive redaction: networksetup normally returns a host only,
        # but never persist userinfo if a custom service reports a URL.
        server = server.rsplit("@", 1)[-1]
        if "://" in server:
            server = urllib.parse.urlsplit(server).hostname or server
    return {
        "known": enabled is not None,
        "enabled": (enabled.lower() == "yes") if enabled is not None else None,
        "server": server,
        "port": int(port) if port and port.isdigit() else None,
    }


def parse_scutil_proxy(text: str | None) -> dict:
    """Parse global effective proxy keys from ``scutil --proxy``.

    Scoped dictionaries are deliberately ignored.  The effective global
    HTTP/HTTPS keys are the only state that proves ordinary applications will
    use the local listener.
    """
    wanted = {"HTTPEnable", "HTTPProxy", "HTTPPort", "HTTPSEnable", "HTTPSProxy",
              "HTTPSPort", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"}
    values: dict[str, str] = {}
    scoped = False
    for line in (text or "").splitlines():
        if "__SCOPED__" in line:
            scoped = True
            continue
        if scoped:
            continue
        match = re.fullmatch(r" {2}([A-Za-z][A-Za-z0-9]+)\s*:\s*(.*?)\s*", line)
        if not match:
            continue
        key, value = match.groups()
        if key in wanted:
            values[key] = value.strip().strip('"')

    def integer(key: str) -> int | None:
        value = values.get(key)
        return int(value) if value is not None and value.isdigit() else None

    def enabled(key: str) -> bool | None:
        value = values.get(key)
        if value is None:
            return None
        if value in {"1", "Yes", "yes", "true", "True"}:
            return True
        if value in {"0", "No", "no", "false", "False"}:
            return False
        return None

    http = {"enabled": enabled("HTTPEnable"), "server": values.get("HTTPProxy"),
            "port": integer("HTTPPort")}
    https = {"enabled": enabled("HTTPSEnable"), "server": values.get("HTTPSProxy"),
             "port": integer("HTTPSPort")}
    known = (http["enabled"] is not None and https["enabled"] is not None
             and (not http["enabled"] or (http["server"] is not None and http["port"] is not None))
             and (not https["enabled"] or (https["server"] is not None and https["port"] is not None)))
    return {"known": known, "http": http, "https": https,
            "scoped_present": scoped,
            "pac_enabled": enabled("ProxyAutoConfigEnable"),
            "wpad_enabled": enabled("ProxyAutoDiscoveryEnable")}


def effective_proxy_state(runner=subprocess.run) -> dict:
    """Read the effective global proxy state without changing the system."""
    try:
        result = run_result(runner, ["scutil", "--proxy"], capture_output=True,
                            text=True, timeout=5)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
        return {"known": False, "http": {}, "https": {}, "error": "scutil unavailable"}
    if getattr(result, "returncode", 0) != 0:
        return {"known": False, "http": {}, "https": {},
                "error": (getattr(result, "stderr", "") or "scutil failed").strip()}
    state = parse_scutil_proxy(getattr(result, "stdout", "") or "")
    if not state.get("known"):
        state["error"] = "scutil output missing global HTTP/HTTPS keys"
    return state


def connected_network_services(runner=None) -> list[str]:
    """Return connected network-extension services reported by ``scutil``."""
    run = runner or subprocess.run
    try:
        result = run_result(run, ["scutil", "--nc", "list"], capture_output=True,
                            text=True, timeout=5)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
        return []
    if getattr(result, "returncode", 0) != 0:
        return []
    names = []
    for line in (getattr(result, "stdout", "") or "").splitlines():
        match = re.fullmatch(r"\s*\*?\s*\(Connected\)\s+.*?(?:\s*:\s*)?\"([^\"]+)\"\s*", line)
        if match and match.group(1) not in names:
            names.append(match.group(1))
    return names


def service_proxy_state(service: str, protocol: str, runner=subprocess.run) -> dict:
    flag = "-getwebproxy" if protocol == "http" else "-getsecurewebproxy"
    try:
        result = run_result(runner, ["networksetup", flag, service], capture_output=True,
                            text=True, timeout=10)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
        return {"known": False, "enabled": None, "server": None, "port": None}
    if getattr(result, "returncode", 0) != 0:
        return {"known": False, "enabled": None, "server": None, "port": None}
    return parse_networksetup_proxy(getattr(result, "stdout", "") or "")


def network_services(runner=subprocess.run) -> list[str]:
    """Return enabled macOS network services, excluding the separator row."""
    try:
        result = run_result(runner,
            ["networksetup", "-listallnetworkservices"],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
        return []
    if getattr(result, "returncode", 0) != 0:
        return []
    services = []
    for line in (getattr(result, "stdout", "") or "").splitlines():
        service = line.strip()
        if not service or service.startswith("An asterisk") or service.startswith("*"):
            continue
        services.append(service)
    return services


def active_service_name(runner=subprocess.run) -> str | None:
    """Return the service for the current default interface, when known.

    ``-listnetworkserviceorder`` maps the route's interface to the current
    service name, so a user-renamed Wi-Fi service is handled correctly.  The
    hardware-port output remains a compatibility fallback for older macOS.
    """
    try:
        iface = None
        route_result = run_result(runner,
            ["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5,
        )
        out = getattr(route_result, "stdout", "") or ""
        for line in out.splitlines():
            if "interface:" in line:
                iface = line.split()[-1]
        if not iface:
            return None
        service = None
        ordered = run_result(runner,
            ["networksetup", "-listnetworkserviceorder"], capture_output=True,
            text=True, timeout=5,
        )
        service = None
        for line in (getattr(ordered, "stdout", "") or "").splitlines():
            match = re.fullmatch(r"\s*\(\d+\)\s+(.+?)\s*", line)
            if match:
                service = match.group(1).strip()
                continue
            match = re.fullmatch(r"\s*\(Hardware Port: .*?, Device: ([^\)]+)\)\s*", line)
            if match and match.group(1).strip() == iface and service:
                return service
        hardware_result = run_result(runner,
            ["networksetup", "-listallhardwareports"], capture_output=True, text=True, timeout=5,
        )
        out = getattr(hardware_result, "stdout", "") or ""
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
        return None
    for line in out.splitlines():
        if line.startswith("Hardware Port:"):
            service = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and line.split()[-1] == iface:
            return service
    return None


def proxy_endpoint_matches(state: dict, port: int, server: str = "127.0.0.1") -> bool:
    known = state.get("known", state.get("enabled") is not None)
    return bool(known and state.get("enabled")
                and state.get("server") == server and state.get("port") == int(port))


def capture_proxy_aux(service: str, runner=subprocess.run) -> dict:
    """Capture PAC/WPAD/bypass metadata without storing proxy credentials."""
    queries = (
        ("pac", ["networksetup", "-getautoproxyurl", service]),
        ("wpad", ["networksetup", "-getproxyautodiscovery", service]),
        ("bypass", ["networksetup", "-getproxybypassdomains", service]),
    )

    def _query(item: tuple[str, list[str]]) -> tuple[str, dict] | None:
        key, command = item
        try:
            probe = run_result(runner, command, capture_output=True, text=True, timeout=10)
            if getattr(probe, "returncode", 0) != 0:
                return None
            text = (getattr(probe, "stdout", "") or "").strip()
            if key == "pac":
                enabled = re.search(r"^Enabled:\s*(Yes|No)\s*$", text, re.MULTILINE)
                url = re.search(r"^URL:\s*(\S+)\s*$", text, re.MULTILINE)
                safe_url = url.group(1) if url else None
                if safe_url:
                    parsed = urllib.parse.urlsplit(safe_url)
                    if parsed.username or parsed.password:
                        safe_url = urllib.parse.urlunsplit((parsed.scheme, parsed.hostname or "",
                                                            parsed.path, parsed.query, parsed.fragment))
                return key, {"enabled": enabled.group(1) == "Yes" if enabled else None,
                             "url": safe_url}
            if key == "wpad":
                enabled = re.search(r"^Enabled:\s*(Yes|No)\s*$", text, re.MULTILINE)
                return key, {"enabled": enabled.group(1) == "Yes" if enabled else None}
            domains = [line.strip() for line in text.splitlines()
                       if line.strip() and not line.lower().startswith((
                           "there aren't", "there are no", "enabled:"))]
            return key, {"domains": domains}
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
            return None

    result: dict = {}
    if runner is _REAL_SUBPROCESS_RUN and subprocess.run is _REAL_SUBPROCESS_RUN:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=3) as pool:
            for pair in pool.map(_query, queries):
                if pair is not None:
                    result[pair[0]] = pair[1]
    else:
        for item in queries:
            pair = _query(item)
            if pair is not None:
                result[pair[0]] = pair[1]
    return result


def effective_proxy_matches(effective: dict, port: int) -> bool:
    return bool(effective.get("known")
                and proxy_endpoint_matches(effective.get("http", {}), port)
                and proxy_endpoint_matches(effective.get("https", {}), port))


def dns_snapshot(runner=subprocess.run) -> dict:
    """Read configured and DHCP DNS state without changing network settings."""
    configured: dict[str, list[str]] = {}
    services = network_services(runner)
    for service in services:
        try:
            result = run_result(runner, ["networksetup", "-getdnsservers", service],
                                 capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
            continue
        if getattr(result, "returncode", 0) != 0:
            continue
        servers = []
        for line in (getattr(result, "stdout", "") or "").splitlines():
            value = line.strip()
            try:
                ipaddress.ip_address(value)
            except ValueError:
                continue
            servers.append(value)
        configured[service] = servers

    iface = None
    try:
        route = run_result(runner, ["route", "-n", "get", "default"], capture_output=True,
                            text=True, timeout=5)
        for line in (getattr(route, "stdout", "") or "").splitlines():
            if "interface:" in line:
                iface = line.split()[-1]
                break
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
        pass
    dhcp: list[str] = []
    if iface:
        try:
            packet = run_result(runner, ["ipconfig", "getpacket", iface], capture_output=True,
                                 text=True, timeout=5)
            text = getattr(packet, "stdout", "") or ""
            for value in re.findall(r"(?:domain_name_server|name_server)[^:]*:\s*\(?([^\)]*)\)?",
                                    text, re.IGNORECASE):
                for candidate in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|[0-9a-fA-F:]{3,}", value):
                    try:
                        ipaddress.ip_address(candidate)
                    except ValueError:
                        continue
                    if candidate not in dhcp:
                        dhcp.append(candidate)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, TypeError):
            pass
    active = active_service_name(runner)
    active_configured = configured.get(active or "", [])
    return {
        "active_service": active,
        "configured": configured,
        "active_configured": active_configured,
        "dhcp": dhcp,
        "public_configured": any(not net_safety.addr_is_private(server)
                                  for server in active_configured),
        "dhcp_available": bool(dhcp),
    }
