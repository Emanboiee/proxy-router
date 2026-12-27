"""Safe persistence and config bridge for the native dashboard.

Only profile metadata and non-secret provider labels live in the dashboard
store. WireGuard credentials stay in mode-0600 provider files and are never
returned to the webview.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import configparser
import contextlib
import copy
import importlib.util
import io
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
import time
import uuid
import geo
import provider_lifecycle
import worker_lock
from state import harden_private_permissions
from pathlib import Path
from typing import Any


STORE_NAME = "dashboard_profiles.json"
_GEO_CACHE_NAME = "endpoint-countries.json"


def _endpoint_country_cache(root: Path) -> dict[str, str]:
    """Read-only endpoint IP/hostname -> country cache written by geo-lookup."""
    path = root / "state" / _GEO_CACHE_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    entries = data.get("endpoints") if isinstance(data, dict) else None
    if not isinstance(entries, dict):
        return {}
    return {str(k): v for k, v in entries.items() if geo.normalize_pin(v)}


def _proton_db_country_map() -> dict[str, str]:
    """Local Proton VPN app cache maps exit/entry IPs to exit countries.

    Read-only sqlite open against a fresh copy so the app can keep its WAL open.
    Returns an empty dict when the Proton app database is absent.
    """
    import shutil
    import sqlite3
    candidates = list(Path.home().glob(
        "Library/Containers/ch.protonvpn.mac/Data/Library/Application Support/database.sqlite"
    )) + [Path.home() / "Library/Application Support/ch.protonvpn.mac/database.sqlite"]
    for db in candidates:
        if not db.is_file():
            continue
        try:
            with tempfile.TemporaryDirectory(prefix="pr-geo-db-") as tmp:
                local = Path(tmp) / "database.sqlite"
                shutil.copyfile(db, local)
                for suffix in ("-wal", "-shm"):
                    sidecar = Path(str(db) + suffix)
                    if sidecar.is_file():
                        shutil.copyfile(sidecar, Path(str(local) + suffix))
                conn = sqlite3.connect(f"file:{local}?mode=ro", uri=True)
                try:
                    rows = conn.execute(
                        "SELECT e.exitIP, e.entryIP, l.exitCountryCode FROM endpoint e "
                        "JOIN logical l ON l.id = e.logicalId"
                    ).fetchall()
                finally:
                    conn.close()
            out: dict[str, str] = {}
            for exit_ip, entry_ip, cc in rows:
                norm = geo.normalize_pin(cc)
                if not norm:
                    continue
                for ip in (exit_ip, entry_ip):
                    if isinstance(ip, str) and ip:
                        out.setdefault(ip, norm)
            if out:
                return out
        except Exception:
            continue
    return {}


def resolve_endpoint_countries(root: Path, timeout: float = 3.0) -> dict[str, Any]:
    """Resolve unknown WireGuard endpoints to countries without touching the engine.

    Order: peer comments/Proton app database first (instant, offline), then at most
    a few concurrent `ipwho.is` HTTPS lookups for still-unknown endpoint IPs.
    Cached in ``state/endpoint-countries.json`` so picker renders never block.
    """
    import ipaddress as _ipaddress
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor

    root = Path(root).resolve()
    cache = _endpoint_country_cache(root)
    cache.update(_proton_db_country_map())
    pending_hosts: dict[str, str] = {}
    for directory in _candidate_profile_dirs(root, _read_config(root)):
        for conf in directory.glob("*.conf"):
            if not conf.is_file() or conf.is_symlink():
                continue
            try:
                head = conf.read_text(encoding="utf-8", errors="replace")[:8192]
            except OSError:
                continue
            host = geo.profile_endpoint_host(head)
            if not host or geo.normalize_pin(cache.get(host)):
                continue
            peer = head.split("[Peer]")[-1] if "[Peer]" in head else head
            label = re.search(r"(?m)^\s*#\s*([A-Z]{2})-(?:FREE|PLUS|BASIC)#\d+", peer)
            if label and geo.normalize_pin(label.group(1)):
                cache[host] = label.group(1)
            else:
                pending_hosts[host] = str(conf)

    def lookup(host: str) -> tuple[str, str | None]:
        try:
            _ipaddress.ip_address(host)
        except ValueError:
            return host, None  # hostnames need DNS + whois; skip slow lookups
        try:
            req = urllib.request.Request(f"https://ipwho.is/{host}?fields=country_code", headers={"User-Agent": "proxy-router-geo"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read(4096))
            return host, geo.normalize_pin(data.get("country_code"))
        except Exception:
            return host, None

    resolved = 0
    if pending_hosts:
        with ThreadPoolExecutor(max_workers=8) as pool:
            for host, cc in pool.map(lookup, sorted(pending_hosts)):
                if cc:
                    cache[host] = cc
                    resolved += 1
    _atomic_json(root / "state" / _GEO_CACHE_NAME, {"generatedAt": int(time.time()), "endpoints": cache})
    return {"resolved": resolved, "cached": len(cache), "countries": len(set(cache.values()))}


def _candidate_profile_dirs(root: Path, config: dict[str, Any]) -> list[Path]:
    """Configured WireGuard provider dirs plus unconfigured providers/<id> pools."""
    root = root.resolve()
    dirs: list[Path] = []
    for spec in config.get("providers", {}).values():
        if isinstance(spec, dict) and isinstance(spec.get("directory"), str) and not isinstance(spec.get("socks5"), dict):
            path = (root / spec["directory"]).resolve()
            try:
                path.relative_to(root)
                if path.is_dir() and path not in dirs:
                    dirs.append(path)
            except ValueError:
                pass
    base = (root / "providers").resolve()
    if base.is_dir():
        for sub in sorted(base.iterdir()):
            if sub.is_dir() and not sub.is_symlink() and sub not in dirs and list(sub.glob("*.conf")):
                dirs.append(sub)
    return dirs
_PROVIDER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_ROUTE_MODES = {"selective", "direct", "full"}
_FALLBACKS = {"direct", "retry", "block"}
_PROVIDER_KINDS = {"wireguard", "custom", "socks5", "warp"}


class DashboardError(ValueError):
    """An invalid dashboard request that is safe to show inline."""


def _atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        harden_private_permissions(Path(temporary), 0o600)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _read_config(root: Path) -> dict[str, Any]:
    path = root / "router.json"
    if not path.exists():
        return {"port": 2080, "providers": {}, "routes": [], "vpn": {}}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DashboardError(f"Could not read router.json: {exc}") from exc
    if not isinstance(value, dict):
        raise DashboardError("router.json must contain an object")
    providers = value.setdefault("providers", {})
    routes = value.setdefault("routes", [])
    if not isinstance(providers, dict) or not isinstance(routes, list):
        raise DashboardError("router.json has invalid provider or route data")
    return value


def _read_store(root: Path) -> dict[str, Any]:
    path = root / "state" / STORE_NAME
    if not path.exists():
        return {"profiles": [], "active_profile_id": None, "providers": {}, "profiles_initialized": False}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DashboardError(f"Could not read saved dashboard data: {exc}") from exc
    if not isinstance(value, dict):
        raise DashboardError("Saved dashboard data is invalid")
    if not isinstance(value.get("profiles", []), list) or not isinstance(value.get("providers", {}), dict):
        raise DashboardError("Saved dashboard profiles or providers are invalid")
    if any(not isinstance(profile, dict) for profile in value.get("profiles", [])):
        raise DashboardError("Saved dashboard profile data is invalid")
    if value.get("active_profile_id") is not None and not isinstance(value.get("active_profile_id"), str):
        raise DashboardError("Saved active profile is invalid")
    if not isinstance(value.get("profiles_initialized", False), bool):
        raise DashboardError("Saved dashboard profile state is invalid")
    if not isinstance(value.get("hidden_presets", []), list) or any(
            not isinstance(name, str) for name in value.get("hidden_presets", [])):
        raise DashboardError("Saved preset visibility is invalid")
    value.setdefault("profiles", [])
    value.setdefault("providers", {})
    value.setdefault("active_profile_id", None)
    value.setdefault("profiles_initialized", False)
    return value


def _save_store(root: Path, store: dict[str, Any]) -> None:
    _atomic_json(root / "state" / STORE_NAME, store)


_CANDIDATE_ROUTER: Any = None


def _get_validator_router():
    """Reuse an already-loaded router module instead of re-executing 8K lines per save."""
    global _CANDIDATE_ROUTER
    main_mod = sys.modules.get("__main__")
    if (
        main_mod is not None
        and callable(getattr(main_mod, "load_config", None))
        and Path(getattr(main_mod, "__file__", "")).name == "router.py"
    ):
        return main_mod, True
    if _CANDIDATE_ROUTER is None:
        spec = importlib.util.spec_from_file_location(
            "_dashboard_candidate_router", Path(__file__).with_name("router.py")
        )
        controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(controller)
        _CANDIDATE_ROUTER = controller
    return _CANDIDATE_ROUTER, False


def _validate_config(root: Path, config: dict[str, Any]) -> None:
    """Use the controller's validator before publishing without re-parsing router.py."""
    controller, restore_globals = _get_validator_router()
    saved_state: dict[str, Any] = {}
    if restore_globals:
        for attr in (
            "ROOT", "CONFIG_FILE", "_providers", "_routes", "_port", "_vpn",
            "_routing", "_autodetect", "_proxy_bypass_domains", "_config",
            "_egress_settings", "_error_policy", "_rotation",
        ):
            if hasattr(controller, attr):
                saved_state[attr] = getattr(controller, attr)
    with tempfile.TemporaryDirectory(prefix="proxy-router-config-") as directory:
        path = Path(directory) / "router.json"
        candidate = copy.deepcopy(config)
        # An empty dashboard is a supported disconnected setup. Validate its
        # remaining fields with a temporary provider; never publish that entry.
        if not candidate.get("providers"):
            candidate["providers"] = {"dashboard-validation": {"directory": "providers/dashboard-validation"}}
        _atomic_json(path, candidate)
        try:
            controller.ROOT = Path(root).resolve()
            controller.CONFIG_FILE = path
            with contextlib.redirect_stderr(io.StringIO()):
                valid = controller.load_config() == 0
        finally:
            if restore_globals:
                for attr, val in saved_state.items():
                    setattr(controller, attr, val)
    if not valid:
        raise DashboardError("The updated configuration is invalid; existing settings were preserved")


def _publish_files(files: dict[Path, bytes]) -> None:
    """Stage every write and rollback file before changing any live file."""
    staged: dict[Path, str] = {}
    backups: dict[Path, str | None] = {}
    published: list[Path] = []
    def stage(path: Path, content: bytes) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        staged_paths.append(temporary)
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        harden_private_permissions(Path(temporary), 0o600)
        return temporary
    staged_paths: list[str] = []
    try:
        for path, content in files.items():
            backups[path] = stage(path, path.read_bytes()) if path.exists() else None
            staged[path] = stage(path, content)
        for path, temporary in staged.items():
            os.replace(temporary, path)
            published.append(path)
    except OSError:
        for path in reversed(published):
            backup = backups[path]
            if backup is None:
                path.unlink(missing_ok=True)
            else:
                os.replace(backup, path)
        raise
    finally:
        for temporary in staged_paths:
            Path(temporary).unlink(missing_ok=True)


def _publish_config_store(root: Path, config: dict, store: dict, extra: dict | None = None) -> None:
    _validate_config(root, config)
    files = dict(extra or {})
    for path, value in ((root / "router.json", config), (root / "state" / STORE_NAME, store)):
        files[path] = (json.dumps(value, indent=2) + "\n").encode()
    _publish_files(files)


def _reconcile_probe_routes(config: dict) -> None:
    """Keep provider probe pins only while their profile route remains usable.

    Profiles replace routes but share provider connections. An obsolete pin must
    fall back to normal probe selection rather than prevent the profile switch.
    This runs only for route changes; loading config still validates pins strictly.
    """
    routes = config.get("routes", [])
    for provider_id, spec in config["providers"].items():
        if not isinstance(spec, dict):
            continue  # malformed provider entries are rejected by strict config validation
        pin = spec.get("probe_route_id")
        if not isinstance(pin, str) or not pin.strip():
            # #227: blank/non-str pins are invalid; self-heal by removing them
            # rather than leaving a pin that blocks the profile switch.
            if "probe_route_id" in spec:
                spec.pop("probe_route_id")
            continue
        matches = [route for route in routes if isinstance(route, dict) and route.get("id") == pin]
        if (len(matches) != 1 or matches[0].get("provider") != provider_id
                or not matches[0].get("domains")):
            spec.pop("probe_route_id")


def _route_snapshot(config: dict) -> dict:
    return {
        "routes": copy.deepcopy(config.get("routes", [])),
        "routing": copy.deepcopy(config.get("routing")),
        "autodetect": copy.deepcopy(config.get("autodetect")),
    }


def _editable_routes(routes: list, routing: dict | None = None) -> list:
    return [{"id": str(route.get("id", "")), "providerId": str(route.get("provider", "")),
             "domains": route.get("domains", []), "autoSubdomains": route.get("auto_subdomains", False),
             "fallback": route.get("on_unavailable", "direct"),
             "enabled": not routing or routing.get("mode") != "vpn-list" or any(
                 domain in routing.get("vpn_domains", []) for domain in route.get("domains", []))}
            for route in routes]


def _edit_route_snapshot(root: Path, config: dict, snapshot: dict, rows: Any, mode: str, provider: str) -> dict:
    if not isinstance(rows, list) or len(rows) > 200:
        raise DashboardError("Routing rules must be a list of at most 200 routes")
    if any(not isinstance(row, dict) or not isinstance(row.get("enabled", True), bool) for row in rows):
        raise DashboardError("Routing rule availability must be on or off")
    original = {route.get("id"): route for route in snapshot["routes"]}
    routes, ids = [], set()
    for row in rows:
        if not isinstance(row, dict):
            raise DashboardError("Routing rule is invalid")
        identifier = _text(row.get("id"), "Route ID", 64, required=True)
        if not _PROVIDER_ID.fullmatch(identifier) or identifier in ids:
            raise DashboardError("Route names must be unique and contain only letters, numbers, dots, dashes or underscores")
        ids.add(identifier)
        previous = original.get(identifier, {})
        clean = _profile_data({"name": identifier, "providerId": row.get("providerId"),
                              "domains": row.get("domains", []), "autoSubdomains": row.get("autoSubdomains", False),
                              "routeMode": "selective" if row.get("domains") else "full",
                              "fallback": row.get("fallback", "direct")}, {**config["providers"], "direct": {}})
        route = copy.deepcopy(previous)
        route.update(id=identifier, provider=clean["providerId"], domains=clean["domains"],
                     auto_subdomains=clean["autoSubdomains"], on_unavailable=clean["fallback"])
        if not clean["domains"] and not previous:
            raise DashboardError("Add at least one domain to a new route")
        routes.append(route)
    routing = copy.deepcopy(snapshot.get("routing") or {"mode": "default"})
    if mode == "direct":
        routes, routing = [], {"mode": "default"}
    elif mode == "full":
        routing.update(mode="safe-list", default_provider=provider)
    elif routing.get("mode") in {"vpn-list", "safe-list"} or any(not row.get("enabled", True) for row in rows):
        old_routing = snapshot.get("routing") or {}
        old_domains = old_routing.get("vpn_domains", [])
        domains = []
        for route, row in zip(routes, rows):
            if not row.get("enabled", True):
                continue
            preserve_scope = (old_routing.get("mode") == "vpn-list"
                              and row.get("domains") == original.get(row["id"], {}).get("domains")
                              and any(domain in old_domains for domain in row.get("domains", [])))
            domains.extend(domain for domain in route.get("domains", [])
                           if not preserve_scope or domain in old_domains)
        routing.update(mode="vpn-list", vpn_domains=list(dict.fromkeys(domains)))
    autodetect = copy.deepcopy(snapshot.get("autodetect", config.get("autodetect")))
    if isinstance(autodetect, dict) and isinstance(autodetect.get("sources"), dict):
        removed_ids = set(original) - {route["id"] for route in routes}
        autodetect["sources"] = {key: source for key, source in autodetect["sources"].items()
                                if not isinstance(source, dict) or source.get("route_id") not in removed_ids}
    result = {"routes": routes, "routing": routing, "autodetect": autodetect}
    candidate = copy.deepcopy(config)
    candidate.update({key: value for key, value in result.items() if value is not None})
    if autodetect is None:
        candidate.pop("autodetect", None)
    _reconcile_probe_routes(candidate)
    _validate_config(root, candidate)
    return result


def _text(value: Any, field: str, limit: int, *, required: bool = False) -> str:
    if not isinstance(value, str):
        raise DashboardError(f"{field} must be text")
    cleaned = value.strip()
    if required and not cleaned:
        raise DashboardError(f"Give this {field.lower()} a name")
    if len(cleaned) > limit or any(ord(character) < 32 for character in cleaned):
        raise DashboardError(f"{field} must be at most {limit} characters")
    return cleaned


def _new_id(name: str) -> str:
    base = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-._") or "item"
    return f"{base[:48]}-{uuid.uuid4().hex[:6]}"


def _profile_data(value: Any, providers: dict[str, Any], old: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DashboardError("Profile data is invalid")
    name = _text(value.get("name"), "Profile name", 48, required=True)
    description = _text(value.get("description", ""), "Description", 120)
    provider_id = _text(value.get("providerId", ""), "Connection", 64)
    route_mode = value.get("routeMode", "selective")
    fallback = value.get("fallback", "direct")
    if not isinstance(route_mode, str) or route_mode not in _ROUTE_MODES:
        raise DashboardError("Choose a routing mode")
    if not isinstance(fallback, str) or fallback not in _FALLBACKS:
        raise DashboardError("Choose a fallback behavior")
    # A direct profile has no provider route that needs retry or block fallback.
    if route_mode == "direct":
        fallback = "direct"
    if provider_id and not _PROVIDER_ID.fullmatch(provider_id):
        raise DashboardError("Choose a valid connection")
    if route_mode != "direct" and provider_id not in providers:
        raise DashboardError("Choose a connection that is already in Providers")
    fallback_id = _text(value.get("fallbackProviderId", ""), "Fallback connection", 64)
    if fallback_id and not _PROVIDER_ID.fullmatch(fallback_id):
        raise DashboardError("Choose a valid fallback connection")
    if fallback == "retry":
        if not fallback_id or fallback_id not in providers:
            raise DashboardError("Choose a second connection for retry fallback")
        if fallback_id == provider_id:
            raise DashboardError("Fallback must use a different connection")
    else:
        fallback_id = ""
    raw_domains = value.get("domains", [])
    if not isinstance(raw_domains, list):
        raise DashboardError("Enter one domain per line")
    domains: list[str] = []
    for raw in raw_domains:
        domain = _text(raw, "Domain", 253).lower().rstrip(".")
        if not domain:
            continue
        if len(domain) > 253 or not all(_DOMAIN_LABEL.fullmatch(label) for label in domain.split(".")):
            raise DashboardError(f"“{domain}” is not a valid domain name")
        if domain not in domains:
            domains.append(domain)
    if route_mode == "selective" and not domains:
        raise DashboardError("Add at least one domain for selective routing")
    auto_subdomains = value.get("autoSubdomains", False)
    if not isinstance(auto_subdomains, bool):
        raise DashboardError("Subdomain detection must be on or off")
    profile_id = (old or {}).get("id") or value.get("id")
    if profile_id is not None:
        profile_id = _text(profile_id, "Profile ID", 64, required=True)
        if not _PROVIDER_ID.fullmatch(profile_id):
            raise DashboardError("Profile ID is invalid")
    return {
        "id": profile_id or _new_id(name),
        "name": name,
        "description": description,
        "providerId": provider_id,
        "fallbackProviderId": fallback_id,
        "routeMode": route_mode,
        "domains": domains,
        "autoSubdomains": auto_subdomains,
        "fallback": fallback,
        "updatedAt": int(time.time() * 1000),
    }


def _wireguard_summary(path: Path) -> tuple[str, str]:
    if path.suffix.lower() != ".conf":
        raise DashboardError("Choose a WireGuard .conf file")
    try:
        if path.stat().st_size > 128 * 1024:
            raise DashboardError("WireGuard config must be under 128 KB")
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise DashboardError("Could not read the selected WireGuard file") from exc
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(raw)
        interface, peer = parser["Interface"], parser["Peer"]
        private_key = interface.get("PrivateKey", "").strip()
        public_key = peer.get("PublicKey", "").strip()
        endpoint = peer.get("Endpoint", "").strip()
        allowed_ips = peer.get("AllowedIPs", "").strip()
    except (KeyError, configparser.Error) as exc:
        raise DashboardError("WireGuard config needs [Interface] and [Peer] sections") from exc
    if not private_key or not public_key or not allowed_ips:
        raise DashboardError("WireGuard config needs PrivateKey, PublicKey, and AllowedIPs")
    try:
        keys = [private_key, public_key]
        if peer.get("PresharedKey", "").strip():
            keys.append(peer["PresharedKey"].strip())
        if any(len(base64.b64decode(key, validate=True)) != 32 for key in keys):
            raise ValueError("invalid key length")
        for address in interface.get("Address", "").split(","):
            ipaddress.ip_interface(address.strip())
        for network in allowed_ips.split(","):
            ipaddress.ip_network(network.strip(), strict=False)
    except (ValueError, binascii.Error) as exc:
        raise DashboardError("WireGuard config contains an invalid key or IP address") from exc
    if not re.fullmatch(r"(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}", endpoint):
        raise DashboardError("WireGuard Endpoint must be a host and port")
    port = int(endpoint.rsplit(":", 1)[-1])
    if not 1 <= port <= 65535:
        raise DashboardError("WireGuard Endpoint port must be between 1 and 65535")
    return endpoint, raw


def _provider_rows(root: Path, config: dict[str, Any], store: dict[str, Any]) -> list[dict[str, Any]]:
    metadata = store.get("providers", {})
    root_resolved = root.resolve()
    endpoint_cache = _endpoint_country_cache(root)
    result = []
    for provider_id, spec in sorted(config.get("providers", {}).items()):
        if not isinstance(provider_id, str) or not _PROVIDER_ID.fullmatch(provider_id) or not isinstance(spec, dict):
            continue
        saved = metadata.get(provider_id, {}) if isinstance(metadata, dict) else {}
        if not isinstance(saved, dict):
            saved = {}
        directory = spec.get("directory", f"providers/{provider_id}")
        files: list[Path] = []
        provider_path: Path | None = None
        if isinstance(directory, str):
            candidate_path = (root / directory).resolve()
            try:
                candidate_path.relative_to(root_resolved)
                provider_path = candidate_path
                if candidate_path.is_dir():
                    with os.scandir(candidate_path) as it:
                        files = sorted(
                            (Path(entry.path) for entry in it if entry.name.endswith(".conf") and entry.is_file()),
                            key=lambda p: p.name,
                        )
            except (ValueError, OSError):
                files = []
        kind = saved.get("kind") or ("socks5" if isinstance(spec.get("socks5"), dict) else "wireguard" if spec.get("directory") else "custom")
        server_ids = [file.stem for file in files]
        proxy = isinstance(spec.get("socks5"), dict)
        server_countries = {} if proxy else {
            file.stem: code for file in files if (code := geo.profile_country(file, endpoint_cache))
        }
        try:
            active = (root / "state" / f"{provider_id}.active").read_text().strip()
        except OSError:
            active = ""
        endpoint = active if active in server_ids else "Unknown"
        if not proxy:
            kind = "wireguard"
        elif kind not in {"socks5", "warp"}:
            kind = "socks5"
        if proxy:
            endpoint = f"{spec['socks5'].get('host', '')}:{spec['socks5'].get('port', '')}"
        preferred = saved.get("preferredServer")
        if preferred not in server_ids:
            preferred = None
        removed_servers: list[str] = []
        if not proxy and files and provider_path is not None:
            removed_dir = provider_path / ".removed"
            if removed_dir.is_dir():
                try:
                    with os.scandir(removed_dir) as it:
                        removed_servers = sorted(
                            Path(entry.name).stem
                            for entry in it
                            if entry.name.endswith(".conf") and entry.is_file()
                        )
                except OSError:
                    removed_servers = []
        result.append({
            "id": provider_id,
            "name": str(saved.get("name") or provider_id),
            "kind": kind,
            "status": "unknown",
            "latency": None,
            "server": endpoint,
            "servers": server_ids if not proxy else [],
            "removedServers": removed_servers,
            "preferredServer": preferred,
            "preferredCountry": geo.normalize_pin(spec.get("country")) if not proxy else None,
            "serverCountries": server_countries if not proxy else {},
            "capabilities": {"serverSelection": bool(server_ids) and not proxy, "countrySelection": bool(server_ids) and not proxy, "reconnect": proxy},
            "serverCount": len(server_ids),
            "connection": ({"kind": "socks5", "host": spec["socks5"].get("host", ""), "port": spec["socks5"].get("port")} if proxy else
                           {"kind": "wireguard", "fileName": files[0].name if files else "", "endpoint": endpoint}),
            "startup": saved.get("startup", {"mode": "external"}),
            "managed": bool(saved.get("managed", False)),
        })
    return result


def _inferred_profile(config: dict[str, Any], providers: dict[str, Any]) -> dict[str, Any] | None:
    if not providers and not config.get("routes"):
        return None
    routes = config.get("routes", [])
    first = next((route for route in routes if isinstance(route, dict)), {})
    provider_id = str(first.get("provider") or next(iter(providers), ""))
    routing = config.get("routing", {})
    mode = routing.get("mode") if isinstance(routing, dict) else "default"
    route_mode = "full" if mode == "safe-list" else "direct" if not routes and mode != "safe-list" else "selective"
    domains = (routing.get("vpn_domains", []) if mode == "vpn-list" else
               [domain for route in routes if isinstance(route, dict) for domain in route.get("domains", []) if isinstance(domain, str)])
    if mode == "vpn-list":
        first = next((route for route in routes if isinstance(route, dict)
                      and any(domain in domains for domain in route.get("domains", []))), first)
        provider_id = str(first.get("provider") or provider_id)
    chain = providers.get(provider_id, {}).get("fallback_providers", [])
    fallback_id = chain[0] if isinstance(chain, list) and chain else ""
    return {
        "id": "current-setup", "name": str(config.get("preset") or "Custom routing"), "description": "Read from the router’s active configuration.",
        "providerId": provider_id, "fallbackProviderId": fallback_id if fallback_id in providers else "",
        "routeMode": route_mode, "domains": list(dict.fromkeys(domains)), "autoSubdomains": True,
        "fallback": "retry" if fallback_id in providers else "direct", "updatedAt": 0,
    }


def _load_local_preset(root: Path, name: str) -> dict:
    if not isinstance(name, str) or not _PROVIDER_ID.fullmatch(name):
        raise DashboardError("Saved preset name is invalid")
    path = root / "presets" / f"{name}.json"
    try:
        path.resolve().relative_to((root / "presets").resolve())
        preset = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DashboardError("Saved preset could not be loaded. Refresh and try again.") from exc
    if not isinstance(preset, dict):
        raise DashboardError("Saved preset must contain an object")
    if not isinstance(preset.get("routes", []), list) or any(
            not isinstance(route, dict) for route in preset.get("routes", [])):
        raise DashboardError("Saved preset has invalid routes")
    for route in preset.get("routes", []):
        if not isinstance(route.get("domains", []), list):
            raise DashboardError("Saved preset has invalid route domains")
        if any(not isinstance(domain, str) for domain in route.get("domains", [])):
            raise DashboardError("Saved preset has invalid route domains")
    for field in ("routing", "vpn", "providers"):
        if field in preset and not isinstance(preset[field], dict):
            raise DashboardError(f"Saved preset has invalid {field}")
    return preset


def _preset_profiles(root: Path, config: dict, store: dict) -> list[dict]:
    """Discover existing local presets without writing config or importing keys."""
    result = []
    hidden = store.get("hidden_presets", [])
    for path in sorted((root / "presets").glob("*.json")):
        name = path.stem
        profile_id = f"preset-{name}"
        if not _PROVIDER_ID.fullmatch(profile_id) or name in hidden:
            continue
        try:
            preset = _load_local_preset(root, name)
            candidate = copy.deepcopy(config)
            candidate["routes"] = preset.get("routes", [])
            candidate["routing"] = preset.get("routing", {"mode": "default"})
            candidate["providers"].update(preset.get("providers", {}))
            profile = _inferred_profile(candidate, candidate["providers"])
            if profile is None:
                continue
        except (OSError, ValueError, TypeError, AttributeError):
            continue
        profile.update(id=profile_id, name=name, description="Saved routing preset on this computer.",
                       _preset_name=name, presetName=name,
                       presetRoutes=[{"id": str(route.get("id", "")),
                                      "providerId": str(route.get("provider", "")),
                                      "domains": [d for d in route.get("domains", []) if d in profile["domains"]],
                                      "available": route.get("provider") in candidate["providers"]}
                                     for route in candidate["routes"]
                                     if any(d in profile["domains"] for d in route.get("domains", []))])
        profile["_route_snapshot"] = _route_snapshot(candidate)
        profile["routeRules"] = _editable_routes(candidate["routes"], candidate.get("routing"))
        result.append(profile)
    return result


def _find_profile(root: Path, config: dict, store: dict, profile_id: str) -> dict | None:
    return next((item for item in store["profiles"] + _preset_profiles(root, config, store)
                 if item.get("id") == profile_id), None)


def _preset_is_active(root: Path, config: dict, profile: dict) -> bool:
    name = profile.get("_preset_name")
    if config.get("preset") != name:
        return False
    try:
        preset = _load_local_preset(root, name)
    except DashboardError:
        return False
    for field in ("routing", "vpn"):
        if any(config.get(field, {}).get(key) != value for key, value in preset.get(field, {}).items()):
            return False
    configured = {route.get("id"): route for route in config["routes"] if isinstance(route, dict)}
    for route in preset.get("routes", []):
        actual = configured.get(route.get("id"), {})
        if any(actual.get(key) != value for key, value in route.items()):
            return False
    return True


def state(root: Path) -> dict[str, Any]:
    root = Path(root).resolve()
    config = _read_config(root)
    store = _read_store(root)
    providers = _provider_rows(root, config, store)
    discovered = _preset_profiles(root, config, store)
    profiles = [{key: value for key, value in item.items() if not key.startswith("_")}
                for item in store["profiles"] if isinstance(item, dict)]
    by_id = {item["id"]: item for item in discovered}
    profiles = [{**by_id[item["id"]], **item}
                if item.get("id") in by_id else item for item in profiles]
    profiles = [{key: value for key, value in item.items() if not key.startswith("_")} for item in profiles]
    for profile in profiles:
        if profile.get("routeRules"):
            profile["presetRoutes"] = [{**row, "available": row["providerId"] == "direct" or row["providerId"] in config["providers"]}
                                      for row in profile["routeRules"]]
    saved_ids = {item.get("id") for item in profiles}
    profiles.extend({key: value for key, value in item.items() if not key.startswith("_")}
                    for item in discovered if item["id"] not in saved_ids)
    preset_id = f"preset-{config.get('preset', '')}"
    if not profiles and not store.get("profiles_initialized", False):
        inferred = _inferred_profile(config, config["providers"])
        if inferred:
            inferred["routeRules"] = _editable_routes(config["routes"], config.get("routing"))
            profiles = [inferred]
    active_id = store.get("active_profile_id")
    selected = next((item for item in store["profiles"] if item.get("id") == active_id), {})
    selected_snapshot = selected.get("_route_snapshot")
    override_active = selected_snapshot is not None and all(
        _route_snapshot(config).get(key) == value for key, value in selected_snapshot.items())
    matching_preset = next((item for item in discovered if item["id"] == preset_id
                            and _preset_is_active(root, config, item)), None)
    if override_active:
        pass
    elif matching_preset is not None:
        active_id = preset_id
    elif discovered and (config.get("preset") or active_id not in saved_ids):
        inferred = _inferred_profile(config, config["providers"])
        if inferred:
            inferred["name"] = "Custom routing"
            inferred["routeRules"] = _editable_routes(config["routes"], config.get("routing"))
            if not any(item["id"] == inferred["id"] for item in profiles):
                profiles.append(inferred)
            active_id = inferred["id"]
    if active_id is not None and not isinstance(active_id, str):
        raise DashboardError("Saved active profile is invalid")
    if active_id not in {profile.get("id") for profile in profiles}:
        active_id = profiles[0]["id"] if profiles and not store.get("profiles_initialized", False) else None
    return {
        "profiles": profiles,
        "providers": providers,
        "activeProfileId": active_id,
        "exitMap": _exit_map_from_rows(root, providers),
    }


def save_profile(root: Path, value: Any, profile_id: str | None = None) -> dict[str, Any]:
    with worker_lock.exclusive(Path(root) / "state" / "dashboard-provider-save.lock"):
        return _save_profile(root, value, profile_id)


def _save_profile(root: Path, value: Any, profile_id: str | None = None) -> dict[str, Any]:
    root = Path(root).resolve()
    if profile_id is not None and (not isinstance(profile_id, str) or not _PROVIDER_ID.fullmatch(profile_id)):
        raise DashboardError("Profile ID is invalid")
    config = _read_config(root)
    store = _read_store(root)
    profiles = store["profiles"]
    old = _find_profile(root, config, store, profile_id) if profile_id else None
    if profile_id and old is None:
        inferred = _inferred_profile(config, config["providers"])
        if inferred and inferred["id"] == profile_id:
            old = inferred
        else:
            raise DashboardError("That profile no longer exists. Refresh and try again.")
    validation_providers = dict(config["providers"])
    if old and old.get("_preset_name"):
        validation_providers.setdefault(old["providerId"], {})
    profile = _profile_data(value, validation_providers, old)
    if old and old.get("_preset_name"):
        profile.update({key: old[key] for key in ("_preset_name", "presetName", "presetRoutes")})
    snapshot = (old or {}).get("_route_snapshot")
    if old and old.get("id") == "current-setup" and snapshot is None:
        snapshot = _route_snapshot(config)
    if "routeRules" in value:
        if snapshot is None:
            snapshot = {"routes": [], "routing": {"mode": "default"}}
        if value["routeRules"] != _editable_routes(snapshot["routes"], snapshot.get("routing")) or profile["routeMode"] != (old or {}).get("routeMode") or (profile["routeMode"] == "full" and profile["providerId"] != (old or {}).get("providerId")):
            snapshot = _edit_route_snapshot(root, config, snapshot, value["routeRules"], profile["routeMode"], profile["providerId"])
        profile["_route_snapshot"] = snapshot
        profile["routeRules"] = _editable_routes(snapshot["routes"], snapshot.get("routing"))
        if profile["routeMode"] == "selective":
            routing = snapshot.get("routing") or {}
            profile["domains"] = (routing.get("vpn_domains", []) if routing.get("mode") == "vpn-list" else
                                  list(dict.fromkeys(d for route in snapshot["routes"] for d in route.get("domains", []))))
    elif snapshot is not None:
        fields = ("providerId", "fallbackProviderId", "routeMode", "domains", "autoSubdomains", "fallback")
        if any(profile.get(field) != old.get(field) for field in fields):
            raise DashboardError("Edit the individual routing rules for this profile")
        profile["_route_snapshot"] = snapshot
        profile["routeRules"] = _editable_routes(snapshot["routes"], snapshot.get("routing"))
    if old:
        profiles[:] = [profile if item.get("id") == profile_id else item for item in profiles]
        if not any(item.get("id") == profile_id for item in profiles):
            profiles.append(profile)
    else:
        profiles.append(profile)
    store["profiles"] = profiles
    store["profiles_initialized"] = True
    _save_store(root, store)
    return state(root)


def delete_profile(root: Path, profile_id: str) -> dict[str, Any]:
    root = Path(root).resolve()
    if not isinstance(profile_id, str) or not _PROVIDER_ID.fullmatch(profile_id):
        raise DashboardError("Profile ID is invalid")
    store = _read_store(root)
    profiles = store["profiles"]
    config = _read_config(root)
    discovered = _find_profile(root, config, store, profile_id)
    if discovered and discovered.get("_preset_name"):
        if state(root)["activeProfileId"] == profile_id:
            raise DashboardError("Choose another profile before removing the active preset.")
        hidden = store.setdefault("hidden_presets", [])
        if discovered["_preset_name"] not in hidden:
            hidden.append(discovered["_preset_name"])
        store["profiles"] = [item for item in profiles if item.get("id") != profile_id]
        _save_store(root, store)
        return state(root)
    visible_profiles = list(profiles)
    if not visible_profiles and not store.get("profiles_initialized", False):
        inferred = _inferred_profile(config, config["providers"])
        if inferred:
            visible_profiles = [inferred]
    exists = any(item.get("id") == profile_id for item in profiles if isinstance(item, dict))
    if not exists:
        if not any(item.get("id") == profile_id for item in visible_profiles):
            raise DashboardError("That profile no longer exists")
    active_id = store.get("active_profile_id")
    visible_ids = {item.get("id") for item in visible_profiles if isinstance(item.get("id"), str)}
    if active_id not in visible_ids:
        active_id = visible_profiles[0].get("id") if visible_profiles else None
    deleting_active = active_id == profile_id
    store["profiles"] = [item for item in profiles if item.get("id") != profile_id]
    store["profiles_initialized"] = True
    remaining_ids = {item.get("id") for item in store["profiles"] if isinstance(item.get("id"), str)}
    if deleting_active or store.get("active_profile_id") not in remaining_ids:
        store["active_profile_id"] = store["profiles"][0]["id"] if store["profiles"] else None
    if deleting_active and store["active_profile_id"]:
        next_profile = next(item for item in store["profiles"] if item["id"] == store["active_profile_id"])
        _apply_profile_config(config, next_profile)
    elif deleting_active:
        config["routes"] = []
        config["routing"] = {"mode": "default"}
    if deleting_active:
        _reconcile_probe_routes(config)
    _publish_config_store(root, config, store)
    return state(root)


def _apply_profile_config(config: dict, profile: dict) -> dict:
    clean = dict(profile) if "_route_snapshot" in profile else _profile_data(profile, config["providers"], profile)
    provider_id = clean["providerId"]
    if clean["routeMode"] != "direct" and provider_id not in config["providers"]:
        raise DashboardError("This profile’s connection is missing")
    if "_route_snapshot" in clean:
        snapshot = clean["_route_snapshot"]
        config["routes"] = copy.deepcopy(snapshot["routes"])
        if snapshot["routing"] is None:
            config.pop("routing", None)
        else:
            config["routing"] = copy.deepcopy(snapshot["routing"])
        if "autodetect" in snapshot:
            if snapshot["autodetect"] is None:
                config.pop("autodetect", None)
            else:
                config["autodetect"] = copy.deepcopy(snapshot["autodetect"])
        return clean
    spec = config["providers"].get(provider_id)
    if isinstance(spec, dict) and clean["routeMode"] != "direct":
        spec.pop("fallback_providers", None)
        spec.pop("fallback_provider", None)
        if clean["fallback"] == "retry":
            spec["fallback_providers"] = [clean["fallbackProviderId"]]
    if clean["routeMode"] == "selective":
        config.pop("routing", None)
        config["routes"] = [{
            "id": clean["id"], "domains": clean["domains"], "provider": provider_id,
            "auto_subdomains": clean["autoSubdomains"],
            "on_unavailable": "block" if clean["fallback"] == "block" else "direct",
        }]
    elif clean["routeMode"] == "full":
        config["routes"] = []
        config["routing"] = {"mode": "safe-list", "default_provider": provider_id, "direct_domains": []}
    else:
        config["routes"] = []
        config["routing"] = {"mode": "default"}
    return clean


def apply_profile(root: Path, profile_id: str) -> dict[str, Any]:
    root = Path(root).resolve()
    if not isinstance(profile_id, str) or not _PROVIDER_ID.fullmatch(profile_id):
        raise DashboardError("Profile ID is invalid")
    config = _read_config(root)
    store = _read_store(root)
    profiles = store["profiles"]
    profile = _find_profile(root, config, store, profile_id)
    if profile is None:
        profile = _inferred_profile(config, config["providers"])
        if profile:
            profile["_route_snapshot"] = _route_snapshot(config)
    if not profile or profile.get("id") != profile_id:
        raise DashboardError("That profile no longer exists")
    if profile.get("_preset_name"):
        name = profile["_preset_name"]
        preset = _load_local_preset(root, name)
        config["routes"] = copy.deepcopy(preset.get("routes", []))
        config["routing"] = copy.deepcopy(preset.get("routing", {"mode": "default"}))
        if isinstance(preset.get("vpn"), dict):
            config.setdefault("vpn", {}).update(preset["vpn"])
        for provider_id, spec in preset.get("providers", {}).items():
            config["providers"].setdefault(provider_id, copy.deepcopy(spec))
        config["preset"] = name
        if profile.get("_route_snapshot"):
            _apply_profile_config(config, profile)
        clean = profile
    else:
        clean = _apply_profile_config(config, profile)
        if clean["id"] != "current-setup":
            config.pop("preset", None)
    store["active_profile_id"] = clean["id"]
    if not any(item.get("id") == clean["id"] for item in profiles if isinstance(item, dict)):
        profiles.append(clean)
    store["profiles"] = profiles
    _reconcile_probe_routes(config)
    _publish_config_store(root, config, store)
    return state(root)


def previous_startup(store: dict, identifier: str) -> dict:
    return store.get("providers", {}).get(identifier, {}).get("startup", {"mode": "external"})


def save_provider(root: Path, value: Any, provider_id: str | None = None, source_path: str | None = None) -> dict[str, Any]:
    root = Path(root).resolve()
    with worker_lock.exclusive(root / "state" / "dashboard-provider-save.lock"):
        return _save_provider(root, value, provider_id, source_path)


def _wireguard_destination(root: Path, spec: dict, identifier: str, source: Path, raw: str, existing: bool) -> Path:
    directory = (root / spec.get("directory", f"providers/{identifier}")).resolve()
    try:
        directory.relative_to(root)
    except ValueError as exc:
        raise DashboardError("Provider folder must be inside the Proxy Router runtime") from exc
    if directory == root:
        raise DashboardError("Choose a separate folder for this provider")
    for path in directory.glob("*.conf"):
        if path.is_file() and path.read_bytes() == raw.encode():
            return path
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "-", source.stem).strip(".-")[:80] or "wireguard"
    if not existing:
        stem = "wireguard"
    destination = directory / f"{stem}.conf"
    suffix = 2
    while destination.exists() or destination.is_symlink():
        destination = directory / f"{stem}-{suffix}.conf"
        suffix += 1
    return destination


def _wireguard_source_files(source_path: str) -> list[Path]:
    source = Path(source_path).expanduser().resolve()
    if source.is_dir():
        files = sorted(p for p in source.iterdir() if p.is_file() and p.suffix.lower() == ".conf" and not p.is_symlink())
        if not files:
            raise DashboardError("That folder has no .conf WireGuard files")
        return files
    if not source.is_file() or source.suffix.lower() != ".conf":
        raise DashboardError("Choose a WireGuard .conf file or a folder of .conf files")
    return [source]


def import_provider_profiles(root: Path, provider_id: str, source_paths: list[str]) -> dict:
    """Import one or many WireGuard .conf files / folders into a provider pool.

    Deduplicates by exact bytes or (PublicKey, Endpoint), keeps existing names on
    collisions, and never touches router.json's active connection.
    """
    import hashlib
    root = Path(root).resolve()
    with worker_lock.exclusive(root / "state" / "dashboard-provider-save.lock"):
        config, store = _read_config(root), _read_store(root)
        spec = config.get("providers", {}).get(provider_id)
        if not isinstance(spec, dict) or not isinstance(spec.get("directory"), str) or isinstance(spec.get("socks5"), dict):
            raise DashboardError("Choose a WireGuard connection to import servers into")
        directory = (root / spec["directory"]).resolve()
        try:
            directory.relative_to(root)
        except ValueError as exc:
            raise DashboardError("Provider folder must be inside the Proxy Router runtime") from exc
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)

        existing_hashes: set[str] = set()
        existing_peers: set[tuple[str, str]] = set()
        for old in directory.glob("*.conf"):
            if not old.is_file():
                continue
            raw = old.read_bytes()
            existing_hashes.add(hashlib.sha256(raw).hexdigest())
            text = raw.decode("utf-8", errors="replace")
            peer = text.split("[Peer]")[-1] if "[Peer]" in text else text
            pk = re.search(r"(?m)^\s*PublicKey\s*=\s*(\S+)", peer)
            ep = re.search(r"(?m)^\s*Endpoint\s*=\s*(\S+)", peer)
            if pk and ep:
                existing_peers.add((pk.group(1), ep.group(1)))

        files_to_import: list[Path] = []
        for item in source_paths:
            files_to_import.extend(_wireguard_source_files(item))

        pending: dict[Path, bytes] = {}
        imported = 0
        skipped = 0
        for src in files_to_import:
            _, raw_text = _wireguard_summary(src)
            raw_bytes = raw_text.encode("utf-8")
            digest = hashlib.sha256(raw_bytes).hexdigest()
            peer = raw_text.split("[Peer]")[-1]
            pk = re.search(r"(?m)^\s*PublicKey\s*=\s*(\S+)", peer)
            ep = re.search(r"(?m)^\s*Endpoint\s*=\s*(\S+)", peer)
            identity = (pk.group(1), ep.group(1)) if pk and ep else None
            if digest in existing_hashes or (identity is not None and identity in existing_peers):
                skipped += 1
                continue
            clean_stem = re.sub(r"\s*\(\d+\)$", "", src.stem)
            stem = re.sub(r"[^A-Za-z0-9_.-]+", "-", clean_stem).strip(".-")[:80] or "wireguard"
            target = directory / f"{stem}.conf"
            suffix = 2
            while target in pending or target.exists() or target.is_symlink():
                target = directory / f"{stem}-{suffix}.conf"
                suffix += 1
            pending[target] = raw_bytes
            existing_hashes.add(digest)
            if identity:
                existing_peers.add(identity)
            imported += 1

        if pending:
            _publish_files(pending)
            resolve_endpoint_countries(root, timeout=2.0)
        return {"imported": imported, "skipped": skipped, "state": state(root)}


def _save_provider(root: Path, value: Any, provider_id: str | None = None, source_path: str | None = None) -> dict[str, Any]:
    root = Path(root).resolve()
    if not isinstance(value, dict):
        raise DashboardError("Connection data is invalid")
    name = _text(value.get("name"), "Connection name", 48, required=True)
    kind = value.get("kind", "custom")
    if not isinstance(kind, str) or kind not in _PROVIDER_KINDS:
        raise DashboardError("Choose WireGuard, Cloudflare WARP, or SOCKS5")
    if kind == "custom":
        kind = "wireguard"
    if provider_id is not None and (not isinstance(provider_id, str) or not _PROVIDER_ID.fullmatch(provider_id)):
        raise DashboardError("Connection ID is invalid")
    config = _read_config(root)
    store = _read_store(root)
    if any(
        provider["id"] != provider_id and provider["name"].casefold() == name.casefold()
        for provider in _provider_rows(root, config, store)
    ):
        raise DashboardError("A connection with that name already exists")
    if provider_id:
        if provider_id not in config["providers"]:
            raise DashboardError("That connection no longer exists")
        identifier = provider_id
    else:
        identifier = "cloudflare" if kind == "warp" and "cloudflare" not in config["providers"] else _new_id(name)
    pending_files: dict[Path, bytes] = {}
    if kind in {"socks5", "warp"}:
        if source_path:
            raise DashboardError("A SOCKS5 connection does not use a WireGuard file")
        host = _text(value.get("host"), "SOCKS5 host", 253, required=True)
        if host.lower() not in {"localhost", "127.0.0.1", "::1"}:
            raise DashboardError("Use a local SOCKS5 host: localhost, 127.0.0.1, or ::1")
        host = "127.0.0.1" if host.lower() == "localhost" else host
        port = value.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise DashboardError("Use a SOCKS5 port from 1 to 65535")
        previous = config["providers"].get(identifier, {})
        if provider_id and not isinstance(previous.get("socks5"), dict):
            raise DashboardError("Add a new connection to change its transport")
        config["providers"][identifier] = {**previous, "socks5": {"host": host, "port": port}}
        try:
            startup = provider_lifecycle.startup_data(value.get("startup", previous_startup(store, identifier)))
        except provider_lifecycle.StartupError as exc:
            raise DashboardError(str(exc)) from exc
        if startup["mode"] == "warp" and host != "127.0.0.1":
            raise DashboardError("Automatic WARP uses 127.0.0.1")
        saved = {"name": name, "kind": kind, "managed": False, "startup": startup}
    elif source_path:
        source = Path(source_path).expanduser().resolve()
        endpoint, raw = _wireguard_summary(source)
        spec = dict(config["providers"].get(identifier, {}))
        converting = isinstance(spec.get("socks5"), dict)
        if converting:
            spec.pop("socks5")
            spec["directory"] = f"providers/{identifier}"
        spec.setdefault("directory", f"providers/{identifier}")
        destination = _wireguard_destination(root, spec, identifier, source, raw, bool(provider_id))
        _validate_config(root, config)
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        harden_private_permissions(destination.parent, 0o700)
        if not destination.exists():
            pending_files[destination] = raw.encode()
        config["providers"][identifier] = spec
        previous = store["providers"].get(identifier, {})
        saved = {**previous, "name": name, "kind": kind, "endpoint": endpoint,
                 "managed": bool(previous.get("managed", False)) if provider_id and not converting else True}
        if converting:
            saved.pop("startup", None)
    else:
        if not provider_id:
            raise DashboardError("Choose a WireGuard configuration file")
        if isinstance(config["providers"][identifier].get("socks5"), dict):
            raise DashboardError("Choose a WireGuard file to replace this proxy connection")
        saved = store["providers"].get(identifier, {})
        saved = dict(saved) if isinstance(saved, dict) else {}
        endpoint = str(saved.get("endpoint") or identifier)
        saved.update({"name": name, "kind": kind})
    store["providers"][identifier] = saved
    _publish_config_store(root, config, store, pending_files)
    return state(root)


def delete_provider(root: Path, provider_id: str) -> dict[str, Any]:
    root = Path(root).resolve()
    if not isinstance(provider_id, str) or not _PROVIDER_ID.fullmatch(provider_id):
        raise DashboardError("Connection ID is invalid")
    config = _read_config(root)
    store = _read_store(root)
    if provider_id not in config["providers"]:
        raise DashboardError("That connection no longer exists")
    profiles = [item for item in store["profiles"] if isinstance(item, dict)]
    if any(item.get("providerId") == provider_id or item.get("fallbackProviderId") == provider_id for item in profiles):
        raise DashboardError("This connection is used by a saved profile. Update or delete that profile first.")
    routes = config.get("routes", [])
    if any(isinstance(route, dict) and route.get("provider") == provider_id for route in routes):
        raise DashboardError("This connection is used by a route. Apply another profile first.")
    routing = config.get("routing", {})
    if isinstance(routing, dict) and routing.get("default_provider") == provider_id:
        raise DashboardError("This connection is the routing default. Apply another profile first.")
    if any(
        isinstance(spec, dict) and (
            spec.get("fallback_provider") == provider_id
            or provider_id in (spec.get("fallback_providers") if isinstance(spec.get("fallback_providers"), list) else [])
        )
        for name, spec in config["providers"].items() if name != provider_id
    ):
        raise DashboardError("Another connection uses this as its fallback")
    saved = store["providers"].pop(provider_id, {})
    spec = config["providers"].pop(provider_id)
    _publish_config_store(root, config, store)
    if isinstance(saved, dict) and saved.get("managed") and isinstance(spec, dict):
        directory = spec.get("directory", f"providers/{provider_id}")
        if isinstance(directory, str):
            target = (root / directory).resolve()
            managed_root = (root / "providers").resolve()
            try:
                target.relative_to(managed_root)
                if target.name == provider_id:
                    shutil.rmtree(target, ignore_errors=True)
            except ValueError:
                pass
    return state(root)


def _world_egress(root: Path, provider_id: str, server: str) -> dict:
    path = root / "state" / "egress" / provider_id / f"{server}.json"
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _world_cooldown(root: Path, provider_id: str, server: str, now: int) -> bool:
    path = root / "state" / "cooldowns" / provider_id / f"{server}.until"
    try:
        return int(path.read_text().strip()) > now
    except (OSError, ValueError):
        return False


def _exit_map_from_rows(root: Path, provider_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate installed exits by country from already-loaded provider rows."""
    now = int(time.time())
    countries: dict[str, dict[str, Any]] = {}
    providers: list[dict[str, Any]] = []
    for row in provider_rows:
        servers = row.get("servers") or []
        if not servers:
            continue
        pin = row.get("preferredCountry")
        by_server = row.get("serverCountries") or {}
        active = row["server"] if row["server"] in servers else None
        unknown = 0
        for server in servers:
            code = by_server.get(server)
            info = geo.country_info(code) if code else None
            if info is None:
                unknown += 1
                continue
            bucket = countries.get(code)
            if bucket is None:
                bucket = countries[code] = {**info, "serverCount": 0, "providers": [], "pinned": False,
                                            "active": False, "healthy": 0, "blocked": 0, "cooled": 0,
                                            "bestLatencyMs": None}
            bucket["serverCount"] += 1
            if row["id"] not in bucket["providers"]:
                bucket["providers"].append(row["id"])
            if pin == code:
                bucket["pinned"] = True
            if active == server:
                bucket["active"] = True
            record = _world_egress(root, row["id"], server)
            blocked_until = record.get("blocked_until")
            blocked = bool(record.get("blocked")) and (blocked_until is None or (isinstance(blocked_until, (int, float)) and blocked_until > now))
            if blocked:
                bucket["blocked"] += 1
            elif _world_cooldown(root, row["id"], server, now):
                bucket["cooled"] += 1
            elif record.get("ok") is True:
                bucket["healthy"] += 1
                latency = record.get("latency_ms")
                if isinstance(latency, (int, float)) and not isinstance(latency, bool):
                    if bucket["bestLatencyMs"] is None or latency < bucket["bestLatencyMs"]:
                        bucket["bestLatencyMs"] = round(float(latency), 1)
        providers.append({
            "id": row["id"],
            "name": row["name"],
            "kind": row["kind"],
            "pinnedCountry": pin,
            "fallback": pin is not None and pin not in by_server.values(),
            "activeServer": active,
            "activeCountry": by_server.get(active) if active else None,
            "serverCount": len(servers),
            "unknownCountries": unknown,
        })
    return {
        "generatedAt": now,
        "countries": sorted(countries.values(), key=lambda item: item["name"]),
        "providers": providers,
    }


def exit_map(root: Path) -> dict[str, Any]:
    """Aggregate installed exits by country for the world-map selector."""
    root = Path(root).resolve()
    config, store = _read_config(root), _read_store(root)
    return _exit_map_from_rows(root, _provider_rows(root, config, store))


def save_country_preference(root: Path, provider_id: str, country: str | None) -> dict:
    """Pin a provider to one country's exits; None/auto clears the pin."""
    with worker_lock.exclusive(Path(root).resolve() / "state" / "dashboard-provider-save.lock"):
        return _save_country_preference(Path(root).resolve(), provider_id, country)


def _save_country_preference(root: Path, provider_id: str, country: str | None) -> dict:
    config, store = _read_config(root), _read_store(root)
    spec = config.get("providers", {}).get(provider_id)
    if not isinstance(spec, dict) or not isinstance(spec.get("directory"), str) or isinstance(spec.get("socks5"), dict):
        raise DashboardError("Choose a WireGuard provider")
    raw = "" if country is None else country
    if not geo.valid_country_pin(raw):
        raise DashboardError("Choose a country from the map or Automatic")
    pin = geo.normalize_pin(raw)
    if pin is not None:
        provider = next((row for row in _provider_rows(root, config, store) if row["id"] == provider_id), None)
        if provider is None or pin not in (provider.get("serverCountries") or {}).values():
            raise DashboardError("No installed server is in that country")
    if pin is None:
        spec.pop("country", None)
    else:
        spec["country"] = pin
    _publish_config_store(root, config, store)
    return state(root)


def save_server_preference(root: Path, provider_id: str, server: str | None) -> dict:
    """Save an inventory-backed choice; never rotate or rewrite active state."""
    with worker_lock.exclusive(Path(root).resolve() / "state" / "dashboard-provider-save.lock"):
        return _save_server_preference(Path(root).resolve(), provider_id, server)


def _save_server_preference(root: Path, provider_id: str, server: str | None) -> dict:
    config, store = _read_config(root), _read_store(root)
    provider = next((row for row in _provider_rows(root, config, store)
                     if row["id"] == provider_id), None)
    if provider is None or not provider["capabilities"]["serverSelection"]:
        raise DashboardError("This connection does not offer server selection")
    if server is not None and server not in provider["servers"]:
        raise DashboardError("That server is no longer installed. Refresh the server list.")
    metadata = store["providers"].setdefault(provider_id, {})
    metadata["preferredServer"] = server
    spec = config["providers"].get(provider_id)
    if server is None or not isinstance(spec, dict):
        _save_store(root, store)
        return state(root)
    detected = (provider.get("serverCountries") or {}).get(server)
    current = spec.get("country")
    if (detected or current is not None) and geo.normalize_pin(current) != (detected or None):
        if detected:
            spec["country"] = detected
        else:
            spec.pop("country", None)
        _publish_config_store(root, config, store)
    else:
        _save_store(root, store)
    return state(root)


def manage_server(root: Path, provider_id: str, server: str, *, restore: bool = False) -> dict:
    root = Path(root).resolve()
    with worker_lock.exclusive(root / "state" / "dashboard-provider-save.lock"):
        config, store = _read_config(root), _read_store(root)
        spec = config["providers"].get(provider_id)
        if not isinstance(spec, dict) or not spec.get("directory") or spec.get("socks5"):
            raise DashboardError("Choose a WireGuard provider")
        if not isinstance(server, str) or not server or Path(server).name != server or server in {".", ".."} or "/" in server or "\\" in server:
            raise DashboardError("Choose a server from this provider")
        directory = (root / spec["directory"]).resolve()
        try:
            directory.relative_to(root)
        except ValueError:
            raise DashboardError("Provider folder is outside the router installation")
        if directory == root:
            raise DashboardError("Provider folder cannot be the router installation")
        source = directory / (".removed/" if restore else "") / f"{server}.conf"
        destination = directory / ("" if restore else ".removed/") / f"{server}.conf"
        if source.is_symlink() or not source.is_file() or destination.exists() or destination.is_symlink():
            raise DashboardError("That server is unavailable; refresh the list")
        if not restore:
            active_file = root / "state" / f"{provider_id}.active"
            if active_file.exists() and active_file.read_text().strip() == server:
                raise DashboardError("Switch to another server before removing the current server")
            if len(list(directory.glob("*.conf"))) <= 1:
                raise DashboardError("Keep at least one server in this provider")
        archive = directory / ".removed"
        if archive.is_symlink():
            raise DashboardError("Server archive must be a local folder")
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        source.rename(destination)
        try:
            metadata = store["providers"].setdefault(provider_id, {})
            if not restore and metadata.get("preferredServer") == server:
                metadata.pop("preferredServer", None)
            pin = geo.normalize_pin(spec.get("country"))
            clear_pin = pin is not None and not any(
                file.is_file() and geo.profile_country(file) == pin for file in directory.glob("*.conf"))
            if clear_pin:
                spec.pop("country", None)
                _publish_config_store(root, config, store)
            else:
                _save_store(root, store)
        except Exception:
            destination.rename(source)
            raise
        return state(root)


def run_cli(root: Path, args) -> int:
    try:
        if args.dashboard_action == "state":
            value = state(root)
        elif args.dashboard_action == "profile-save":
            value = save_profile(
                root, json.loads(args.json), args.id,
            )
        elif args.dashboard_action == "profile-delete":
            value = delete_profile(root, args.id)
        elif args.dashboard_action == "profile-apply":
            value = apply_profile(root, args.id)
        elif args.dashboard_action == "provider-save":
            value = save_provider(
                root, json.loads(args.json), args.id, args.path,
            )
        elif args.dashboard_action in {"server-remove", "server-restore"}:
            value = manage_server(root, args.id, args.server, restore=args.dashboard_action == "server-restore")
        elif args.dashboard_action == "server-preference":
            value = save_server_preference(root, args.id, args.server or None)
        elif args.dashboard_action == "country-preference":
            value = save_country_preference(root, args.id, args.country or None)
        elif args.dashboard_action == "exit-map":
            value = exit_map(root)
        elif args.dashboard_action == "geo-lookup":
            value = resolve_endpoint_countries(root)
        elif args.dashboard_action == "import-profiles":
            value = import_provider_profiles(root, args.id, args.paths)
        elif args.dashboard_action == "provider-delete":
            value = delete_provider(root, args.id)
        else:
            raise DashboardError("unsupported dashboard operation")
    except (DashboardError, json.JSONDecodeError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(value, separators=(",", ":")))
    return 0


def configure_parser(sub) -> None:
    dashboard = sub.add_parser("dashboard", help=argparse.SUPPRESS)
    dashboard_sub = dashboard.add_subparsers(dest="dashboard_action", required=True)
    dashboard_sub.add_parser("state", help=argparse.SUPPRESS)
    for action in ("profile-save", "provider-save"):
        command = dashboard_sub.add_parser(action, help=argparse.SUPPRESS)
        command.add_argument("--json", required=True, help=argparse.SUPPRESS)
        command.add_argument("--id", default=None, help=argparse.SUPPRESS)
        if action == "provider-save":
            command.add_argument("--path", default=None, help=argparse.SUPPRESS)
    for action in ("profile-delete", "profile-apply", "provider-delete"):
        command = dashboard_sub.add_parser(action, help=argparse.SUPPRESS)
        command.add_argument("--id", required=True, help=argparse.SUPPRESS)

    preference = dashboard_sub.add_parser("server-preference", help=argparse.SUPPRESS)
    preference.add_argument("--id", required=True)
    preference.add_argument("--server", default="")

    for action in ("server-remove", "server-restore"):
        command = dashboard_sub.add_parser(action, help=argparse.SUPPRESS)
        command.add_argument("--id", required=True)
        command.add_argument("--server", required=True)

    dashboard_sub.add_parser("exit-map", help=argparse.SUPPRESS)
    country = dashboard_sub.add_parser("country-preference", help=argparse.SUPPRESS)
    country.add_argument("--id", required=True, help=argparse.SUPPRESS)
    country.add_argument("--country", default="", help=argparse.SUPPRESS)
    dashboard_sub.add_parser("geo-lookup", help=argparse.SUPPRESS)
    imp = dashboard_sub.add_parser("import-profiles", help=argparse.SUPPRESS)
    imp.add_argument("--id", required=True, help=argparse.SUPPRESS)
    imp.add_argument("--paths", nargs="+", required=True, help=argparse.SUPPRESS)
