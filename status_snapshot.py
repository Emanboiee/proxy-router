"""Read-only status assembly shared by controller pollers."""

import json
import datetime
import math
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import domain_autodetect


def network_generation(pid_file: Path, config_file: Path) -> dict:
    """Bind a probe to the local engine/config artifacts, without reading secrets."""
    generation = {}
    for name, path in (("engine", pid_file), ("config", config_file)):
        try:
            metadata = path.stat()
            generation[name] = [metadata.st_ino, metadata.st_mtime_ns, metadata.st_size]
        except OSError:
            generation[name] = None
    return generation


def cached_network_diagnostic(path: Path, generation: dict, max_age: float,
                              *, now: float | None = None) -> dict | None:
    """Read-only freshness check; legacy or different-generation checks are stale."""
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            return None
    except (OSError, ValueError, TypeError):
        return None
    age = None
    checked_at = data.get("checked_at")
    try:
        if isinstance(checked_at, bool):
            raise ValueError("boolean timestamp")
        checked = (float(checked_at) if isinstance(checked_at, (int, float)) else
                   datetime.datetime.fromisoformat(str(checked_at)).timestamp())
        elapsed = (time.time() if now is None else now) - checked
        if math.isfinite(elapsed) and elapsed >= 0:
            age = elapsed
    except (TypeError, ValueError, OverflowError):
        pass
    return {**data, "age_seconds": round(age, 1) if age is not None else None,
            "stale": age is None or age > max_age or data.get("generation") != generation}


def build_status_snapshot(namespace: dict, *, fast: bool = False) -> dict:
    router = SimpleNamespace(**namespace)
    # On real macOS full status (unmocked subprocess.run), overlap independent
    # read-only probes (scutil --proxy and launchctl list) with _status_report.
    prefetched_proxy = None
    prefetched_launchctl = None
    real_subproc = getattr(router, "_REAL_SUBPROCESS_RUN", None)
    can_parallel = (
        not fast
        and sys.platform == "darwin"
        and router._effective_uid() != 0
        and real_subproc is not None
        and getattr(router, "subprocess", None) is not None
        and router.subprocess.run is real_subproc
    )
    if can_parallel:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_proxy = pool.submit(router._system_proxy_status_readonly)
            f_launchctl = pool.submit(router._launchctl_list)
            rc, line = router._status_report(fast=False)
            prefetched_proxy = f_proxy.result()
            prefetched_launchctl = f_launchctl
    else:
        rc, line = router._status_report(fast=fast)
    data = {"up": rc == 0, "state": line, "mode": router.current_mode(), "port": router._port,
            "sing_box": router.resolve_sing_box(), "schema_version": router.SCHEMA_VERSION}
    # status_json must stay socket-free: derive listener presence from the
    # state line _status_report already produced, never re-probe the port.
    data["proxy_listener"] = line.startswith("up (proxy") or line.startswith("proxy listener answering")
    # Local settings inspection is read-only and does not perform a network
    # probe. Keep engine liveness separate from proxy readiness so a listener
    # alone cannot make the tray claim that GUI traffic is connected.
    proxy_status, effective = (
        prefetched_proxy if prefetched_proxy is not None else router._system_proxy_status_readonly()
    )
    if prefetched_launchctl is not None:
        prefetched_launchctl.result()
    data["system_proxy"] = {"status": proxy_status, "effective": effective}
    cached = router._cached_network_diagnostic()
    if cached is not None:
        data["network"] = cached
    try:
        if router.PID_FILE.is_file():
            data["pid"] = int(router.PID_FILE.read_text().strip())
    except (ValueError, OSError):
        pass
    data["providers"] = {name: router._provider_status(name, fast=fast) for name in router._providers}
    data["degraded_lanes"] = router._degraded_lanes()
    data["error_policy"] = {name: router.error_policy_for(name) for name in router._providers}
    data["routes"] = [{
        "id": route.get("id"),
        "provider": route.get("provider"),
        "domains": route.get("domains", []),
        "ip_cidr": route.get("ip_cidr", []),
    } for route in router._routes]
    data["autodetect"] = router.autodetect_status()
    data["routing"] = router.routing_state()
    try:
        cfg = json.loads(router.CONFIG_FILE.read_text())
        data["preset"] = cfg.get("preset")
    except (OSError, json.JSONDecodeError):
        data["preset"] = None
    try:
        import route_watcher

        data["watcher"] = route_watcher.status(router.ROOT)
    except Exception:
        data["watcher"] = {"running": False, "enabled": False, "scope": "proxy-observable only"}
    try:
        data["legacy_agents"] = router._legacy_launch_agents()
    except Exception:
        data["legacy_agents"] = []
    # Issue #76: expose the startup-permission state so the tray (and any
    # dashboard) can tell a permission gap apart from a broken engine and
    # offer the one-click repair instead of a generic failure.
    if fast:
        data["elevation"] = {"platform": sys.platform, "skipped": "fast"}
    else:
        helper = None
        if sys.platform == "darwin" and router._effective_uid() != 0:
            try:
                helper = router._helper_status()
            except Exception:
                helper = {"installed": False, "error": "helper status probe crashed"}
        data["elevation"] = {
            "platform": sys.platform,
            "root_engine": router._engine_runs_as_root(),
            "helper_installed": bool(helper and helper.get("installed")),
            "sudo_grant": router._sudoers_installed(),
            # The one-time fix every consumer should point at when any of the
            # flags above shows the grant missing.
            "fix_hint": router._HELPER_FIX,
        }
        if sys.platform == "darwin":
            data["elevation"]["tray_agent"] = router._launchd_agent_state("com.proxy-router.tray")
            data["elevation"]["keepalive_agent"] = router._launchd_agent_state(
                "com.proxy-router.keepalive")
    rotation = {
        "interval_seconds": router.scheduled_interval(),
        "jitter_seconds": int(router._rotation.get("jitter_seconds", router.DEFAULT_ROTATION_SETTINGS["jitter_seconds"]) or 0),
        "policy": router.rotation_policy(),
    }
    if rotation["interval_seconds"] > 0:
        next_times = [n for n in (router.next_rotation_at(name) for name in router._rotation_candidates())
                      if n is not None]
        if next_times:
            rotation["next_at"] = min(next_times)
    data["rotation"] = rotation
    return data


def build_provider_status(namespace: dict, name: str, *, fast: bool = False) -> dict:
    """Machine-readable view of one provider: profiles, active, cooldowns,
    last rotation, and persisted egress records.

    ``fast`` forwards to ``persisted_active`` so a status poll skips the
    generated-config comparison (and its per-profile DNS lookups)."""
    router = SimpleNamespace(**namespace)
    proxy_backed = router.is_proxy_provider(name)
    profiles = [] if proxy_backed else [p.stem for p in router.provider_files(name)]
    # Report the PERSISTED active profile (what the engine is configured with)
    # rather than resolve_active(), which skips a cooled-down active when
    # picking the next candidate. Proxy-backed providers have one synthetic
    # SOCKS lane; stale WireGuard markers/files must not shadow its status.
    if proxy_backed:
        active_stem = router._PROXY_PROFILE_STEM
    else:
        active_profile = router.persisted_active(name, fast=fast)
        active_stem = active_profile.stem if active_profile is not None else None
    entry = {"profiles": profiles, "active": active_stem}
    if proxy_backed:
        try:
            upstream_host, upstream_port = router.proxy_upstream(name)
        except ValueError as exc:
            entry["upstream_error"] = str(exc)
        else:
            entry["upstream"] = f"{upstream_host}:{upstream_port}"
        proxy_record = router.read_egress(name, router.proxy_profile_key(name))
        if proxy_record:
            entry["egress"] = {router._PROXY_PROFILE_STEM: proxy_record}
    fallback = router.fallback_status(name)
    if fallback["configured"] or fallback["active"]:
        entry["fallback"] = fallback
    if not proxy_backed:
        cooldowns = {}
        for stem in profiles:
            path = router.ROOT / "state" / "cooldowns" / name / f"{stem}.until"
            try:
                if path.is_file():
                    cooldowns[stem] = int(path.read_text().strip())
            except (ValueError, OSError):
                pass
        if cooldowns:
            entry["cooldown_until"] = cooldowns
    if not proxy_backed:
        rotation = router.ROOT / "state" / f"{name}.rotation"
        try:
            if rotation.is_file():
                entry["last_rotation"] = json.loads(rotation.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    if not proxy_backed:
        egress = {}
        for stem in profiles:
            record = router.read_egress(name, Path(stem + ".conf"))
            if record:
                egress[stem] = record
        if egress:
            entry["egress"] = egress
    return entry


def legacy_launch_agents(namespace: dict) -> list[str]:
    """Read known older agents that can resurrect a stale engine at login."""
    router = SimpleNamespace(**namespace)
    if router.sys.platform != "darwin":
        return []
    agents_dir = router.Path.home() / "Library" / "LaunchAgents"
    if not agents_dir.is_dir():
        return []
    return [path.name for path in sorted(agents_dir.glob("com.hermes.proxy-router*.plist"))]


_DIRECT_REASONS = {
    "direct-domain": "listed in routing direct domains",
    "bypass": "private or bypass domain",
    "no-rule": "no route matched and no safe-list default available",
}


def _rule_kind(host: str, route: dict, domain: str, *, configured: dict,
               learned: dict, explicit_roots: dict) -> str:
    """Name how a matched domain entered the route, without over-claiming."""
    route_id = route.get("id")
    if domain in learned.get(route_id, ()):
        return "learned"
    if domain in explicit_roots.get(route_id, ()):
        return "explicit cross-origin root"
    if domain in configured.get(route_id, ()):
        return "configured" if host == domain else "configured suffix"
    return "unknown"


def _source_settings(router) -> dict:
    autodetect = getattr(router, "_autodetect", None)
    sources = autodetect.get("sources") if isinstance(autodetect, dict) else None
    return sources if isinstance(sources, dict) else {}


def _stale_learned_notes(router, host: str) -> list[str]:
    """Label learned state that matches ``host`` but is no longer applied."""
    notes = []
    settings_by_source = _source_settings(router)
    now = int(time.time())
    for source, settings in settings_by_source.items():
        if not isinstance(settings, dict):
            continue
        state = router._read_autodetect_state(source)
        raw_domains = state.get("domains")
        if not isinstance(raw_domains, dict):
            continue
        roots = tuple(
            root for root in (
                *(settings.get("roots") or []),
                *(settings.get("extra_roots") or []),
            ) if isinstance(root, str)
        )
        for raw_host, entry in raw_domains.items():
            if not router._response_host_matches(host, raw_host):
                continue
            reasons = []
            try:
                expired = int(entry.get("expires_at", 0)) <= now
            except (AttributeError, TypeError, ValueError):
                expired = True
            if expired:
                reasons.append("expired")
            if roots and not any(domain_autodetect.host_matches_root(raw_host, root)
                                 for root in roots):
                reasons.append("root no longer trusted")
            if state.get("route_id") != settings.get("route_id"):
                reasons.append("route changed")
            if reasons:
                notes.append(f"stale learned state '{raw_host}' ({', '.join(reasons)}; not applied)")
    return notes


def explain_host(namespace: dict, host: str) -> int:
    """#183: the matched rule, serving provider, effective leaf, and any
    direct-fallback caveat for ``host``. Attribution comes from
    model_relay.route_decision, the same function real traffic uses, so the
    diagnostic cannot disagree with the proxy about the winning route."""
    from model_relay import route_decision
    router = SimpleNamespace(**namespace)
    host = str(host or "").strip().lower().rstrip(".")
    if not host:
        print("usage: routes explain <hostname>", file=sys.stderr)
        return 1
    decision = route_decision(namespace, host)
    provider = decision["provider"]
    if provider is None:
        reason = _DIRECT_REASONS.get(decision["reason"], "no route matched")
        print(f"{host}: direct ({reason}; no route matched)")
    else:
        leaf = router._effective_route_provider(provider)
        if decision["route"] is not None:
            configured: dict[str, set] = {}
            for route in router._routes:
                configured.setdefault(route.get("id"), set()).update(route.get("domains") or [])
            learned = {route_id: set(domains) for route_id, domains in
                       (router._autodetected_domains_by_route() or {}).items()}
            explicit_roots: dict[str, set] = {}
            for settings in _source_settings(router).values():
                if isinstance(settings, dict):
                    explicit_roots.setdefault(settings.get("route_id"), set()).update(
                        settings.get("extra_roots") or [])
            route, domain = decision["route"], decision["domain"]
            kind = _rule_kind(host, route, domain, configured=configured,
                              learned=learned, explicit_roots=explicit_roots)
            rule = f"matched {kind} rule '{domain}' in route '{route.get('id')}'"
        else:
            rule = "matched the routing default (no explicit rule)"
        suffix = " (fallback applied)" if leaf != provider else ""
        print(f"{host}: provider '{provider}'; {rule}; leaf {leaf}{suffix}")
        if leaf == "direct":
            print("  note: direct fallback may not reach a locally blocked destination")
    for overlap in decision["overlaps"]:
        route, domain = overlap["route"], overlap["domain"]
        state = "available" if overlap["available"] else "unavailable"
        print(f"  shadowed: rule '{domain}' in route '{route.get('id')}'"
              f" (provider '{overlap['provider']}', {state})")
    for note in _stale_learned_notes(router, host):
        print(f"  {note}")
    return 0
