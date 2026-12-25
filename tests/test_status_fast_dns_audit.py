"""Audit regression: ``status --fast`` must not block on per-profile DNS.

``status_snapshot.build_provider_status`` -> ``persisted_active`` ->
``configured_profile`` -> ``parse_wireguard`` -> ``resolve_host`` waits up to
5s per profile for a resolver. A 15s tray poll must never pay that: the fast
path uses the persisted active marker instead of comparing generated config.
"""
import json

from tests.test_router_regressions import load_router


def _profile(tmp_path, name="warp", stem="a"):
    directory = tmp_path / "providers" / name
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{stem}.conf"
    path.write_text(
        "[Interface]\n"
        "PrivateKey = private\n"
        "Address = 10.2.0.2/32\n"
        "\n"
        "[Peer]\n"
        "PublicKey = public\n"
        "Endpoint = warp.example.com:51820\n"
        "AllowedIPs = 0.0.0.0/0\n"
    )
    return path


def _dns_spy(router, monkeypatch, resolved="192.0.2.10"):
    calls = []

    def fake_resolve(host):
        calls.append(host)
        return resolved

    monkeypatch.setattr(router, "resolve_host", fake_resolve)
    return calls


def _stub_snapshot(router, monkeypatch):
    monkeypatch.setattr(router, "_status_report",
                        lambda *, fast=False: (0, "up (proxy 127.0.0.1:2080)"))
    monkeypatch.setattr(router, "current_mode", lambda: "proxy")
    monkeypatch.setattr(router, "resolve_sing_box", lambda: "/usr/bin/sing-box")
    monkeypatch.setattr(router, "_system_proxy_status_readonly",
                        lambda: ("ok", {}))
    monkeypatch.setattr(router, "_cached_network_diagnostic", lambda **kw: None)
    monkeypatch.setattr(router, "_degraded_lanes", lambda: [])
    monkeypatch.setattr(router, "autodetect_status", lambda: {})
    monkeypatch.setattr(router, "routing_state", lambda: {})
    monkeypatch.setattr(router, "_legacy_launch_agents", lambda: [])
    monkeypatch.setattr(router, "scheduled_interval", lambda: 0)
    monkeypatch.setattr(router, "engine_alive", lambda *a, **k: True)


def test_fast_status_snapshot_skips_profile_dns(tmp_path, monkeypatch):
    router = load_router(tmp_path)
    profile = _profile(tmp_path)
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "warp.active").write_text(profile.stem)
    router._providers = {"warp": {}}
    router._routes = []
    router._port = 2080
    _stub_snapshot(router, monkeypatch)
    calls = _dns_spy(router, monkeypatch)

    data = router.status_json(fast=True)

    assert data["providers"]["warp"]["active"] == profile.stem
    assert calls == [], "status --fast resolved a profile endpoint"


def test_full_status_still_resolves_profile_endpoint(tmp_path, monkeypatch):
    router = load_router(tmp_path)
    profile = _profile(tmp_path)
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "warp.active").write_text(profile.stem)
    router._providers = {"warp": {}}
    router.SING_BOX_CONFIG.write_text(json.dumps({
        "endpoints": [{
            "type": "wireguard",
            "tag": "warp",
            "address": ["10.2.0.2/32"],
            "private_key": "private",
            "peers": [{
                "address": "192.0.2.10",
                "port": 51820,
                "public_key": "public",
                "allowed_ips": ["0.0.0.0/0"],
            }],
        }],
    }))
    monkeypatch.setattr(router, "engine_alive", lambda *a, **k: True)
    calls = _dns_spy(router, monkeypatch)

    assert router.persisted_active("warp") == profile
    assert calls == ["warp.example.com"], "full status must still match live config"
