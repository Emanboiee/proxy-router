from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = """[Interface]
Address = 10.0.0.2/32
PrivateKey = secret

[Peer]
Endpoint = 192.0.2.55:51820
PublicKey = public
AllowedIPs = 0.0.0.0/0
"""


def load_router(tmp_path):
    sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("proxy_router_country_test", ROOT / "router.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    module.ROOT = tmp_path
    module.CONFIG_FILE = tmp_path / "router.json"
    module.SING_BOX_CONFIG = tmp_path / "sing-box.json"
    module.LAST_GOOD_FILE = tmp_path / "sing-box.json.last-good"
    module.PID_FILE = tmp_path / "sing-box.pid"
    module.LOG_FILE = tmp_path / "sing-box.log"
    module.LOCK_FILE = tmp_path / "state" / "engine.lock"
    module.MODE_FILE = tmp_path / "state" / "mode"
    module.MANUAL_OFF_FILE = tmp_path / "state" / "manual-off"
    module.SYSTEM_PROXY_STATE_FILE = tmp_path / "state" / "system-proxy.json"
    module.NETWORK_DIAGNOSTIC_FILE = tmp_path / "state" / "network-diagnostic.json"
    return module


def _write_config(router, providers):
    router.CONFIG_FILE.write_text(json.dumps({
        "port": 2080, "providers": providers, "routes": [],
        "vpn": {"default_mode": "proxy"},
    }))


def _provider_dir(tmp_path):
    directory = tmp_path / "providers" / "proton"
    directory.mkdir(parents=True)
    files = {
        "15-US-FREE-36": directory / "15-US-FREE-36.conf",
        "22-DE-FREE-1": directory / "22-DE-FREE-1.conf",
        "wg-no-free-7": directory / "wg-no-free-7.conf",
    }
    for path in files.values():
        path.write_text(PROFILE)
    return files


def test_load_config_validates_country_pin(tmp_path, capsys):
    router = load_router(tmp_path)
    _provider_dir(tmp_path)
    _write_config(router, {"proton": {"directory": "providers/proton", "country": "USA"}})
    assert router.load_config() == 1
    assert "country must be 'auto' or a two-letter ISO code" in capsys.readouterr().err

    for value in ("US", "auto", "", "de"):
        _write_config(router, {"proton": {"directory": "providers/proton", "country": value}})
        assert router.load_config() == 0


def test_provider_files_filters_to_country_pin_and_falls_back(tmp_path, monkeypatch):
    router = load_router(tmp_path)
    files = _provider_dir(tmp_path)
    monkeypatch.setattr(router, "load_config", lambda: 0)
    router._providers = {"proton": {"directory": "providers/proton", "country": "US"}}
    assert router.provider_files("proton") == [files["15-US-FREE-36"]]
    router._providers["proton"]["country"] = "de"
    assert router.provider_files("proton") == [files["22-DE-FREE-1"]]
    router._providers["proton"]["country"] = "FR"
    assert router.provider_files("proton") == sorted(files.values())
    router._providers["proton"]["country"] = "auto"
    assert router.provider_files("proton") == sorted(files.values())


def test_rotate_only_chooses_profiles_inside_country_pin(tmp_path, monkeypatch):
    router = load_router(tmp_path)
    files = _provider_dir(tmp_path)
    router._providers = {"proton": {"directory": "providers/proton", "country": "DE", "cooldown_seconds": 60}}
    monkeypatch.setattr(router, "persisted_active", lambda name: None)
    monkeypatch.setattr(router, "resolve_active", lambda name: files["15-US-FREE-36"])
    monkeypatch.setattr(router, "is_cooled_down", lambda name, profile: False)
    monkeypatch.setattr(router, "mark_cooldown", lambda *args: None)
    monkeypatch.setattr(router, "egress_is_blocked", lambda name, profile: False)
    monkeypatch.setattr(router, "active_fallback", lambda name: None)
    monkeypatch.setattr(router, "is_proxy_provider", lambda name: False)
    monkeypatch.setattr(router, "_profile_error", lambda profile: None)
    selected = []
    monkeypatch.setattr(router, "engine_reload", lambda mapping: selected.append(mapping) or 0)
    monkeypatch.setattr(router, "set_active", lambda name, profile: None)
    monkeypatch.setattr(router, "record_rotation", lambda *args: None)

    assert router.rotate("proton", probe=False) == 0
    assert selected == [{"proton": files["22-DE-FREE-1"]}]
    assert router.rotate("proton", to="15-US-FREE-36", probe=False) == 1
    assert len(selected) == 1
