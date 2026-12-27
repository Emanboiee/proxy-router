import json
import os
import stat
from pathlib import Path

import pytest

import dashboard_profile_manager as manager


TEST_PRIVATE_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
WIREGUARD = f"""[Interface]
PrivateKey = {TEST_PRIVATE_KEY}
Address = 10.20.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.test:51820
"""


def config_at(root, providers=None):
    root.mkdir(parents=True, exist_ok=True)
    (root / "router.json").write_text(json.dumps({
        "port": 2080,
        "providers": providers or {},
        "routes": [],
        "vpn": {"default_mode": "proxy"},
    }))


def add_provider(root, name="primary"):
    source = root.parent / f"{name}.conf"
    source.write_text(WIREGUARD)
    return manager.save_provider(root, {"name": name.title(), "kind": "custom"}, source_path=str(source))


def test_provider_save_keeps_wireguard_secret_out_of_dashboard_state(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    source = tmp_path / "picked.conf"
    source.write_text(WIREGUARD)

    result = manager.save_provider(root, {"name": "Home tunnel", "kind": "custom"}, source_path=str(source))
    provider = result["providers"][0]
    copied = root / "providers" / provider["id"] / "wireguard.conf"
    config_text = (root / "router.json").read_text()
    store_text = (root / "state" / manager.STORE_NAME).read_text()

    assert provider["name"] == "Home tunnel"
    assert provider["kind"] == "wireguard"
    assert provider["server"] == "Unknown"
    assert provider["servers"] == ["wireguard"]
    assert copied.read_text() == WIREGUARD
    assert stat.S_IMODE(copied.stat().st_mode) == 0o600
    assert TEST_PRIVATE_KEY not in config_text
    assert TEST_PRIVATE_KEY not in store_text
    assert TEST_PRIVATE_KEY not in json.dumps(result)


def test_profile_create_and_apply_persists_routes_without_connecting(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    provider_state = add_provider(root)
    primary_id = provider_state["providers"][0]["id"]
    fallback_source = tmp_path / "fallback.conf"
    fallback_source.write_text(WIREGUARD.replace("vpn.example.test", "backup.example.test"))
    provider_state = manager.save_provider(root, {"name": "Backup tunnel", "kind": "wireguard"}, source_path=str(fallback_source))
    fallback_id = next(item["id"] for item in provider_state["providers"] if item["name"] == "Backup tunnel")

    manager.save_profile(root, {
        "name": "Work sites", "description": "A few work sites", "providerId": primary_id,
        "fallbackProviderId": fallback_id, "routeMode": "selective", "fallback": "retry",
        "domains": ["example.com", "api.example.com"], "autoSubdomains": False,
    })
    saved_store = json.loads((root / "state" / manager.STORE_NAME).read_text())
    profile = manager.state(root)["profiles"][0]
    assert saved_store["active_profile_id"] is None
    applied = manager.apply_profile(root, profile["id"])
    config = json.loads((root / "router.json").read_text())
    saved_store = json.loads((root / "state" / manager.STORE_NAME).read_text())

    assert applied["activeProfileId"] == profile["id"]
    assert saved_store["active_profile_id"] == profile["id"]
    assert config["routes"] == [{
        "id": profile["id"], "domains": ["example.com", "api.example.com"],
        "provider": primary_id, "auto_subdomains": False, "on_unavailable": "direct",
    }]
    assert config["providers"][primary_id]["fallback_providers"] == [fallback_id]
    assert not (root / "state" / "manual-off").exists()
    assert not (root / "sing-box.json").exists()


def test_apply_full_and_direct_modes_map_to_engine_config(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    provider = add_provider(root)["providers"][0]
    manager.save_profile(root, {
        "name": "Everything", "providerId": provider["id"], "routeMode": "full",
        "fallback": "block", "domains": [], "autoSubdomains": False,
    })
    profile = manager.state(root)["profiles"][0]
    manager.apply_profile(root, profile["id"])
    config = json.loads((root / "router.json").read_text())
    assert config["routing"] == {"mode": "safe-list", "default_provider": provider["id"], "direct_domains": []}

    manager.save_profile(root, {
        "name": "Direct", "providerId": "", "routeMode": "direct", "fallback": "direct",
        "domains": [], "autoSubdomains": False,
    })
    direct = next(item for item in manager.state(root)["profiles"] if item["name"] == "Direct")
    manager.apply_profile(root, direct["id"])
    config = json.loads((root / "router.json").read_text())
    assert config["routes"] == []
    assert config["routing"]["mode"] == "default"



def test_direct_profile_normalizes_retry_fallback_before_apply(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    add_provider(root, "primary")
    fallback_source = tmp_path / "fallback.conf"
    fallback_source.write_text(WIREGUARD.replace("vpn.example.test", "backup.example.test"))
    fallback_id = manager.save_provider(
        root, {"name": "Backup tunnel", "kind": "wireguard"}, source_path=str(fallback_source)
    )["providers"][0]["id"]

    saved = manager.save_profile(root, {
        "name": "Direct with imported retry", "providerId": "", "routeMode": "direct",
        "fallback": "retry", "fallbackProviderId": fallback_id,
        "domains": [], "autoSubdomains": False,
    })
    profile = saved["profiles"][0]
    manager.apply_profile(root, profile["id"])

    config = json.loads((root / "router.json").read_text())
    assert profile["fallback"] == "direct"
    assert profile["fallbackProviderId"] == ""
    assert "" not in config["providers"]
    assert config["routing"] == {"mode": "default"}

def test_invalid_profile_or_provider_save_preserves_saved_files(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    add_provider(root)
    before_config = (root / "router.json").read_text()
    before_store = (root / "state" / manager.STORE_NAME).read_text()

    with pytest.raises(manager.DashboardError, match="valid domain"):
        manager.save_profile(root, {
            "name": "Bad domain", "providerId": manager.state(root)["providers"][0]["id"],
            "routeMode": "selective", "domains": ["not a domain"],
        })
    bad_source = tmp_path / "invalid.conf"
    bad_source.write_text("[Interface]\nPrivateKey = secret\n")
    with pytest.raises(manager.DashboardError, match="WireGuard config needs"):
        manager.save_provider(root, {"name": "Broken", "kind": "custom"}, source_path=str(bad_source))

    assert (root / "router.json").read_text() == before_config
    assert (root / "state" / manager.STORE_NAME).read_text() == before_store


def test_provider_cannot_be_deleted_while_profile_uses_it(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    provider = add_provider(root)["providers"][0]
    manager.save_profile(root, {
        "name": "Work", "providerId": provider["id"], "routeMode": "selective",
        "fallback": "direct", "domains": ["example.com"],
    })

    with pytest.raises(manager.DashboardError, match="used by a saved profile"):
        manager.delete_provider(root, provider["id"])

    profile = manager.state(root)["profiles"][0]
    manager.delete_profile(root, profile["id"])
    assert manager.delete_provider(root, provider["id"])["providers"] == []
    assert not (root / "providers" / provider["id"]).exists()


def test_deleting_last_profile_keeps_empty_dashboard_instead_of_reimporting_old_config(tmp_path):
    root = tmp_path / "router"
    config_at(root, {"warp": {"directory": "providers/warp"}})
    config = json.loads((root / "router.json").read_text())
    config["routes"] = [{"id": "old", "provider": "warp", "domains": ["old.example"]}]
    (root / "router.json").write_text(json.dumps(config))
    profile = manager.state(root)["profiles"][0]

    result = manager.delete_profile(root, profile["id"])
    config = json.loads((root / "router.json").read_text())

    assert result["profiles"] == []
    assert result["activeProfileId"] is None
    assert config["routes"] == []
    assert config["routing"] == {"mode": "default"}
    assert manager.state(root)["profiles"] == []


def test_deleting_active_profile_applies_remaining_config_without_engine_actions(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    primary = add_provider(root)["providers"][0]
    first = manager.save_profile(root, {
        "name": "First", "providerId": primary["id"], "routeMode": "selective", "domains": ["first.example"],
    })["profiles"][-1]
    second = manager.save_profile(root, {
        "name": "Second", "providerId": primary["id"], "routeMode": "selective", "domains": ["second.example"],
    })["profiles"][-1]
    manager.apply_profile(root, first["id"])

    state = manager.delete_profile(root, first["id"])
    config = json.loads((root / "router.json").read_text())

    assert state["activeProfileId"] == second["id"]
    assert config["routes"][0]["domains"] == ["second.example"]
    assert not (root / "state" / "manual-off").exists()
    assert not (root / "state" / "connected").exists()


def test_profile_and_provider_identifiers_and_modes_are_validated(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    provider = add_provider(root)["providers"][0]

    with pytest.raises(manager.DashboardError, match="valid connection"):
        manager.save_profile(root, {
            "name": "Bad ID", "providerId": "../outside", "routeMode": "selective", "domains": ["example.com"],
        })
    with pytest.raises(manager.DashboardError, match="routing mode"):
        manager.save_profile(root, {"name": "Bad mode", "providerId": provider["id"], "routeMode": [], "domains": ["example.com"]})
    with pytest.raises(manager.DashboardError, match="Connection ID"):
        manager.delete_provider(root, "../router.json")
    with pytest.raises(manager.DashboardError, match="Profile ID"):
        manager.apply_profile(root, "../router.json")


def test_provider_used_as_routing_default_cannot_be_deleted(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    provider = add_provider(root)["providers"][0]
    config = json.loads((root / "router.json").read_text())
    config["routing"] = {"mode": "vpn-list", "default_provider": provider["id"]}
    (root / "router.json").write_text(json.dumps(config))

    with pytest.raises(manager.DashboardError, match="routing default"):
        manager.delete_provider(root, provider["id"])


def test_current_setup_keeps_mixed_routes_and_routing_policy(tmp_path):
    root = tmp_path / "router"
    config_at(root, {"a": {"directory": "providers/a"}, "b": {"directory": "providers/b"}})
    config = json.loads((root / "router.json").read_text())
    config["routes"] = [
        {"id": "first", "domains": ["one.example"], "provider": "a"},
        {"id": "second", "domains": ["two.example"], "provider": "b", "ip_cidr": ["198.51.100.0/24"]},
    ]
    config["routing"] = {"mode": "vpn-list", "vpn_domains": ["one.example", "two.example"]}
    (root / "router.json").write_text(json.dumps(config))
    profile = manager.state(root)["profiles"][0]
    manager.apply_profile(root, profile["id"])
    assert json.loads((root / "router.json").read_text()) == config
    manager.save_profile(root, {**profile, "name": "Preserved setup"}, profile["id"])
    manager.apply_profile(root, profile["id"])
    assert json.loads((root / "router.json").read_text()) == config
    assert "_route_snapshot" not in json.dumps(manager.state(root))


def test_apply_does_not_remove_other_lanes_fallbacks(tmp_path):
    root = tmp_path / "router"
    config_at(root, {
        "a": {"directory": "providers/a"},
        "b": {"directory": "providers/b", "fallback_providers": ["c"]},
        "c": {"directory": "providers/c"},
    })
    profile = manager.save_profile(root, {
        "name": "Only A", "providerId": "a", "routeMode": "selective", "domains": ["one.example"],
    })["profiles"][0]
    manager.apply_profile(root, profile["id"])
    assert json.loads((root / "router.json").read_text())["providers"]["b"]["fallback_providers"] == ["c"]


def test_wireguard_conversion_removes_socks_transport(tmp_path):
    root = tmp_path / "router"
    config_at(root, {"gateway": {"socks5": {"host": "127.0.0.1", "port": 2181}}})
    source = tmp_path / "import.conf"
    source.write_text(WIREGUARD)
    manager.save_provider(root, {"name": "Converted", "kind": "wireguard"}, "gateway", str(source))
    config = json.loads((root / "router.json").read_text())
    assert "socks5" not in config["providers"]["gateway"]
    manager._validate_config(root, config)


def test_invalid_wireguard_key_or_address_is_not_published(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    before = (root / "router.json").read_bytes()
    source = tmp_path / "broken.conf"
    for invalid in (WIREGUARD.replace(TEST_PRIVATE_KEY, "invalid"), WIREGUARD.replace("10.20.0.2/32", "invalid")):
        source.write_text(invalid)
        with pytest.raises(manager.DashboardError, match="invalid key or IP"):
            manager.save_provider(root, {"name": "Broken", "kind": "wireguard"}, source_path=str(source))
        assert (root / "router.json").read_bytes() == before
        assert not (root / "state" / manager.STORE_NAME).exists()


@pytest.mark.parametrize("failure", ["staging", "publish"])
def test_failed_multi_file_save_preserves_config_store_and_key(tmp_path, monkeypatch, failure):
    root = tmp_path / "router"
    config_at(root)
    provider = add_provider(root)["providers"][0]
    key = root / "providers" / provider["id"] / "wireguard.conf"
    paths = (root / "router.json", root / "state" / manager.STORE_NAME, key)
    before = {path: path.read_bytes() for path in paths}
    source = tmp_path / "replacement.conf"
    source.write_text(WIREGUARD.replace("vpn.example.test", "new.example.test"))
    original_replace = manager.os.replace
    def replace(source, destination):
        if failure == "publish" and Path(destination) == root / "state" / manager.STORE_NAME:
            raise OSError("simulated publish failure")
        return original_replace(source, destination)
    if failure == "publish":
        monkeypatch.setattr(manager.os, "replace", replace)
    else:
        monkeypatch.setattr(manager.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("no space")))
    with pytest.raises(OSError):
        manager.save_provider(root, {"name": "Updated", "kind": "wireguard"}, provider["id"], str(source))
    assert {path: path.read_bytes() for path in paths} == before


def test_server_inventory_discovers_all_files_and_keeps_preference_separate(tmp_path):
    config_at(tmp_path, {"proton": {"directory": "providers/proton"},
                         "warp": {"socks5": {"server": "127.0.0.1", "port": 2181}}})
    directory = tmp_path / "providers/proton"
    directory.mkdir(parents=True)
    for index in range(23):
        (directory / f"server-{index:02}.conf").write_text(WIREGUARD)
    (tmp_path / "state").mkdir()
    active = tmp_path / "state/proton.active"
    active.write_text("server-00")
    provider = next(p for p in manager.state(tmp_path)["providers"] if p["id"] == "proton")
    assert len(provider["servers"]) == 23
    assert provider["server"] == "server-00"
    assert provider["preferredServer"] is None
    result = manager.save_server_preference(tmp_path, "proton", "server-22")
    provider = next(p for p in result["providers"] if p["id"] == "proton")
    assert provider["preferredServer"] == "server-22"
    assert active.read_text() == "server-00"
    warp = next(p for p in result["providers"] if p["id"] == "warp")
    assert warp["servers"] == []
    assert not warp["capabilities"]["serverSelection"]
    assert TEST_PRIVATE_KEY not in json.dumps(result)
    manager.save_server_preference(tmp_path, "proton", None)
    assert next(p for p in manager.state(tmp_path)["providers"] if p["id"] == "proton")["preferredServer"] is None


def test_preference_rejects_unknown_removed_and_proxy_servers_without_writing(tmp_path):
    config_at(tmp_path, {"proton": {"directory": "providers/proton"},
                         "warp": {"socks5": {"server": "127.0.0.1", "port": 2181}}})
    for provider, server in [("proton", "../private"), ("warp", "Automatic"), ("missing", "anything")]:
        with pytest.raises(manager.DashboardError):
            manager.save_server_preference(tmp_path, provider, server)
    assert not (tmp_path / "state" / manager.STORE_NAME).exists()


def test_socks_provider_round_trip_and_invalid_endpoint_rollback(tmp_path):
    config_at(tmp_path)
    state = manager.save_provider(tmp_path, {"name": "WARP", "kind": "warp",
                                            "host": "127.0.0.1", "port": 2181})
    provider = state["providers"][0]
    assert provider["id"] == "cloudflare"
    assert provider["kind"] == "warp"
    assert provider["connection"] == {"kind": "socks5", "host": "127.0.0.1", "port": 2181}
    assert provider["servers"] == []
    before = (tmp_path / "router.json").read_bytes()
    for host, port in [("https://localhost", 2181), ("127.0.0.1", 2080),
                       ("localhost", True), ("localhost", 65536)]:
        with pytest.raises(manager.DashboardError):
            manager.save_provider(tmp_path, {"name": "WARP", "kind": "warp",
                                            "host": host, "port": port}, provider["id"])
        assert (tmp_path / "router.json").read_bytes() == before
    state = manager.save_provider(tmp_path, {"name": "WARP", "kind": "warp",
                                            "host": "::1", "port": 40000}, provider["id"])
    assert state["providers"][0]["connection"]["host"] == "::1"


def test_command_startup_is_local_metadata_and_saving_never_runs_it(tmp_path, monkeypatch):
    config_at(tmp_path)
    import provider_lifecycle
    monkeypatch.setattr(provider_lifecycle, "ensure", lambda *a, **k: pytest.fail("saving ran startup"))
    startup = {"mode": "command", "command": "my-proxy --listen 127.0.0.1:9000"}
    state = manager.save_provider(tmp_path, {"name": "My proxy", "kind": "socks5",
                                           "host": "127.0.0.1", "port": 9000, "startup": startup})
    assert state["providers"][0]["startup"] == startup
    config = json.loads((tmp_path / "router.json").read_text())
    assert all("startup" not in spec for spec in config["providers"].values())
    before = (tmp_path / "state" / manager.STORE_NAME).read_bytes()
    with pytest.raises(manager.DashboardError):
        manager.save_provider(tmp_path, {"name": "Bad", "kind": "socks5",
                                        "host": "127.0.0.1", "port": 9001,
                                        "startup": {"mode": "command", "command": "sudo bad"}})
    assert (tmp_path / "state" / manager.STORE_NAME).read_bytes() == before


def test_add_server_preserves_pool_directory_preference_and_active_connection(tmp_path):
    root = tmp_path / "router"
    directory = root / "connections/proton"
    directory.mkdir(parents=True)
    config_at(root, {"proton": {"directory": "connections/proton", "cooldown_seconds": 60}})
    original = directory / "sg.conf"
    original.write_text(WIREGUARD)
    (root / "state").mkdir()
    (root / "state/proton.active").write_text("sg")
    manager._save_store(root, {"providers": {"proton": {"name": "Proton", "kind": "custom",
        "preferredServer": "sg", "managed": False}}, "profiles": [], "active_profile_id": None})
    source = tmp_path / "jp.conf"
    second = WIREGUARD.replace("vpn.example.test", "jp.example.test")
    source.write_text(second)
    result = manager.save_provider(root, {"name": "Proton", "kind": "wireguard"}, "proton", str(source))
    assert len(result["providers"]) == 1
    provider = result["providers"][0]
    assert provider["servers"] == ["jp", "sg"]
    assert provider["server"] == "sg"
    assert provider["preferredServer"] == "sg"
    assert provider["managed"] is False
    assert provider["kind"] == "wireguard"
    assert original.read_text() == WIREGUARD
    assert (directory / "jp.conf").read_text() == second
    assert stat.S_IMODE((directory / "jp.conf").stat().st_mode) == 0o600
    assert json.loads((root / "router.json").read_text())["providers"]["proton"] == {
        "directory": "connections/proton", "cooldown_seconds": 60}
    assert TEST_PRIVATE_KEY not in json.dumps(result)
    # Re-importing the same file adds no duplicate server.
    repeated = manager.save_provider(root, {"name": "Proton", "kind": "wireguard"}, "proton", str(source))
    assert repeated["providers"][0]["servers"] == ["jp", "sg"]


def test_same_filename_adds_server_without_overwriting_and_invalid_import_preserves_pool(tmp_path):
    root = tmp_path / "router"
    config_at(root)
    result = add_provider(root)
    provider_id = result["providers"][0]["id"]
    directory = root / "providers" / provider_id
    source = tmp_path / "wireguard.conf"
    source.write_text(WIREGUARD.replace("vpn.example.test", "second.example.test"))
    manager.save_provider(root, {"name": "Primary", "kind": "wireguard"}, provider_id, str(source))
    assert (directory / "wireguard.conf").read_text() == WIREGUARD
    assert (directory / "wireguard-2.conf").read_text() == source.read_text()
    before = {path.name: path.read_bytes() for path in directory.glob("*.conf")}
    config_before = (root / "router.json").read_bytes()
    source.write_text("invalid")
    with pytest.raises(manager.DashboardError):
        manager.save_provider(root, {"name": "Primary", "kind": "wireguard"}, provider_id, str(source))
    assert {path.name: path.read_bytes() for path in directory.glob("*.conf")} == before
    assert (root / "router.json").read_bytes() == config_before


def test_server_pool_remove_restore_and_safety(tmp_path):
    root = tmp_path / "router"
    config_at(root, {"proton": {"directory": "providers/proton"}})
    pool = root / "providers/proton"
    pool.mkdir(parents=True)
    for name in ("a", "b", "c"):
        (pool / f"{name}.conf").write_text(WIREGUARD)
    (root / "state").mkdir()
    (root / "state/proton.active").write_text("a")
    manager.save_server_preference(root, "proton", "b")
    removed = manager.manage_server(root, "proton", "b")["providers"][0]
    assert removed["servers"] == ["a", "c"]
    assert removed["removedServers"] == ["b"]
    assert removed["preferredServer"] is None
    assert (pool / ".removed/b.conf").read_text() == WIREGUARD
    assert TEST_PRIVATE_KEY not in json.dumps(removed)
    with pytest.raises(manager.DashboardError, match="current"):
        manager.manage_server(root, "proton", "a")
    with pytest.raises(manager.DashboardError):
        manager.manage_server(root, "proton", "../escape")
    external = tmp_path / "external.conf"
    external.write_text(WIREGUARD)
    (pool / "link.conf").symlink_to(external)
    with pytest.raises(manager.DashboardError):
        manager.manage_server(root, "proton", "link")
    (pool / "link.conf").unlink()
    manager.manage_server(root, "proton", "c")
    (root / "state/proton.active").unlink()
    with pytest.raises(manager.DashboardError, match="at least one"):
        manager.manage_server(root, "proton", "a")
    restored = manager.manage_server(root, "proton", "b", restore=True)["providers"][0]
    assert restored["servers"] == ["a", "b"]


def test_server_remove_rolls_back_on_store_failure(tmp_path, monkeypatch):
    root = tmp_path / "router"
    config_at(root, {"proton": {"directory": "providers/proton"}})
    pool = root / "providers/proton"
    pool.mkdir(parents=True)
    for name in ("a", "b"):
        (pool / f"{name}.conf").write_text(WIREGUARD)
    def fail(*args):
        raise OSError("disk failure")
    monkeypatch.setattr(manager, "_save_store", fail)
    with pytest.raises(OSError):
        manager.manage_server(root, "proton", "b")
    assert (pool / "b.conf").read_text() == WIREGUARD
    assert not (pool / ".removed/b.conf").exists()


@pytest.mark.parametrize("mode", ["selective", "full", "direct"])
def test_saved_profile_switch_drops_obsolete_probe_pin(tmp_path, mode):
    config_at(tmp_path, {"primary": {
        "directory": "providers/primary", "probe_route_id": "old",
    }})
    config = json.loads((tmp_path / "router.json").read_text())
    config["routes"] = [{"id": "old", "provider": "primary", "domains": ["old.example"]}]
    (tmp_path / "router.json").write_text(json.dumps(config))
    profile = manager.save_profile(tmp_path, {
        "name": "Next", "providerId": "primary", "routeMode": mode,
        "domains": ["next.example"] if mode == "selective" else [],
    })["profiles"][-1]

    result = manager.apply_profile(tmp_path, profile["id"])

    applied = json.loads((tmp_path / "router.json").read_text())
    assert result["activeProfileId"] == profile["id"]
    assert applied["providers"]["primary"] == {"directory": "providers/primary"}


def test_snapshot_route_edit_reconciles_pin_without_changing_live_config(tmp_path):
    config_at(tmp_path, {"primary": {
        "directory": "providers/primary", "probe_route_id": "old",
    }})
    config = json.loads((tmp_path / "router.json").read_text())
    config["routes"] = [{"id": "old", "provider": "primary", "domains": ["old.example"]}]
    path = tmp_path / "router.json"
    path.write_text(json.dumps(config))
    original = path.read_bytes()
    profile = manager.state(tmp_path)["profiles"][0]

    manager.save_profile(tmp_path, {**profile, "routeRules": [{
        "id": "new", "providerId": "primary", "domains": ["new.example"],
    }]}, profile["id"])
    assert path.read_bytes() == original
    manager.apply_profile(tmp_path, profile["id"])

    applied = json.loads(path.read_text())
    assert applied["routes"][0]["id"] == "new"
    assert "probe_route_id" not in applied["providers"]["primary"]


def test_deleting_last_profile_reconciles_probe_pin(tmp_path):
    config_at(tmp_path, {"primary": {
        "directory": "providers/primary", "probe_route_id": "old",
    }})
    config = json.loads((tmp_path / "router.json").read_text())
    config["routes"] = [{"id": "old", "provider": "primary", "domains": ["old.example"]}]
    (tmp_path / "router.json").write_text(json.dumps(config))
    profile = manager.state(tmp_path)["profiles"][0]

    manager.delete_profile(tmp_path, profile["id"])

    applied = json.loads((tmp_path / "router.json").read_text())
    assert applied["routes"] == []
    assert "probe_route_id" not in applied["providers"]["primary"]


def test_reconcile_self_heals_blank_and_non_str_pins():
    """Council: blank/non-str pins are invalid and must be removed, matching
    the docstring's self-heal promise, so a migrated config can't wedge a switch."""
    config = {"routes": [], "providers": {
        "blank": {"probe_route_id": "   "},
        "non_str": {"probe_route_id": 123},
        "missing": {},
    }}
    manager._reconcile_probe_routes(config)
    assert "probe_route_id" not in config["providers"]["blank"]
    assert "probe_route_id" not in config["providers"]["non_str"]
    assert "probe_route_id" not in config["providers"]["missing"]


def test_reconcile_preserves_a_valid_pin():
    """Council: a pin that matches exactly one same-provider route with domains
    must be preserved, not dropped by reconciliation."""
    config = {"routes": [{"id": "keep", "provider": "primary", "domains": ["x.example"]}],
              "providers": {"primary": {"probe_route_id": "keep"}}}
    before = json.dumps(config, sort_keys=True)
    manager._reconcile_probe_routes(config)
    assert config["providers"]["primary"]["probe_route_id"] == "keep"
    assert json.dumps(config, sort_keys=True) == before


def test_reconcile_tolerates_non_dict_provider_spec():
    """Council (correctness + security): a malformed non-dict provider entry
    must not raise AttributeError in reconciliation; validation handles it."""
    config = {"routes": [], "providers": {"broken": "not-a-dict"}}
    manager._reconcile_probe_routes(config)  # must not raise
    assert config["providers"]["broken"] == "not-a-dict"


def _country_pool(root, config, files):
    config_at(root, config)
    directory = root / "providers" / "proton"
    directory.mkdir(parents=True)
    for name, header in files.items():
        (directory / f"{name}.conf").write_text(WIREGUARD + (f"# country: {header}\n" if header else ""))


def test_country_pin_saves_clears_and_validates_installed_exits(tmp_path):
    _country_pool(tmp_path, {"proton": {"directory": "providers/proton"},
                             "warp": {"socks5": {"host": "127.0.0.1", "port": 2181}}},
                  {"15-US-1": "", "22-DE-2": "", "wg-no-free-7": ""})
    result = manager.save_country_preference(tmp_path, "proton", "us")
    assert json.loads((tmp_path / "router.json").read_text())["providers"]["proton"]["country"] == "US"
    provider = next(p for p in result["providers"] if p["id"] == "proton")
    assert provider["preferredCountry"] == "US"
    assert provider["serverCountries"] == {"15-US-1": "US", "22-DE-2": "DE"}
    assert provider["capabilities"]["countrySelection"] is True

    for bad in ("FR", "ZZ", "USA"):
        with pytest.raises(manager.DashboardError):
            manager.save_country_preference(tmp_path, "proton", bad)
    with pytest.raises(manager.DashboardError):
        manager.save_country_preference(tmp_path, "warp", "US")
    assert json.loads((tmp_path / "router.json").read_text())["providers"]["proton"]["country"] == "US"

    cleared = manager.save_country_preference(tmp_path, "proton", None)
    provider = next(p for p in cleared["providers"] if p["id"] == "proton")
    assert provider["preferredCountry"] is None
    assert "country" not in json.loads((tmp_path / "router.json").read_text())["providers"]["proton"]
    manager.save_country_preference(tmp_path, "proton", "DE")
    manager.save_country_preference(tmp_path, "proton", "auto")
    assert "country" not in json.loads((tmp_path / "router.json").read_text())["providers"]["proton"]


def test_server_preference_updates_and_clears_country_pin(tmp_path):
    _country_pool(tmp_path, {"proton": {"directory": "providers/proton"}},
                  {"15-US-1": "", "22-DE-2": "", "wg-no-free-7": ""})
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "state" / "proton.active").write_text("15-US-1")

    result = manager.save_server_preference(tmp_path, "proton", "22-DE-2")
    assert json.loads((tmp_path / "router.json").read_text())["providers"]["proton"]["country"] == "DE"
    assert (tmp_path / "state" / "proton.active").read_text() == "15-US-1"
    assert next(p for p in result["providers"] if p["id"] == "proton")["preferredCountry"] == "DE"

    manager.save_server_preference(tmp_path, "proton", "wg-no-free-7")
    assert "country" not in json.loads((tmp_path / "router.json").read_text())["providers"]["proton"]


def test_manage_server_clears_stale_country_pin_only_when_last_exit_leaves(tmp_path):
    _country_pool(tmp_path, {"proton": {"directory": "providers/proton"}},
                  {"15-US-1": "", "22-DE-2": "", "30-FR-3": ""})
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "state" / "proton.active").write_text("22-DE-2")
    manager.save_country_preference(tmp_path, "proton", "US")

    manager.manage_server(tmp_path, "proton", "30-FR-3")
    assert json.loads((tmp_path / "router.json").read_text())["providers"]["proton"]["country"] == "US"
    manager.manage_server(tmp_path, "proton", "15-US-1")
    assert "country" not in json.loads((tmp_path / "router.json").read_text())["providers"]["proton"]
    restored = manager.manage_server(tmp_path, "proton", "15-US-1", restore=True)
    assert next(p for p in restored["providers"] if p["id"] == "proton")["preferredCountry"] is None


def test_exit_map_aggregates_countries_health_and_fallbacks(tmp_path):
    import time
    _country_pool(tmp_path, {"proton": {"directory": "providers/proton"},
                             "backup": {"directory": "providers/backup"}},
                  {"15-US-1": "", "15-US-2": "", "15-US-3": "", "15-US-4": "", "22-DE-1": ""})
    (tmp_path / "providers" / "backup").mkdir(parents=True)
    (tmp_path / "providers" / "backup" / "40-US-9.conf").write_text(WIREGUARD)
    config = json.loads((tmp_path / "router.json").read_text())
    config["providers"]["proton"]["country"] = "FR"
    (tmp_path / "router.json").write_text(json.dumps(config))
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "state" / "proton.active").write_text("15-US-2")
    egress = tmp_path / "state" / "egress" / "proton"
    egress.mkdir(parents=True)
    now = int(time.time())
    (egress / "15-US-1.json").write_text(json.dumps({"ok": True, "latency_ms": 42.25}))
    (egress / "15-US-2.json").write_text(json.dumps({"ok": True, "latency_ms": 88}))
    (egress / "15-US-3.json").write_text(json.dumps({"ok": False, "blocked": True, "blocked_until": now + 600}))
    (egress / "15-US-4.json").write_text(json.dumps({"ok": True, "latency_ms": 30}))
    cooldowns = tmp_path / "state" / "cooldowns" / "proton"
    cooldowns.mkdir(parents=True)
    (cooldowns / "15-US-4.until").write_text(str(now + 60))

    result = manager.exit_map(tmp_path)
    by_code = {item["code"]: item for item in result["countries"]}
    assert set(by_code) == {"US", "DE"}
    us = by_code["US"]
    assert us["name"] == "United States"
    assert us["serverCount"] == 5
    assert us["providers"] == ["backup", "proton"]
    assert us["pinned"] is False and us["active"] is True
    assert us["healthy"] == 2
    assert us["blocked"] == 1
    assert us["cooled"] == 1
    assert us["bestLatencyMs"] == 42.2
    de = by_code["DE"]
    assert de["serverCount"] == 1 and de["healthy"] == 0 and de["bestLatencyMs"] is None

    providers = {item["id"]: item for item in result["providers"]}
    assert providers["proton"]["pinnedCountry"] == "FR"
    assert providers["proton"]["fallback"] is True
    assert providers["proton"]["activeServer"] == "15-US-2"
    assert providers["proton"]["activeCountry"] == "US"
    assert providers["backup"]["fallback"] is False


def test_dashboard_cli_parses_exit_map_and_country_preference():
    import argparse
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    manager.configure_parser(sub)
    args = parser.parse_args(["dashboard", "exit-map"])
    assert args.dashboard_action == "exit-map"
    args = parser.parse_args(["dashboard", "country-preference", "--id", "proton", "--country", "US"])
    assert args.dashboard_action == "country-preference"
    assert args.id == "proton" and args.country == "US"
    args = parser.parse_args(["dashboard", "country-preference", "--id", "proton"])
    assert args.country == ""


def test_import_provider_profiles_dedupes_by_peer_and_accepts_folders(tmp_path):
    _country_pool(tmp_path, {"proton": {"directory": "providers/proton"}}, {"15-US-1": ""})
    incoming = tmp_path / "incoming"
    incoming.mkdir()
    (incoming / "wg-NO-FREE-7.conf").write_text(WIREGUARD.replace("vpn.example.test", "95.173.205.166") + "# NO-FREE#7\n")
    (incoming / "wg-NO-FREE-7 (1).conf").write_text(WIREGUARD.replace("vpn.example.test", "95.173.205.166") + "# NO-FREE#7\n")
    (incoming / "wg-CH-FREE-4.conf").write_text(WIREGUARD.replace("vpn.example.test", "138.199.6.179") + "# CH-FREE#4\n")
    result = manager.import_provider_profiles(tmp_path, "proton", [str(incoming)])
    assert result["imported"] == 2
    assert result["skipped"] == 1
    provider = next(p for p in result["state"]["providers"] if p["id"] == "proton")
    assert provider["serverCountries"]["15-US-1"] == "US"
    assert provider["serverCountries"]["wg-NO-FREE-7"] == "NO"
    assert provider["serverCountries"]["wg-CH-FREE-4"] == "CH"
    assert sorted(provider["servers"]) == ["15-US-1", "wg-CH-FREE-4", "wg-NO-FREE-7"]
    # importing the same folder again is a no-op
    again = manager.import_provider_profiles(tmp_path, "proton", [str(incoming)])
    assert again["imported"] == 0 and again["skipped"] == 3


def test_resolve_endpoint_countries_caches_peer_labels_without_network(tmp_path):
    _country_pool(tmp_path, {"proton": {"directory": "providers/proton"}}, {"15-US-1": ""})
    directory = tmp_path / "providers" / "proton"
    (directory / "opaque.conf").write_text("[Interface]\nPrivateKey = x\n[Peer]\n# JP-FREE#18\nEndpoint = 149.88.103.48:51820\n")
    summary = manager.resolve_endpoint_countries(tmp_path, timeout=0.1)
    assert summary["resolved"] == 0
    cache = json.loads((tmp_path / "state" / "endpoint-countries.json").read_text())
    assert cache["endpoints"]["149.88.103.48"] == "JP"
    state = manager.state(tmp_path)
    provider = next(p for p in state["providers"] if p["id"] == "proton")
    assert provider["serverCountries"]["opaque"] == "JP"
