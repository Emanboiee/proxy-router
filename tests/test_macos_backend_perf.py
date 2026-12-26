"""Regression tests for macOS & cross-platform backend latency optimizations."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import dashboard_profile_manager as dpm
import network_control as nc
import privileged_helper as ph
import router


def test_remember_skips_lock_and_disk_write_for_recent_same_ssid(tmp_path):
    (tmp_path / "state").mkdir()
    now = int(time.time())
    nc.write_json(
        tmp_path / "state" / "recent-networks.json",
        {"networks": [{"ssid": "HomeWiFi", "last_seen": now - 10}]},
    )
    with mock.patch.object(nc.worker_lock, "exclusive") as lock_fn, mock.patch.object(
        nc, "write_json"
    ) as write_fn:
        rows = nc.remember(tmp_path, "HomeWiFi")
    assert rows[0]["ssid"] == "HomeWiFi"
    lock_fn.assert_not_called()
    write_fn.assert_not_called()

    # Different SSID still acquires lock and writes.
    rows2 = nc.remember(tmp_path, "CafeWiFi")
    assert [r["ssid"] for r in rows2] == ["CafeWiFi", "HomeWiFi"]


def test_remember_none_reads_without_locking(tmp_path):
    (tmp_path / "state").mkdir()
    nc.write_json(
        tmp_path / "state" / "recent-networks.json",
        {"networks": [{"ssid": "HomeWiFi", "last_seen": 100}]},
    )
    with mock.patch.object(nc.worker_lock, "exclusive") as lock_fn:
        rows = nc.remember(tmp_path, None)
    assert rows == [{"ssid": "HomeWiFi", "last_seen": 100}]
    lock_fn.assert_not_called()


def test_fast_cli_observe_probes_once_and_outputs_matching_schema(tmp_path, capsys):
    (tmp_path / "state").mkdir()
    (tmp_path / "router.json").write_text(
        json.dumps({"vpn": {"network_presets": {"HomeWiFi": "default"}, "network_auto": True}})
    )
    probed_status = {
        "connected": True,
        "ssid": None,
        "supported": True,
        "checked_at": int(time.time()),
        "identity": "permission",
        "connection_token": "tok-123",
    }
    probe_calls = []

    def fake_probe(root):
        probe_calls.append(root)
        return dict(probed_status)

    with mock.patch.object(nc, "probe", side_effect=fake_probe), mock.patch.object(
        nc, "native_ssid", return_value=None
    ):
        rc = nc.run_fast_cli(tmp_path, ["network-preset", "observe", "--ssid", "HomeWiFi"])
    assert rc == 0
    assert len(probe_calls) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ssid"] == "HomeWiFi"
    assert out["mapped_preset"] == "default"
    assert out["auto"] is True
    assert out["presets"] == {"HomeWiFi": "default"}


def test_system_proxy_off_captures_aux_once_per_service(tmp_path, monkeypatch):
    state_file = tmp_path / "system-proxy.json"
    state_file.write_text(
        json.dumps(
            {
                "version": 1,
                "endpoint": {"server": "127.0.0.1", "port": 2080},
                "proxy_bypass_domains": ["localhost"],
                "services": [
                    {
                        "service": "Wi-Fi",
                        "port": 2080,
                        "owned": {"http": True, "https": True},
                        "applied_bypass": ["localhost"],
                        "aux": {
                            "pac": {"enabled": False, "url": None},
                            "wpad": {"enabled": False},
                            "bypass": {"domains": []},
                        },
                    }
                ],
            }
        )
    )
    monkeypatch.setattr(router, "SYSTEM_PROXY_STATE_FILE", state_file)
    monkeypatch.setattr(router, "_port", 2080)
    monkeypatch.setattr(router, "_proxy_target_services", lambda runner=None: ["Wi-Fi"])

    aux_calls = []

    def fake_aux(service, runner=None):
        aux_calls.append(service)
        return {
            "pac": {"enabled": False, "url": None},
            "wpad": {"enabled": False},
            "bypass": {"domains": ["localhost"]},
        }

    def fake_service_state(service, protocol, runner=None):
        return {"known": True, "enabled": True, "server": "127.0.0.1", "port": 2080}

    ran = []

    def fake_runner(cmd, **_kwargs):
        ran.append(cmd)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(router, "_capture_proxy_aux", fake_aux)
    monkeypatch.setattr(router, "_service_proxy_state", fake_service_state)
    rc = router.system_proxy_off(runner=fake_runner)
    assert rc == 0
    assert aux_calls == ["Wi-Fi"], f"expected 1 aux capture, got {len(aux_calls)}"


def test_dashboard_state_bundles_exit_map(tmp_path):
    wg_dir = tmp_path / "providers" / "proton"
    wg_dir.mkdir(parents=True)
    (wg_dir / "15-US-FREE-1.conf").write_text(
        "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address = 10.2.0.2/32\n[Peer]\n"
        "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
        "Endpoint = 198.51.100.10:51820\n"
    )
    (tmp_path / "router.json").write_text(
        json.dumps(
            {
                "port": 2080,
                "providers": {"proton": {"directory": "providers/proton"}},
                "routes": [{"id": "r1", "provider": "proton", "domains": ["example.com"]}],
            }
        )
    )
    state = dpm.state(tmp_path)
    assert "exitMap" in state
    assert state["exitMap"]["countries"] == dpm.exit_map(tmp_path)["countries"]


def test_privileged_helper_status_verifies_binary_once_via_main():
    import contextlib

    verify_calls = []
    runtime = SimpleNamespace(config=Path("/nonexistent/config.json"), binary_sha256="a" * 64)
    install = SimpleNamespace(uid=501)

    def fake_loader(uid):
        verify_calls.append("loader")
        return install, runtime

    with mock.patch.object(
        ph, "lifecycle_lock", side_effect=lambda _m: contextlib.nullcontext()
    ), mock.patch.object(
        ph, "verify_runtime_binary", side_effect=lambda _m: verify_calls.append("verify")
    ), mock.patch.object(ph, "_runtime_pid", return_value=12345), mock.patch.object(
        ph,
        "process_state",
        wraps=ph.process_state,
    ) as ps_wrap, mock.patch.object(
        ph,
        "subprocess",
        SimpleNamespace(
            run=lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
            TimeoutExpired=TimeoutError,
        ),
    ):
        # Direct engine_status still hashes once (not twice across process_matches).
        verify_calls.clear()
        ph.engine_status(runtime)
        assert verify_calls == ["verify"]
        assert ps_wrap.call_args.kwargs.get("verify_binary") is False

        # Direct main with load_installed_runtime skips the second hash.
        verify_calls.clear()
        with mock.patch.object(ph, "load_installed_runtime", side_effect=fake_loader):
            out = []
            rc = ph.main(
                ["status", "501"],
                euid=lambda: 0,
                loader=ph.load_installed_runtime,
                status_action=ph.engine_status,
                output=out.append,
            )
            assert rc == 0
            assert verify_calls == ["loader"]


def test_status_json_memoizes_system_proxy_check_on_macos(monkeypatch):
    if sys.platform != "darwin":
        return
    scutil_calls = []

    def fake_effective(_runner=None):
        scutil_calls.append(1)
        return {
            "known": True,
            "http": {"enabled": True, "server": "127.0.0.1", "port": router._port},
            "https": {"enabled": True, "server": "127.0.0.1", "port": router._port},
        }

    monkeypatch.setattr(router, "_effective_proxy_state", fake_effective)
    monkeypatch.setattr(router, "current_mode", lambda: "proxy")
    monkeypatch.setattr(router, "listener_up", lambda: True)
    monkeypatch.setattr(router, "engine_alive", lambda **_kw: True)
    monkeypatch.setattr(router, "_degraded_lanes", lambda: [])
    monkeypatch.setattr(router, "_providers", {})
    monkeypatch.setattr(router, "_routes", [])
    payload = router.status_json(fast=True)
    assert payload["up"] is True
    assert len(scutil_calls) == 1
