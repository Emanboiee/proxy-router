"""#66 macOS proxy cutover: router names stay, bodies move to macos_proxy.

Pins that every extracted helper is still reachable through the router module
as a call-time trampoline (so monkeypatching either side keeps working) and
that the parser behavior the router exposes is unchanged.
"""
import pytest

import macos_proxy
import router


def _runner(*_args, **_kwargs):
    return None


@pytest.mark.parametrize(
    "router_name, leaf_name, args, kwargs",
    [
        ("_run_result", "run_result", (_runner, ["networksetup"]), {"timeout": 5}),
        ("_parse_networksetup_proxy", "parse_networksetup_proxy", ("Enabled: Yes\n",), {}),
        ("_parse_scutil_proxy", "parse_scutil_proxy", ("HTTPEnable : 1\n",), {}),
        ("_effective_proxy_state", "effective_proxy_state", (_runner,), {}),
        ("_connected_network_services", "connected_network_services", (_runner,), {}),
        ("_service_proxy_state", "service_proxy_state", ("Wi-Fi", "http", _runner), {}),
        ("network_services", "network_services", (_runner,), {}),
        ("active_service_name", "active_service_name", (_runner,), {}),
        ("_proxy_endpoint_matches", "proxy_endpoint_matches",
         ({"known": True}, 2080, "127.0.0.1"), {}),
        ("_capture_proxy_aux", "capture_proxy_aux", ("Wi-Fi", _runner), {}),
        ("_effective_proxy_matches", "effective_proxy_matches", ({"known": False}, 2080), {}),
    ],
)
def test_router_trampoline_delegates_to_macos_proxy(
    monkeypatch, router_name, leaf_name, args, kwargs
):
    calls = []

    def fake(*call_args, **call_kwargs):
        calls.append((call_args, call_kwargs))
        return "sentinel"

    monkeypatch.setattr(macos_proxy, leaf_name, fake)
    assert getattr(router, router_name)(*args, **kwargs) == "sentinel"
    assert calls == [(args, kwargs)]


def test_proxy_target_services_still_honors_router_seams(monkeypatch):
    """The composition helper stayed in router, so its monkeypatch points do too."""
    monkeypatch.setattr(router, "active_service_name", lambda runner=None: "Wi-Fi")
    monkeypatch.setattr(router, "network_services", lambda runner=None: ["Wi-Fi", "Ethernet"])
    monkeypatch.setattr(router, "_connected_network_services", lambda runner=None: ["Tailscale"])

    assert router._proxy_target_services() == ["Wi-Fi", "Tailscale"]


def test_networksetup_parser_shape_is_unchanged():
    parsed = macos_proxy.parse_networksetup_proxy(
        "Enabled: Yes\nServer: user:pass@10.0.0.9\nPort: 8080\n"
    )
    assert parsed == {"known": True, "enabled": True, "server": "10.0.0.9", "port": 8080}


def test_scutil_parser_shape_is_unchanged():
    parsed = macos_proxy.parse_scutil_proxy(
        "<dictionary> {\n"
        "  HTTPEnable : 1\n  HTTPProxy : 127.0.0.1\n  HTTPPort : 2080\n"
        "  HTTPSEnable : 1\n  HTTPSProxy : 127.0.0.1\n  HTTPSPort : 2080\n"
        "  __SCOPED__ : <dictionary> {\n    en0 : <dictionary> { HTTPEnable : 0 }\n  }\n"
        "}\n"
    )
    assert parsed["known"] is True
    assert parsed["http"] == {"enabled": True, "server": "127.0.0.1", "port": 2080}
    assert parsed["https"] == {"enabled": True, "server": "127.0.0.1", "port": 2080}
    assert parsed["scoped_present"] is True
