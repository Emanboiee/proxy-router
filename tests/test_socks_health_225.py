"""#225: a SOCKS listener accepting TCP is not evidence of a usable exit.

The status contract must distinguish engine liveness from routed egress:
a proxy provider whose egress record is stale, exhausted, or records a
recent failure is degraded even while the listener is up.
"""
import json
import time
from unittest import mock

from tests.test_router_regressions import load_router


def _controller(tmp_path, provider="cloudflare"):
    r = load_router(tmp_path)
    r._providers = {"warp": {"fallback_providers": [provider], "fail_open_direct": False},
                    provider: {"socks5": {"host": "127.0.0.1", "port": 2181}}}
    r._routes = [{"id": "school", "domains": ["discord.com"], "provider": provider}]
    r._routing = {}
    r._vpn = {}
    r._port = 2080
    r.current_mode = lambda: "proxy"
    r._system_proxy_status_readonly = lambda: ("ok", None)
    return r, provider


def _record(r, name, *, ok=True, checked_at=None, exhausted=False):
    path = r.egress_record_path(name, r.proxy_profile_key(name))
    path.parent.mkdir(parents=True, exist_ok=True)
    checked = int(time.time()) if checked_at is None else checked_at
    path.write_text(json.dumps({
        "ok": ok, "exhausted": exhausted, "checked_at": checked,
        "last_ok_at": checked if ok else None, "status": 200 if ok else None,
    }))


def test_stale_clean_record_reports_degraded(tmp_path):
    """The #225 incident: ok=true from weeks ago must not read healthy."""
    r, cf = _controller(tmp_path)
    _record(r, cf, checked_at=int(time.time()) - 29 * 86400)
    lanes = r._degraded_lanes()
    assert any("stale" in lane and cf in lane for lane in lanes), lanes


def test_fresh_ok_record_is_not_degraded(tmp_path):
    r, cf = _controller(tmp_path)
    _record(r, cf, ok=True)
    assert r._degraded_lanes() == []


def test_exhausted_record_reports_degraded(tmp_path):
    r, cf = _controller(tmp_path)
    path = r.egress_record_path(cf, r.proxy_profile_key(cf))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "ok": False, "exhausted": True, "checked_at": int(time.time()),
        "exhausted_until": r._iso_ts(int(time.time()) + 900)}))
    lanes = r._degraded_lanes()
    assert any("quota exhausted" in lane for lane in lanes), lanes


def test_no_record_reads_unknown_not_healthy(tmp_path):
    """Absent evidence is UNKNOWN, not a green light (#225 item 4)."""
    r, cf = _controller(tmp_path)
    lanes = r._degraded_lanes()
    assert any("stale or unknown" in lane for lane in lanes), lanes


def test_fail_open_direct_lane_still_reported(tmp_path):
    """The pre-existing fail-open contract must survive the #225 extension."""
    r, cf = _controller(tmp_path)
    r._providers["warp"]["fail_open_direct"] = True
    r._effective_route_provider = lambda name: "direct"
    r.active_fallback = lambda name: "direct"
    lanes = r._degraded_lanes()
    assert any("failing open to direct" in lane for lane in lanes), lanes


def test_healthy_provider_does_not_mask_another(tmp_path):
    """A fresh OK provider must not hide a stale one's lane (#225 item 6)."""
    r, cf = _controller(tmp_path)
    r._providers["proton"] = {"socks5": {"host": "127.0.0.1", "port": 2182}}
    r._routes = [
        {"id": "school", "domains": ["discord.com"], "provider": cf},
        {"id": "other", "domains": ["x.com"], "provider": "proton"},
    ]
    _record(r, cf, ok=True)
    _record(r, "proton", checked_at=int(time.time()) - 40 * 86400)
    lanes = r._degraded_lanes()
    assert any("proton" in lane for lane in lanes), lanes
    # cloudflare's record is fresh: no cloudflare lane
    assert not any(cf in lane for lane in lanes), lanes


def test_network_reconnect_invalidates_prior_socks_ok_record(tmp_path):
    """#225: network transitions invalidate cached proxy ok=true records so a
    reconnected WARP/SOCKS tunnel must prove fresh usability before green."""
    r, cf = _controller(tmp_path)
    _record(r, cf, ok=True)
    assert r._degraded_lanes() == []
    r._invalidate_proxy_egress()
    lanes = r._degraded_lanes()
    assert any(cf in lane and "stale or unknown" in lane for lane in lanes), lanes


def test_first_pass_without_prior_failure_is_immediately_healthy(tmp_path):
    """The hysteresis only applies to recovery: a clean lane stays clean."""
    r, cf = _controller(tmp_path)
    r.record_egress(cf, r.proxy_profile_key(cf), ok=True, status=200, latency_ms=10.0)
    assert r._degraded_lanes() == []


def test_single_pass_after_failure_stays_degraded_until_confirmed(tmp_path):
    """#225: one passing probe after a failure is a candidate recovery, not
    proof. Two consecutive passes clear the lane (flap hysteresis)."""
    r, cf = _controller(tmp_path)
    profile = r.proxy_profile_key(cf)
    r.record_egress(cf, profile, ok=False, error="connection refused")
    assert any(cf in lane for lane in r._degraded_lanes())

    r.record_egress(cf, profile, ok=True, status=200, latency_ms=12.0)
    lanes = r._degraded_lanes()
    assert any("recovering (1/2 ok probes)" in lane for lane in lanes), lanes

    r.record_egress(cf, profile, ok=True, status=200, latency_ms=11.0)
    assert r._degraded_lanes() == []


def test_flapping_lane_does_not_toggle_green_on_every_pass(tmp_path):
    """fail -> ok -> fail -> ok must stay degraded until two passes in a row."""
    r, cf = _controller(tmp_path)
    profile = r.proxy_profile_key(cf)
    for ok in (False, True, False, True):
        r.record_egress(cf, profile, ok=ok, status=200 if ok else None,
                        error=None if ok else "connection refused")
        assert any(cf in lane for lane in r._degraded_lanes()), ok
    r.record_egress(cf, profile, ok=True, status=200)
    assert r._degraded_lanes() == []


def test_recovery_pending_record_is_not_usable_evidence():
    """The egress leaf exposes the same hysteresis to every status consumer."""
    import egress

    now = int(time.time())
    record = {"ok": True, "checked_at": now, "ok_streak": 1, "recovering": True}
    assert egress.usable_evidence(record, now, 86400) is False
    assert "recovering (1/2 ok probes)" in egress.degraded_detail(record, now, 86400)
    record.update({"ok_streak": 2, "recovering": False})
    assert egress.usable_evidence(record, now, 86400) is True
