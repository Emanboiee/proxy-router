"""#287: explicit vpn.capture wins over stale legacy vpn.selective."""

from unittest import mock

from tests.test_router_regressions import load_router


def test_explicit_capture_routes_overrides_stale_selective(tmp_path):
    router = load_router(tmp_path)
    # A missing legacy ruleset would raise SystemExit if capture='ruleset'
    # selected it; capture='routes' must ignore it cleanly.
    router._vpn["capture"] = "routes"
    router._vpn["selective"] = "legacy-missing-ruleset"
    router.set_mode("tun")
    with mock.patch.object(router, "_route_capture_cidrs", return_value=["203.0.113.0/24"]):
        config, _ = router.build_singbox_config()

    assert "inbounds" in config
    assert all(
        "legacy-missing-ruleset" not in str(rule)
        for rule in config["route"]["rules"]
    )
