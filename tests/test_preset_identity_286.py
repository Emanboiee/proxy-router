"""#286: both preset application paths record the same preset identity."""

import json

import setup_tui
import tests.test_router_regressions as trr


def test_legacy_apply_presets_records_preset_identity(tmp_path):
    config_path = tmp_path / "router.json"
    setup_tui.apply_presets(config_path)
    assert json.loads(config_path.read_text()).get("preset") == "default"


def test_named_apply_preset_records_preset_identity(tmp_path):
    result = setup_tui.apply_preset_by_name(tmp_path, "opencode")
    assert result["preset"] == "opencode"
    assert json.loads((tmp_path / "router.json").read_text()).get("preset") == "opencode"


def test_builtin_network_presets_and_setup_builtins_match(tmp_path):
    router = trr.load_router(tmp_path)
    assert set(router._BUILTIN_NETWORK_PRESETS) == set(setup_tui._BUILTIN_PRESETS)
