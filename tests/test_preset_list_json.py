"""Machine-readable preset list output.

The dashboard needs a real preset list instead of a hardcoded one.  These tests
pin the JSON output of ``--preset-list-json`` so the engine stays a reliable
source of truth (built-ins plus any custom preset files in the active root).
"""

import json
import subprocess
import sys
from pathlib import Path

from setup_tui import _BUILTIN_PRESETS, main as setup_main, preset_names

WORKTREE = Path(__file__).resolve().parents[1]


def _write_custom_preset(root: Path, name: str) -> None:
    presets_dir = root / "presets"
    presets_dir.mkdir(parents=True, exist_ok=True)
    (presets_dir / f"{name}.json").write_text(
        json.dumps({"routes": [], "routing": {"mode": "vpn-list"}}),
        encoding="utf-8",
    )


def test_preset_list_json_lists_builtins(tmp_path, capsys):
    rc = setup_main(["setup", "--preset-list-json"], root=tmp_path)
    out = capsys.readouterr().out
    assert rc == 0, out
    payload = json.loads(out)
    assert set(payload) == {"presets"}
    entries = payload["presets"]
    assert [e["name"] for e in entries] == sorted(_BUILTIN_PRESETS)
    assert all(e["source"] == "built-in" for e in entries)
    assert all(set(e) == {"name", "source"} for e in entries)
    # machine-readable: no human header and no interactive wizard prompt
    assert "setup:" not in out
    assert "?" not in out


def test_preset_list_json_labels_custom_presets(tmp_path, capsys):
    _write_custom_preset(tmp_path, "school-warp-open")
    rc = setup_main(["setup", "--preset-list-json"], root=tmp_path)
    out = capsys.readouterr().out
    assert rc == 0, out
    by_name = {e["name"]: e["source"] for e in json.loads(out)["presets"]}
    assert by_name["school-warp-open"] == "custom"
    assert by_name["default"] == "built-in"
    assert set(by_name) == set(preset_names(tmp_path))
    assert "?" not in out


def test_router_setup_subcommand_forwards_preset_list_json(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(WORKTREE / "router.py"), "setup", "--preset-list-json"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    names = [e["name"] for e in payload["presets"]]
    assert "default" in names
    assert all(set(e) == {"name", "source"} for e in payload["presets"])
