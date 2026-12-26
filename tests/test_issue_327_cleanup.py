"""Issue #327: no stray imports or duplicated config left by the audit pass.

PR #332 already handled the release workflow, install.ps1, and EVENT_MAX_LINES
items. This guards the remaining import-hygiene leftovers on origin/main, where
``model_relay.py`` had ``SimpleNamespace`` imported at module top already and
``status_snapshot.explain_host`` re-imported stdlib names inside the function.
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
    return names


def test_model_relay_imports_simple_namespace_only_at_top():
    tree = ast.parse((ROOT / "model_relay.py").read_text(encoding="utf-8"))
    assert "SimpleNamespace" in _top_level_imports(ROOT / "model_relay.py")
    late = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and node.module == "types"
        and any(alias.name == "SimpleNamespace" for alias in node.names)
        and node not in tree.body
    ]
    assert late == [], "SimpleNamespace must not be imported inside a function"


def test_explain_host_uses_top_level_imports():
    tree = ast.parse((ROOT / "status_snapshot.py").read_text(encoding="utf-8"))
    top = _top_level_imports(ROOT / "status_snapshot.py")
    assert {"sys", "SimpleNamespace"} <= top
    explain_host = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "explain_host"
    )
    local_imports = [
        node for node in ast.walk(explain_host)
        if isinstance(node, (ast.Import, ast.ImportFrom))
    ]
    # model_relay is intentionally deferred to avoid a top-level import cycle.
    assert len(local_imports) == 1, f"explain_host has stray imports: {local_imports}"
    deferred = local_imports[0]
    assert isinstance(deferred, ast.ImportFrom) and deferred.module == "model_relay"
    assert [alias.name for alias in deferred.names] == ["route_decision"]
