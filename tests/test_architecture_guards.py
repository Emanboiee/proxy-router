"""F16 guardrails for the router.py decomposition.

``docs/REFACTOR_PLAN.md`` requires a lightweight check so extraction cannot
regress silently: extracted leaves must keep importing downward only, and the
monolith may only shrink. The size cap ratchets down as each step lands; it is
not a style rule, it is the tripwire that stops router.py from growing back.

Every root-level module is discovered from the filesystem (issue #290). A new
extraction is therefore guarded the moment its file exists: it joins the leaf
set, the cycle check, and the line budget without anyone updating a tuple.
"""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ROUTER_LINE_CAP = 8000
# ROUTER_LINE_CAP only bounds the monolith. Without a second cap, code could
# move into a leaf and then grow there forever. One budget over every root
# module makes extraction neutral (lines move, total stays) while real growth
# still trips the guard. Ratchet it down, never up without a reviewed reason.
# +90 over 24000 (#272 provider_upstream restore + #183 route_decision/rule-kind
# and stale-learned diagnostics in status_snapshot, domain_autodetect, model_relay).
# +77 lines: network_control.py preference cache and private log open (#324).
# +96 lines for #318 Retry-After parsing/extension helpers over main baseline.
# +1559 lines over 24270: feat/country-selector (geo.py, country pins, exit-map,
# bulk import), Windows/macOS perf, and #176/#225 underlay/SOCKS transition guards.
# +131 lines: #177 bounded routed probe on `start` + post-connect evidence, and
# #225 recovery hysteresis (recovering/ok_streak fields in egress + record_egress).
# -57 in router.py / +8 net: `_macos_dns_snapshot` extracted to macos_proxy.py
# (#66); the delegating wrapper + leaf imports are the only added lines.
# +21 lines: Windows-safe PID liveness probes and POSIX-free ownership checks
# (monitor.py +9, route_watcher.py +12) - os.kill(pid, 0) terminates the process
# on Windows, so the liveness paths need win_pid_alive and geteuid-free checks.
# +43 net lines (pid_identity.py +142 - monitor.py 36 - route_watcher.py 63):
# shared PID command-line identity helper so monitor and route_watcher apply the
# same invalid-quote fallback, --root= parsing, and symlinked-root tolerance.
# +1 line for the platform-independent separator class in the raw fallback.
ROOT_MODULE_LINE_CAP = 26032

def _imported_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.add(node.module.split(".", 1)[0])
            elif node.level:
                names.update(alias.name.split(".", 1)[0] for alias in node.names)
    return names


def _root_modules(directory: Path = ROOT) -> dict[str, Path]:
    """Map every root-level module name to its file, straight from the glob."""
    return {path.stem: path for path in sorted(directory.glob("*.py"))}


def _has_main_guard(path: Path) -> bool:
    """True when the module is an entrypoint (``if __name__ == "__main__"``)."""
    for node in ast.walk(ast.parse(path.read_text())):
        if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
            continue
        test = node.test
        left = test.left
        right = test.comparators[0] if test.comparators else None
        if (
            isinstance(left, ast.Name)
            and left.id == "__name__"
            and isinstance(right, ast.Constant)
            and right.value == "__main__"
        ):
            return True
    return False


def _import_graph(modules: dict[str, Path]) -> dict[str, set[str]]:
    """Edges restricted to root modules: ``source -> imported root modules``."""
    names = set(modules)
    return {
        name: _imported_names(path) & names for name, path in modules.items()
    }


def _imported_by(graph: dict[str, set[str]]) -> dict[str, set[str]]:
    importers: dict[str, set[str]] = {name: set() for name in graph}
    for source, dependencies in graph.items():
        for dependency in dependencies:
            importers[dependency].add(source)
    return importers


def _module_roles(
    modules: dict[str, Path],
) -> tuple[frozenset[str], frozenset[str]]:
    """Partition root modules into ``(leaves, top_level)``.

    Top-level modules are the roots of the dependency DAG: nothing else
    imports them. Everything else is an extracted leaf and may only import
    downward. Both sets come from the filesystem glob plus the import graph,
    so a new module is classified without editing a list.
    """
    imported_by = _imported_by(_import_graph(modules))
    top_level = frozenset(name for name in modules if not imported_by[name])
    return frozenset(modules) - top_level, top_level


def _find_import_cycle(graph: dict[str, set[str]]) -> list[str] | None:
    """Return one import cycle as a path (first node repeated), else None."""
    visiting: set[str] = set()
    visited: set[str] = set()
    stack: list[str] = []

    def visit(node: str) -> list[str] | None:
        if node in visiting:
            return stack[stack.index(node):] + [node]
        if node in visited:
            return None
        visiting.add(node)
        stack.append(node)
        for dependency in sorted(graph[node]):
            cycle = visit(dependency)
            if cycle:
                return cycle
        stack.pop()
        visiting.discard(node)
        visited.add(node)
        return None

    for node in sorted(graph):
        cycle = visit(node)
        if cycle:
            return cycle
    return None


ROOT_MODULES = _root_modules()
IMPORT_GRAPH = _import_graph(ROOT_MODULES)
IMPORTED_BY = _imported_by(IMPORT_GRAPH)
LEAF_MODULES, TOP_LEVEL_MODULES = _module_roles(ROOT_MODULES)


class ModuleDiscoveryTests(unittest.TestCase):
    def test_every_root_module_is_classified_exactly_once(self):
        self.assertEqual(LEAF_MODULES | TOP_LEVEL_MODULES, frozenset(ROOT_MODULES))
        self.assertEqual(LEAF_MODULES & TOP_LEVEL_MODULES, frozenset())
        self.assertTrue(LEAF_MODULES, "no extracted leaves discovered")

    def test_dependency_roots_are_entrypoints(self):
        # A root with no importer is either a program or dead code; requiring a
        # __main__ guard keeps that honest without naming modules.
        for module in sorted(TOP_LEVEL_MODULES):
            self.assertTrue(
                _has_main_guard(ROOT_MODULES[module]),
                f"{module} is a dependency root but has no __main__ guard",
            )

    def test_previously_untracked_leaves_are_now_guarded(self):
        # Regression for #290: the old hand-maintained tuple missed these.
        for module in (
            "status_snapshot",
            "provider_lifecycle",
            "autodetect_refresh",
            "dashboard_profile_manager",
            "model_relay",
        ):
            self.assertIn(module, LEAF_MODULES)


class DependencyDirectionTests(unittest.TestCase):
    def test_import_parser_handles_multiple_dotted_and_relative_imports(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "leaf.py"
            source.write_text(
                "import os, router.submodule\n"
                "from router.submodule import value\n"
                "from . import monitor as monitor_alias\n",
                encoding="utf-8",
            )

            self.assertEqual(_imported_names(source), {"os", "router", "monitor"})

    def test_root_modules_have_no_import_cycles(self):
        cycle = _find_import_cycle(IMPORT_GRAPH)
        self.assertIsNone(
            cycle,
            "root modules import in a cycle: " + " -> ".join(cycle or ()),
        )

    def test_leaf_modules_never_import_upward(self):
        for leaf in sorted(LEAF_MODULES):
            upward = sorted(IMPORT_GRAPH[leaf] & TOP_LEVEL_MODULES)
            self.assertEqual(upward, [], f"{leaf} imports upward: {upward}")

    def test_router_is_never_imported_by_a_root_module(self):
        # The refactor plan's core rule: router.py is the transitional shim and
        # sits at the top. Only tests and entrypoints may import it.
        self.assertEqual(sorted(IMPORTED_BY["router"]), [])

    def test_router_imports_the_extracted_leaves(self):
        imported = _imported_names(ROOT / "router.py")
        for leaf in ("domain_autodetect", "egress", "state", "config_schema"):
            self.assertIn(leaf, imported, f"router.py must import {leaf}")

    def test_cycle_detector_flags_a_newly_added_leaf_pair(self):
        # Proves the guard is automatic: no tuple names alpha or beta.
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "alpha.py").write_text("import beta\n", encoding="utf-8")
            (directory / "beta.py").write_text(
                "from alpha import value\n", encoding="utf-8"
            )
            modules = _root_modules(directory)
            self.assertEqual(set(modules), {"alpha", "beta"})
            cycle = _find_import_cycle(_import_graph(modules))
            self.assertIsNotNone(cycle)
            self.assertEqual(set(cycle[:-1]), {"alpha", "beta"})


class MonolithGrowthTests(unittest.TestCase):
    def test_router_line_count_does_not_grow(self):
        lines = len((ROOT / "router.py").read_text().splitlines())
        self.assertLessEqual(
            lines,
            ROUTER_LINE_CAP,
            f"router.py is {lines} lines (cap {ROUTER_LINE_CAP}); extract a module "
            "per docs/REFACTOR_PLAN.md instead of growing the monolith",
        )

    def test_root_module_line_count_does_not_grow(self):
        total = sum(len(path.read_text().splitlines()) for path in ROOT_MODULES.values())
        self.assertLessEqual(
            total,
            ROOT_MODULE_LINE_CAP,
            f"root modules total {total} lines (cap {ROOT_MODULE_LINE_CAP}); "
            "extraction is neutral, so this is real growth - ratchet deliberately",
        )


if __name__ == "__main__":
    unittest.main()
