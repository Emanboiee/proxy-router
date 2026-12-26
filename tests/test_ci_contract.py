"""Semantic CI/config contract for issue #58."""
from pathlib import Path

import re

import yaml


ROOT = Path(__file__).resolve().parents[1]


def test_pytest_configuration_is_canonical_and_strict():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "testpaths = [\"tests\"]" in text
    assert "--strict-markers" in text
    assert "--disable-socket" in text
    assert "error::ResourceWarning" in text
    assert "safety_guard" in text
    assert "enable_socket" in text


def test_release_workflow_sing_box_version_has_one_source_of_truth():
    """Issue #327: the dispatch input default duplicated the env fallback.

    A manual dispatch with no input falls through to the env expression, and a
    tag push (no inputs at all) already relies on it. Keeping a second copy in
    the input default meant a version bump could update one and not the other.
    """
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    )
    triggers = workflow.get("on", workflow.get(True))
    input_spec = triggers["workflow_dispatch"]["inputs"]["sing-box-version"]
    assert "default" not in input_spec, (
        "dispatch input must not carry a default; the env fallback is the single source"
    )
    assert "1.13.19" in workflow["env"]["SING_BOX_VERSION"], (
        "env fallback must still pin the version so tag-push releases work"
    )


def test_all_workflows_pin_the_pytest_random_seeds():
    """Both the PR gate and the tagged-release gate must pin pytest seeds.

    test.yml runs seeds 58 and 5800; release.yml previously ran an unpinned
    ``python -m pytest tests -q``, so a release could pass with a different
    ordering than CI validated. Keep every full-suite invocation seeded.
    """
    seeds = ("--randomly-seed=58", "--randomly-seed=5800")
    for name in ("test.yml", "release.yml"):
        text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
        full_suite_lines = [
            line for line in text.splitlines()
            if "pytest" in line and "tests" in line and "-q" in line
        ]
        assert full_suite_lines, f"{name} has no full pytest invocation"
        for line in full_suite_lines:
            assert any(seed in line for seed in seeds), (
                f"{name} full-suite run is not seed-pinned: {line.strip()}"
            )


def test_all_workflows_pin_action_shas():
    """#289: mutable major tags in test.yml drift from release.yml's pinned SHAs."""
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        for line in path.read_text(encoding="utf-8").splitlines():
            match = re.search(r"uses: ([^\s]+)@([^\s#]+)", line)
            if not match:
                continue
            ref = match.group(2)
            assert len(ref) == 40 and re.fullmatch(r"[0-9a-f]{40}", ref), (
                f"{path.name} uses an unpinned action ref: {line.strip()}"
            )


def test_workflows_cancel_superseded_pull_request_runs():
    """Cancel stale PR runs on push without cancelling main branch runs."""
    for name in ("test.yml", "dashboard.yml", "windows-smoke.yml"):
        workflow = yaml.safe_load(
            (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
        )
        concurrency = workflow.get("concurrency") or {}
        assert concurrency.get("group") == "${{ github.workflow }}-${{ github.ref }}"
        assert (
            concurrency.get("cancel-in-progress")
            == "${{ github.event_name == 'pull_request' }}"
        )


def test_dev_requirements_cover_test_runtime():
    requirements = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").lower()
    for package in ("pytest", "pytest-randomly", "pytest-socket", "pyyaml"):
        assert package in requirements


def test_only_reviewed_loopback_harness_enables_sockets():
    text = (ROOT / "tests" / "test_router.py").read_text(encoding="utf-8")
    assert "@pytest.mark.enable_socket\nclass WithProxyTests" in text
    assert 'self._srv.bind(("127.0.0.1", 0))' in text
    assert "self.assertNotEqual(self.port, 2080" in text


def test_workflow_runs_complete_mac_only_pytest_matrix():
    path = ROOT / ".github" / "workflows" / "test.yml"
    text = path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)
    triggers = workflow.get("on", workflow.get(True, {}))
    assert "pull_request" in triggers
    assert "push" in triggers
    assert "main" in triggers["push"]["branches"]

    assert set(workflow["jobs"]) == {"test"}
    job = workflow["jobs"]["test"]
    assert job["runs-on"] == "macos-15"
    assert {str(version) for version in job["strategy"]["matrix"]["python-version"]} == {
        "3.10", "3.12",
    }
    assert job["env"]["PROXY_ROUTER_STRICT_HOST_INVARIANTS"] == "1"

    runs = "\n".join(
        step.get("run", "") for step in job["steps"] if isinstance(step, dict)
    )
    assert "pip install -r requirements-dev.txt" in runs
    assert "Install pinned sing-box runtime" in text
    manifest_step = next(
        step for step in job["steps"]
        if isinstance(step, dict) and step.get("name") == "Load pinned sing-box manifest"
    )
    manifest_run = manifest_step["run"]
    assert "sing-box-release.json" in manifest_run
    assert "$GITHUB_ENV" in manifest_run
    assert "SING_BOX_VERSION" in manifest_run
    assert "SING_BOX_SHA_ARM64" in text
    assert "SING_BOX_SHA_AMD64" in text
    runtime_step = next(
        step for step in job["steps"]
        if isinstance(step, dict) and step.get("name") == "Install pinned sing-box runtime"
    )
    assert "env" not in runtime_step
    assert "shasum -a 256 --check -" in runs
    assert '"$bin_dir/sing-box" version' in runs
    assert "python -m pytest tests -q --randomly-seed=58" in runs
    assert "python -m pytest tests -q --randomly-seed=5800" in runs
    assert "unittest discover" not in text


def test_node_gateway_tests_run_on_windows_too():
    """codex_gateway.mjs is shipped to Windows by install.ps1.

    The macOS pytest job is the only place that ran its node tests, so a
    Windows-only regression (path handling, header casing, stream teardown)
    could ship untested. The Windows smoke job must run the same file.
    """
    mac = (ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
    assert "node --test tests/codex_gateway.test.mjs" in mac

    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "windows-smoke.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["windows-installer-smoke"]
    assert job["runs-on"] == "windows-latest"
    runs = "\n".join(
        step.get("run", "") for step in job["steps"] if isinstance(step, dict)
    )
    assert "node --test tests/codex_gateway.test.mjs" in runs
    assert any(
        isinstance(step, dict) and step.get("uses", "").startswith("actions/setup-node@")
        for step in job["steps"]
    ), "pin the Node version used by the Windows gateway tests"
