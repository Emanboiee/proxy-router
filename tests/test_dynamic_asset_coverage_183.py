"""#183 item 4: controlled page captures separate covered from uncovered hosts."""
import json
from pathlib import Path

import domain_autodetect

FIXTURES = Path(__file__).parent / "fixtures" / "network"


def capture() -> list[dict]:
    return json.loads((FIXTURES / "controlled_page.requests.json").read_text())


def test_controlled_capture_covers_dynamic_api_media_and_websocket_hosts():
    report = domain_autodetect.classify_requested_hosts(capture(), ["example.com"])
    covered = {entry["host"]: entry["reason"] for entry in report["covered"]}
    assert covered == {
        "api.example.com": "root",
        "media.example.com": "root",
        "socket.example.com": "root",
        "www.example.com": "root",
    }


def test_shared_cdn_and_unrelated_hosts_stay_uncovered():
    report = domain_autodetect.classify_requested_hosts(capture(), ["example.com"])
    assert report["uncovered"] == [
        "shared-cdn.example.net", "telemetry.unrelated.invalid",
    ]


def test_shared_cdn_is_covered_only_when_explicitly_trusted():
    report = domain_autodetect.classify_requested_hosts(
        capture(), ["example.com"], extra_roots=["shared-cdn.example.net"])
    covered = {entry["host"]: entry["reason"] for entry in report["covered"]}
    assert covered["shared-cdn.example.net"] == "extra-root"
    assert "telemetry.unrelated.invalid" in report["uncovered"]


def test_learned_host_is_covered_but_sibling_hosts_are_not():
    report = domain_autodetect.classify_requested_hosts(
        ["https://cdn.asset.example/player.bin", "https://other.asset.example/x"],
        ["example.com"], learned=["cdn.asset.example"])
    assert report["covered"] == [{"host": "cdn.asset.example", "reason": "learned"}]
    assert report["uncovered"] == ["other.asset.example"]


def test_learned_dependency_is_one_exact_host_not_a_suffix():
    """A learned host never covers a subdomain that merely ends with it."""
    report = domain_autodetect.classify_requested_hosts(
        ["https://cdn.asset.example/player.bin", "https://evil.cdn.asset.example/x"],
        ["example.org"], learned=["cdn.asset.example"])
    assert report["covered"] == [{"host": "cdn.asset.example", "reason": "learned"}]
    assert report["uncovered"] == ["evil.cdn.asset.example"]


def test_non_network_schemes_are_ignored_not_routed():
    report = domain_autodetect.classify_requested_hosts(
        ["ftp://files.example.com/x", "data:text/plain,nothing"], ["example.com"])
    assert report["covered"] == []
    assert report["uncovered"] == []
    assert report["ignored"] == ["files.example.com"]


def test_page_fixture_declares_every_dynamic_capture_host():
    document = (FIXTURES / "controlled_page.html").read_text()
    dynamic = [entry["url"] for entry in capture()
               if entry["resource_type"] not in {"document", "other"}]
    assert dynamic
    for url in dynamic:
        host = url.split("://", 1)[1].split("/", 1)[0]
        assert host in document, f"{host} missing from the controlled page fixture"
