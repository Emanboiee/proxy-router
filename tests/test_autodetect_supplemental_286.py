import json

from tests.test_router_regressions import load_router


def test_supplemental_source_does_not_suppress_route_generated_source(tmp_path):
    router = load_router(tmp_path)
    routes = [{
        "id": "school",
        "domains": ["discord.com", "youtube.com"],
        "provider": "cloudflare",
    }]
    settings = router._load_autodetect({
        "autodetect": {
            "enabled": True,
            "auto_sources": True,
            "sources": {
                "youtube": {
                    "seed": "https://www.youtube.com/",
                    "route_id": "school",
                    "provider": "cloudflare",
                    "roots": ["youtube.com"],
                    "supplemental": True,
                }
            },
        }
    }, routes, {"cloudflare": {}})
    assert settings["sources"]["route-school"]["seed"] == "https://discord.com/"
    assert settings["sources"]["youtube"]["supplemental"] is True


def test_multiple_supplemental_sites_keep_the_generated_combined_source(tmp_path):
    """A combined profile can add several supplemental seeds without losing
    the generated source that covers its other configured domains."""
    router = load_router(tmp_path)
    routes = [{
        "id": "school",
        "domains": ["discord.com", "youtube.com"],
        "provider": "cloudflare",
    }]
    settings = router._load_autodetect({
        "autodetect": {
            "enabled": True,
            "auto_sources": True,
            "sources": {
                "youtube": {
                    "seed": "https://www.youtube.com/", "route_id": "school",
                    "provider": "cloudflare", "roots": ["youtube.com"],
                    "supplemental": True,
                },
                "twitch": {
                    "seed": "https://www.twitch.tv/", "route_id": "school",
                    "provider": "cloudflare", "roots": ["twitch.tv"],
                    "supplemental": True,
                },
            },
        }
    }, routes, {"cloudflare": {}})
    assert set(settings["sources"]) == {"route-school", "twitch", "youtube"}
    assert settings["sources"]["route-school"]["roots"] == ["discord.com", "youtube.com"]


def test_learned_hosts_from_supplemental_sources_follow_the_combined_route(tmp_path):
    router = load_router(tmp_path)
    router._autodetect = {
        "enabled": True,
        "sources": {
            "youtube": {
                "route_id": "school", "provider": "cloudflare",
                "roots": ["youtube.com"], "supplemental": True,
            },
            "twitch": {
                "route_id": "school", "provider": "cloudflare",
                "roots": ["twitch.tv"], "supplemental": True,
            },
        },
    }
    state_dir = tmp_path / "state" / "autodetect"
    state_dir.mkdir(parents=True)
    for source, host in (("youtube", "cdn.youtube.com"), ("twitch", "static.twitch.tv")):
        (state_dir / f"{source}.json").write_text(json.dumps({
            "route_id": "school",
            "domains": {host: {"first_seen": 1, "last_seen": 1,
                               "expires_at": 9999999999}},
        }))
    assert router._autodetected_domains_by_route() == {
        "school": ["cdn.youtube.com", "static.twitch.tv"],
    }
