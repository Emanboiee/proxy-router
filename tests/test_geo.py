from pathlib import Path

import geo


def test_normalize_pin_accepts_only_installed_iso_codes():
    assert geo.normalize_pin("us") == "US"
    assert geo.normalize_pin("  de ") == "DE"
    assert geo.normalize_pin("XK") == "XK"
    assert geo.normalize_pin("auto") is None
    assert geo.normalize_pin("") is None
    assert geo.normalize_pin("USA") is None
    assert geo.normalize_pin("ZZ") is None
    assert geo.normalize_pin(None) is None
    assert geo.normalize_pin(12) is None


def test_valid_country_pin_allows_explicit_codes_auto_and_blank():
    assert geo.valid_country_pin("US")
    assert geo.valid_country_pin("auto")
    assert geo.valid_country_pin("AUTO")
    assert geo.valid_country_pin("")
    assert geo.valid_country_pin("  ")
    assert not geo.valid_country_pin("USA")
    assert not geo.valid_country_pin("ZZ")
    assert not geo.valid_country_pin(None)
    assert not geo.valid_country_pin(42)


def test_profile_country_reads_explicit_comment_before_stem(tmp_path):
    labeled = tmp_path / "15-US-FREE-36.conf"
    labeled.write_text("[Interface]\n# Country: de\n")
    assert geo.profile_country(labeled) == "DE"

    location = tmp_path / "15-US-FREE-36.conf"
    location.write_text("# location: fr\n[Interface]\n")
    assert geo.profile_country(location) == "FR"

    case = tmp_path / "15-US-FREE-36.conf"
    case.write_text("#country=jp\n")
    assert geo.profile_country(case) == "JP"


def test_profile_country_falls_back_to_uppercase_iso_stem_token(tmp_path):
    stem = tmp_path / "15-US-FREE-36.conf"
    stem.write_text("[Interface]\n")
    assert geo.profile_country(stem) == "US"

    lowercase = tmp_path / "wg-no-free-7.conf"
    lowercase.write_text("[Interface]\n")
    assert geo.profile_country(lowercase) is None

    invalid = tmp_path / "99-ZZ-FREE-1.conf"
    invalid.write_text("")
    assert geo.profile_country(invalid) is None

    empty = tmp_path / "random.conf"
    empty.write_text("")
    assert geo.profile_country(empty) is None


def test_filter_profiles_pins_matches_and_falls_back_to_full_pool(tmp_path):
    us = tmp_path / "15-US-FREE-36.conf"
    de = tmp_path / "22-DE-FREE-1.conf"
    unknown = tmp_path / "wg-no-free-7.conf"
    for path in (us, de, unknown):
        path.write_text("[Interface]\n")
    files = [de, us, unknown]

    assert geo.filter_profiles(files, {"country": "DE"}) == [de]
    assert geo.filter_profiles(files, {"country": "us"}) == [us]
    assert geo.filter_profiles(files, {"country": "auto"}) == files
    assert geo.filter_profiles(files, {"country": "FR"}) == files
    assert geo.filter_profiles(files, {}) == files
    assert geo.filter_profiles(files, None) == files
    assert geo.filter_profiles(files, {"country": "ZZ"}) == files
    assert geo.filter_profiles([], {"country": "US"}) == []


def test_country_info_and_flag():
    info = geo.country_info("us")
    assert info is not None
    assert info["code"] == "US"
    assert info["name"] == "United States"
    assert info["lat"] == 38.0 and info["lon"] == -97.0
    assert info["flag"] == "\U0001F1FA\U0001F1F8"
    assert geo.country_info("ZZ") is None
    assert geo.country_info(None) is None
    assert geo.flag("US") == "\U0001F1FA\U0001F1F8"
    assert geo.flag("ZZ") == ""


def test_profile_country_reads_proton_peer_label_for_lowercase_files(tmp_path):
    conf = tmp_path / "wg-no-free-7.conf"
    conf.write_text("[Interface]\nPrivateKey = x\n\n[Peer]\n# NO-FREE#7\nPublicKey = y\nEndpoint = 95.173.205.166:51820\n")
    assert geo.profile_country(conf) == "NO"

    plus = tmp_path / "random.conf"
    plus.write_text("[Peer]\n# NL-PLUS#4\n")
    assert geo.profile_country(plus) == "NL"

    generic = tmp_path / "custom.conf"
    generic.write_text("[Peer]\n# CH#12\n")
    assert geo.profile_country(generic) == "CH"

    prose = tmp_path / "notes.conf"
    prose.write_text("# no country here\n[Interface]\n")
    assert geo.profile_country(prose) is None


def test_profile_country_uses_endpoint_cache_when_names_are_opaque(tmp_path):
    conf = tmp_path / "wireguard.conf"
    conf.write_text("[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nEndpoint = 203.0.113.9:51820\n")
    assert geo.profile_country(conf) is None
    assert geo.profile_country(conf, {"203.0.113.9": "sg"}) == "SG"
    assert geo.profile_country(conf, {"198.51.100.1": "US"}) is None
