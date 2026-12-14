"""Windows private-DACL contracts for state writes (issue #67).

The Win32 calls cannot run off Windows, so these tests pin the security
descriptor text and prove that every private write path routes through the
hardener. The real DACL is asserted by windows-release-smoke.ps1 on Windows CI.
"""
from __future__ import annotations

import stat
from pathlib import Path

import setup_tui
import state


USER_SID = "S-1-5-21-111-222-333-1001"


def test_private_sddl_grants_only_owner_system_and_administrators(tmp_path):
    file_sddl = state._windows_private_sddl(tmp_path / "state.json", USER_SID)
    dir_sddl = state._windows_private_sddl(tmp_path, USER_SID)

    for sddl in (file_sddl, dir_sddl):
        assert sddl.startswith("D:P("), "the DACL must be protected from inheritance"
        assert f";;;{USER_SID})" in sddl
        assert ";;SY)" in sddl  # SYSTEM
        assert ";;BA)" in sddl  # Administrators
        for broad in (";;WD)", ";;BU)", ";;AU)", ";;OW)"):
            assert broad not in sddl, f"private DACL must not grant {broad}"

    assert "OICI" in dir_sddl, "directories must propagate the DACL to children"
    assert "OICI" not in file_sddl


def test_harden_private_permissions_only_replaces_private_dacls(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(state, "_IS_WINDOWS", True)
    monkeypatch.setattr(state, "_set_windows_private_acl", calls.append)
    target = tmp_path / "shared.log"
    target.write_text("log")

    state.harden_private_permissions(target, 0o644)
    assert calls == [], "a shared mode must keep its DACL"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644

    state.harden_private_permissions(target, 0o600)
    assert calls == [target]
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_atomic_write_hardens_the_temporary_before_replace(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(state, "_IS_WINDOWS", True)
    monkeypatch.setattr(state, "_set_windows_private_acl", calls.append)
    target = tmp_path / "sing-box.json"

    state.atomic_write(target, "{}\n")

    assert target.read_text() == "{}\n"
    assert len(calls) == 1
    hardened = calls[0]
    assert hardened.name.startswith(".sing-box.json.")
    assert not hardened.exists(), "the hardened temporary must have been renamed"


def test_posix_writes_never_touch_windows_apis(tmp_path, monkeypatch):
    def explode(_path):
        raise AssertionError("Windows ACL code ran on a POSIX host")

    monkeypatch.setattr(state, "_set_windows_private_acl", explode)
    monkeypatch.setattr(state, "_windows_user_sid", explode)

    target = tmp_path / "marker"
    state.atomic_write(target, "ready\n")

    assert target.read_text() == "ready\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_profile_import_hardens_each_copied_key_file(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(setup_tui, "harden_private_permissions",
                        lambda path, mode: calls.append((Path(path), mode)))
    source = tmp_path / "profile.conf"
    source.write_text(
        "[Interface]\n"
        "Address = 10.2.0.2/32\n"
        "PrivateKey = aaaabbbbccccdddd\n"
        "[Peer]\n"
        "PublicKey = xbbzzww\n"
        "Endpoint = 1.2.3.4:51820\n"
        "AllowedIPs = 0.0.0.0/0\n"
    )
    destination = tmp_path / "providers" / "proton"

    result = setup_tui.import_profiles(source, destination)

    assert result["imported"] == 1
    assert calls == [(destination / "profile.conf", 0o600)]
