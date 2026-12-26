"""Built-in network safety and private five-network history.

Link loss and SSID visibility are separate: redacted identities never become
mapping keys, and an unavailable probe never disconnects a working engine.
"""

from __future__ import annotations
import json
import hashlib
import re
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
import engine
import worker_lock

_REAL_SUBPROCESS_RUN = subprocess.run

REDACTED = {"<redacted>", "<hidden>", "(null)"}

# One policy for every Wi-Fi loss guard. README documents two lost-link
# readings before teardown and two connected readings before reconnect; both
# the state machine and the worker below read these instead of private copies.
DISCONNECT_AFTER_LOSSES = 2
RECONNECT_AFTER_RETURNS = 2
GUARD_INTERVAL_SECONDS = 10
GUARD_ACTIVE_INTERVAL_SECONDS = 3
NETWORK_CHECK_INTERVAL_SECONDS = 30


def valid_ssid(value):
    return (
        isinstance(value, str)
        and bool(value)
        and value.lower() not in REDACTED
        and len(value) <= 255
        and not any(ord(c) < 32 for c in value)
    )


def read_json(path):
    try:
        value = json.loads(Path(path).read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


class CachedJson:
    """Parse a JSON file once per unchanged (inode, mtime, size).

    The guard worker polls every few seconds; re-parsing an unchanged
    preferences file on every tick is pure overhead. Atomic writers replace the
    inode, so a rewrite is never mistaken for the cached copy.
    """

    def __init__(self):
        self._key = None
        self._value = {}

    def read(self, path):
        path = Path(path)
        try:
            info = path.stat()
        except OSError:
            self._key = None
            self._value = {}
            return self._value
        key = (str(path), info.st_ino, info.st_mtime_ns, info.st_size)
        if key != self._key:
            self._value = read_json(path)
            self._key = key
        return self._value


def write_bytes(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_json(path, value):
    write_bytes(path, json.dumps(value).encode("utf-8"))


def remember(root, ssid, now=None):
    path = Path(root) / "state" / "recent-networks.json"
    if not valid_ssid(ssid):
        rows = read_json(path).get("networks", [])
        if not isinstance(rows, list):
            return []
        return [r for r in rows if isinstance(r, dict) and valid_ssid(r.get("ssid"))][:5]
    if now is None:
        # Fast read-only check: skip exclusive lock + fsync when the active SSID
        # is already at the head of recent-networks.json within the last 60s.
        existing = read_json(path).get("networks", [])
        if isinstance(existing, list) and existing:
            first = existing[0]
            if (
                isinstance(first, dict)
                and first.get("ssid") == ssid
                and isinstance(first.get("last_seen"), (int, float))
                and 0 <= time.time() - first["last_seen"] < 60
            ):
                return [r for r in existing if isinstance(r, dict) and valid_ssid(r.get("ssid"))][:5]
    with worker_lock.exclusive(path.with_suffix(".lock")):
        rows = read_json(path).get("networks", [])
        if not isinstance(rows, list):
            rows = []
        rows = [r for r in rows if isinstance(r, dict) and valid_ssid(r.get("ssid"))]
        rows = [
            {"ssid": ssid, "last_seen": int(time.time() if now is None else now)}
        ] + [r for r in rows if r["ssid"] != ssid]
        write_json(path, {"networks": rows[:5]})
        return rows[:5]


def preferences(root):
    return read_json(Path(root) / "state" / "network-preferences.json")


def disconnect_enabled(root, preferences_value=None):
    value = preferences(root) if preferences_value is None else preferences_value
    return value.get("disconnect_on_loss", True) is not False


def set_disconnect(root, enabled):
    path = Path(root) / "state" / "network-preferences.json"
    with worker_lock.exclusive(path.with_suffix(".lock")):
        value = preferences(root)
        value["disconnect_on_loss"] = bool(enabled)
        write_json(path, value)


def _win_native_network_probe() -> dict | None:
    """Fast native Win32 physical-link + Wi-Fi SSID probe (~1-2ms, zero PowerShell).

    Uses ``iphlpapi.GetIfTable`` for physical Ethernet/Wi-Fi operational state
    and ``wlanapi.dll`` for the active SSID (locale-independent). Returns None
    if the Win32 APIs cannot be queried so callers can fall back cleanly.
    """
    if os.name != "nt":
        return None
    import ctypes

    result: dict[str, object] = {
        "connected": False,
        "ssid": None,
        "supported": False,
        "identity": "unavailable",
    }

    # 1) Physical adapter operational state via iphlpapi.GetIfTable (no pointers in MIB_IFROW).
    class _MIB_IFROW(ctypes.Structure):
        _fields_ = [
            ("wszName", ctypes.c_wchar * 256),
            ("dwIndex", ctypes.c_uint32),
            ("dwType", ctypes.c_uint32),
            ("dwMtu", ctypes.c_uint32),
            ("dwSpeed", ctypes.c_uint32),
            ("dwPhysAddrLen", ctypes.c_uint32),
            ("bPhysAddr", ctypes.c_ubyte * 8),
            ("dwAdminStatus", ctypes.c_uint32),
            ("dwOperStatus", ctypes.c_uint32),
            ("dwLastChange", ctypes.c_uint32),
            ("dwInOctets", ctypes.c_uint32),
            ("dwInUcastPkts", ctypes.c_uint32),
            ("dwInNUcastPkts", ctypes.c_uint32),
            ("dwInDiscards", ctypes.c_uint32),
            ("dwInErrors", ctypes.c_uint32),
            ("dwInUnknownProtos", ctypes.c_uint32),
            ("dwOutOctets", ctypes.c_uint32),
            ("dwOutUcastPkts", ctypes.c_uint32),
            ("dwOutNUcastPkts", ctypes.c_uint32),
            ("dwOutDiscards", ctypes.c_uint32),
            ("dwOutErrors", ctypes.c_uint32),
            ("dwOutQLen", ctypes.c_uint32),
            ("dwDescrLen", ctypes.c_uint32),
            ("bDescr", ctypes.c_ubyte * 256),
        ]

    virtual_markers = (
        "virtual", "hyper-v", "vmware", "virtualbox", "loopback", "wintun",
        "wireguard", "tailscale", "tap-", "tun", "miniport", "teredo",
        "isatap", "bluetooth", "kernel debug", "npcap", "filter", "qos",
    )
    try:
        iphlpapi = ctypes.windll.iphlpapi
        size = ctypes.c_uint32(0)
        rc = iphlpapi.GetIfTable(None, ctypes.byref(size), False)
        if rc == 122 and size.value >= 4:  # ERROR_INSUFFICIENT_BUFFER
            buf = ctypes.create_string_buffer(size.value)
            if iphlpapi.GetIfTable(buf, ctypes.byref(size), False) == 0:
                count = ctypes.c_uint32.from_buffer(buf, 0).value
                row_size = ctypes.sizeof(_MIB_IFROW)
                max_rows = max(0, (size.value - 4) // row_size)
                physical_found = False
                any_up = False
                for idx in range(min(count, max_rows)):
                    row = _MIB_IFROW.from_buffer(buf, 4 + idx * row_size)
                    # IF_TYPE_ETHERNET_CSMACD (6) or IF_TYPE_IEEE80211 (71)
                    if row.dwType not in (6, 71) or row.dwPhysAddrLen != 6:
                        continue
                    descr_len = min(int(row.dwDescrLen), 256)
                    descr = bytes(row.bDescr[:descr_len]).split(b"\x00", 1)[0].decode("latin1", errors="ignore").lower()
                    if any(marker in descr for marker in virtual_markers):
                        continue
                    physical_found = True
                    # IF_OPER_STATUS_CONNECTED (4) or IF_OPER_STATUS_OPERATIONAL (5)
                    if row.dwOperStatus in (4, 5):
                        any_up = True
                if physical_found:
                    result["supported"] = True
                    result["connected"] = any_up
    except (OSError, AttributeError, ValueError):
        return None

    # 2) Active Wi-Fi SSID via wlanapi.dll (locale-independent, ~1ms).
    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_uint32),
            ("Data2", ctypes.c_uint16),
            ("Data3", ctypes.c_uint16),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _WLAN_INTERFACE_INFO(ctypes.Structure):
        _fields_ = [
            ("InterfaceGuid", _GUID),
            ("strInterfaceDescription", ctypes.c_wchar * 256),
            ("isState", ctypes.c_uint32),
        ]

    try:
        wlanapi = ctypes.windll.wlanapi
        negotiated = ctypes.c_uint32(0)
        client = ctypes.c_void_p(0)
        if wlanapi.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(client)) == 0:
            try:
                list_ptr = ctypes.c_void_p(0)
                if wlanapi.WlanEnumInterfaces(client, None, ctypes.byref(list_ptr)) == 0 and list_ptr.value:
                    try:
                        num_items = ctypes.c_uint32.from_address(list_ptr.value).value
                        info_size = ctypes.sizeof(_WLAN_INTERFACE_INFO)
                        for idx in range(num_items):
                            info = _WLAN_INTERFACE_INFO.from_address(list_ptr.value + 8 + idx * info_size)
                            if info.isState != 1:  # wlan_interface_state_connected
                                continue
                            data_size = ctypes.c_uint32(0)
                            data_ptr = ctypes.c_void_p(0)
                            opcode_type = ctypes.c_uint32(0)
                            # wlan_intf_opcode_current_connection = 7
                            qrc = wlanapi.WlanQueryInterface(
                                client,
                                ctypes.byref(info.InterfaceGuid),
                                7,
                                None,
                                ctypes.byref(data_size),
                                ctypes.byref(data_ptr),
                                ctypes.byref(opcode_type),
                            )
                            if qrc == 0 and data_ptr.value:
                                try:
                                    # DOT11_SSID starts at offset 4 + 4 + 512 = 520 inside WLAN_CONNECTION_ATTRIBUTES.
                                    if data_size.value >= 556:
                                        ssid_len = ctypes.c_uint32.from_address(data_ptr.value + 520).value
                                        if 1 <= ssid_len <= 32:
                                            raw_ssid = ctypes.string_at(data_ptr.value + 524, ssid_len)
                                            ssid = raw_ssid.decode("utf-8", errors="replace").strip()
                                            if valid_ssid(ssid):
                                                result["ssid"] = ssid
                                                result["identity"] = "available"
                                                result["connected"] = True
                                                result["supported"] = True
                                                break
                                finally:
                                    wlanapi.WlanFreeMemory(data_ptr)
                    finally:
                        wlanapi.WlanFreeMemory(list_ptr)
            finally:
                wlanapi.WlanCloseHandle(client, None)
    except (OSError, AttributeError, ValueError):
        pass

    return result


_MACOS_WIFI_CACHE: tuple[float, list[str]] | None = None


def _macos_wifi_interfaces() -> list[str] | None:
    """Read macOS Wi-Fi BSD interface names from NetworkInterfaces.plist (~2ms, zero subprocess).

    Cached in-process for 5 minutes so the guard worker does not spawn
    ``networksetup -listallhardwareports`` (~25-90ms) on every tick.
    """
    global _MACOS_WIFI_CACHE
    now = time.monotonic()
    if _MACOS_WIFI_CACHE is not None and now - _MACOS_WIFI_CACHE[0] < 300.0:
        return list(_MACOS_WIFI_CACHE[1])
    plist_path = Path("/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist")
    try:
        import plistlib
        with plist_path.open("rb") as handle:
            data = plistlib.load(handle)
        ifaces = [
            str(entry.get("BSD Name")).strip()
            for entry in data.get("Interfaces", [])
            if isinstance(entry, dict)
            and entry.get("SCNetworkInterfaceType") == "IEEE80211"
            and entry.get("BSD Name")
        ]
        if ifaces:
            _MACOS_WIFI_CACHE = (now, ifaces)
            return list(ifaces)
    except (OSError, ValueError):
        pass
    return None


def probe(root, runner=None, platform=None):
    injected = runner is not None or subprocess.run is not _REAL_SUBPROCESS_RUN
    runner = runner or subprocess.run
    platform = platform or sys.platform
    result = {
        "connected": True,
        "ssid": None,
        "supported": False,
        "checked_at": int(time.time()),
        "identity": "unavailable",
    }
    try:
        if platform == "win32" and not injected and os.name == "nt":
            native = _win_native_network_probe()
            if native is not None and native.get("supported"):
                result.update(native)
                return result
        if platform == "darwin":
            interfaces = None if injected else _macos_wifi_interfaces()
            if not interfaces:
                names = runner(
                    ["networksetup", "-listallhardwareports"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                interfaces = []
                lines = names.stdout.splitlines()
                for i, line in enumerate(lines):
                    if ("Wi-Fi" in line or "AirPort" in line) and i + 1 < len(lines):
                        interfaces.append(lines[i + 1].partition(":")[2].strip())
                if names.returncode or not interfaces:
                    return result
            successful = False
            for iface in interfaces:
                out = runner(
                    ["ipconfig", "getsummary", iface],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if out.returncode:
                    link = runner(
                        ["ifconfig", iface], capture_output=True, text=True, timeout=5
                    )
                    if link.returncode == 0 and "status: inactive" in link.stdout:
                        successful = True
                    elif link.returncode == 0 and "status: active" in link.stdout:
                        result.update(connected=True, supported=True)
                        return result
                    continue
                successful = True
                # Private connection token, not an SSID guess. DHCP transaction
                # and gateway identity change when roaming, including networks
                # that happen to use the same private address range.
                fields = re.findall(
                    r"^\s*(?:ConnectionID|LeaseStartTime|Security)\s*:\s*(.+)$|"
                    r"^(?:xid|chaddr) = (.+)$|"
                    r"^\s*source link-address option.*?:\s*(.+)$",
                    out.stdout, re.MULTILINE,
                )
                if fields and re.search(r"^xid = .+$", out.stdout, re.MULTILINE):
                    token = json.dumps([iface, fields], sort_keys=True).encode()
                    result["connection_token"] = hashlib.sha256(token).hexdigest()
                for line in out.stdout.splitlines():
                    if line.strip().startswith("SSID :") or line.strip().startswith(
                        "SSID:"
                    ):
                        ssid = line.partition(":")[2].strip()
                        if ssid:
                            result.update(
                                connected=True,
                                supported=True,
                                ssid=ssid if valid_ssid(ssid) else None,
                                identity=(
                                    "available" if valid_ssid(ssid) else "permission"
                                ),
                            )
                            return result
            if successful:
                result.update(connected=False, supported=True, identity="disconnected")
        elif platform == "win32":
            # PowerShell fallback (used by injected test runners or when Win32 APIs are unavailable).
            win_kwargs = {} if injected else engine.win_subprocess_kwargs()
            out = runner(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-NetAdapter -Physical | Select-Object Status | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                **win_kwargs,
            )
            if out.returncode == 0 and out.stdout.strip():
                rows = json.loads(out.stdout)
                rows = rows if isinstance(rows, list) else [rows]
                if rows:
                    result.update(
                        connected=any(r.get("Status") == "Up" for r in rows),
                        supported=True,
                    )
            wifi = runner(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=5,
                **win_kwargs,
            )
            if wifi.returncode == 0:
                for line in wifi.stdout.splitlines():
                    key, _, value = line.strip().partition(":")
                    if key.strip() == "SSID" and valid_ssid(value.strip()):
                        result.update(ssid=value.strip(), identity="available")
                        break
        elif platform.startswith("linux"):
            out = runner(
                ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if out.returncode == 0 and out.stdout.strip():
                rows = [r.split(":") for r in out.stdout.splitlines()]
                physical = [
                    r for r in rows if len(r) == 3 and r[1] in ("wifi", "ethernet")
                ]
                if physical:
                    result.update(
                        connected=any(r[2] == "connected" for r in physical),
                        supported=True,
                    )
            wifi = runner(
                ["iwgetid", "--raw"], capture_output=True, text=True, timeout=5
            )
            if wifi.returncode == 0 and valid_ssid(wifi.stdout.strip()):
                result.update(ssid=wifi.stdout.strip(), identity="available")
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return result


def native_ssid():
    """CoreWLAN uses the responsible app's location authorization, never prompts."""
    if sys.platform != "darwin":
        return None
    try:
        import ctypes

        ctypes.CDLL("/System/Library/Frameworks/CoreWLAN.framework/CoreWLAN")
        objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
        objc.objc_getClass.restype = ctypes.c_void_p
        objc.objc_getClass.argtypes = [ctypes.c_char_p]
        objc.sel_registerName.restype = ctypes.c_void_p
        objc.sel_registerName.argtypes = [ctypes.c_char_p]
        send = objc.objc_msgSend
        send.restype = ctypes.c_void_p
        send.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

        def message(obj, selector):
            return send(obj, objc.sel_registerName(selector))

        pool = message(objc.objc_getClass(b"NSAutoreleasePool"), b"new")
        try:
            client = message(objc.objc_getClass(b"CWWiFiClient"), b"sharedWiFiClient")
            interface = message(client, b"interface")
            name = message(interface, b"ssid")
            pointer = message(name, b"UTF8String")
            ssid = ctypes.string_at(pointer).decode("utf-8") if pointer else None
            return ssid if valid_ssid(ssid) else None
        finally:
            message(pool, b"drain")
    except (OSError, UnicodeError):
        return None


def observe(root, ssid, *, status=None):
    """Bridge an authorized dashboard reading to the unprivileged worker."""
    if not valid_ssid(ssid):
        return False
    status = probe(root) if status is None else status
    token = status.get("connection_token")
    if not status.get("supported") or not status.get("connected") or not token:
        return False
    write_json(Path(root) / "state" / "native-network.json", {
        "ssid": ssid, "connection_token": token, "checked_at": int(time.time()),
    })
    remember(root, ssid)
    return True


def run_fast_cli(root, argv) -> int | None:
    """Fast CLI dispatch for read-only/observe network subcommands.

    Avoids importing router.py's 8K-line engine stack (~7x faster on macOS and
    Windows). Returns None when router.json is missing/invalid so router.py's
    normal config loader emits its canonical error message.
    """
    root = Path(root)
    if argv == ["network-status", "--json"]:
        result = view(root, probe(root))
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["connected"] else 1
    if len(argv) >= 2 and argv[0] == "network-preset" and argv[1] in ("show", "observe"):
        config_path = root / "router.json"
        try:
            cfg = json.loads(config_path.read_text())
        except (OSError, ValueError):
            return None
        if not isinstance(cfg, dict):
            return None
        vpn = cfg.get("vpn") if isinstance(cfg.get("vpn"), dict) else {}
        raw_presets = vpn.get("network_presets") if isinstance(vpn.get("network_presets"), dict) else {}
        mapping = {
            k: v for k, v in raw_presets.items()
            if isinstance(k, str) and k and isinstance(v, str) and v
        }
        auto_enabled = bool(vpn.get("network_auto", False))
        probed = probe(root)
        if argv[1] == "observe":
            if len(argv) != 4 or argv[2] != "--ssid":
                return None
            ssid_arg = argv[3]
            if not valid_ssid(ssid_arg):
                print("router: unreadable network name", file=sys.stderr)
                return 1
            observe(root, ssid_arg, status=probed)
        elif argv not in (["network-preset", "show"], ["network-preset", "show", "--json"]):
            return None
        marker = read_json(root / "state" / "network-preset.json")
        status = view(root, probed)
        ssid = status.get("ssid")
        payload = {
            "ssid": ssid,
            **status,
            "auto": auto_enabled,
            "mapped_preset": mapping.get(ssid) if ssid else None,
            "presets": dict(sorted(mapping.items())),
            "last_applied": marker,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        mapped = payload.get("mapped_preset") or "(no preset)"
        auto_str = "on" if auto_enabled else "off"
        print(f"network: {ssid or '(no Wi-Fi)'} -> {mapped}; auto={auto_str}", file=sys.stderr)
        return 0
    return None


def observed_ssid(root, status):
    if not status.get("supported") or not status.get("connected"):
        return None
    observation = read_json(Path(root) / "state" / "native-network.json")
    checked = observation.get("checked_at")
    if not isinstance(checked, (int, float)) or not 0 <= time.time() - checked <= 30:
        return None
    token = status.get("connection_token")
    if not token or token != observation.get("connection_token"):
        return None
    ssid = observation.get("ssid")
    return ssid if valid_ssid(ssid) else None


def view(root, status, *, preferences_value=None):
    if status.get("connected") and sys.platform == "darwin":
        # Prefer already-resolved or fresh dashboard-observed SSID before
        # paying ~30ms to dlopen CoreWLAN.framework in a short-lived CLI process.
        ssid = status.get("ssid") or observed_ssid(root, status) or native_ssid()
        if ssid:
            status = dict(status, ssid=ssid, identity="available")
    ssid = status.get("ssid")
    value = preferences(root) if preferences_value is None else preferences_value
    return dict(
        status,
        recent=remember(root, ssid if status.get("connected") else None),
        disconnect_on_loss=disconnect_enabled(root, value),
    )


def profile_error(root, name):
    if not isinstance(name, str) or not name.startswith("profile:"):
        return None
    import dashboard_profile_manager as manager

    try:
        if any(p.get("id") == name[8:] for p in manager.state(Path(root))["profiles"]):
            return None
    except (OSError, ValueError, manager.DashboardError):
        pass
    return "That saved profile no longer exists"


def apply_mapping(router, root, reload_engine=True):
    """Apply a mapped preset to config, profile store, and engine as one writer."""
    root = Path(root)
    # One lock around the read-mutate-reload window. Keep it separate from
    # network-guard.lock: the guard holds that lock while calling this code
    # through router.py network-check, so reusing it would deadlock.
    with worker_lock.exclusive(root / "state" / "network-mapping.lock"):
        return _apply_mapping(router, root, reload_engine)


def _apply_mapping(router, root, reload_engine=True):
    now = int(time.time())
    if (root / "state" / "manual-off").exists():
        return {"applied": False, "reason": "manually disconnected", "checked_at": now}
    mapped = router.preset_for_current_network()
    if not mapped:
        return {"applied": False, "reason": "no network mapping", "checked_at": now}
    config_path = root / "router.json"
    original_config = config_path.read_bytes()
    previous_config = json.loads(original_config)
    import dashboard_profile_manager as manager

    store_path = root / "state" / manager.STORE_NAME
    original_store = store_path.read_bytes() if store_path.exists() else None
    is_profile = mapped.startswith("profile:")
    if is_profile:
        current = manager.state(root).get("activeProfileId")
        already = current == mapped[8:]
    else:
        already = previous_config.get("preset") == mapped
    if already:
        return {
            "applied": False,
            "reason": "already active",
            "preset": mapped,
            "checked_at": now,
        }
    was_running = router.engine_alive() if reload_engine else False

    def restore():
        write_bytes(config_path, original_config)
        if is_profile:
            if original_store is None:
                store_path.unlink(missing_ok=True)
            else:
                write_bytes(store_path, original_store)
        router.load_config()

    try:
        if is_profile:
            if error := profile_error(root, mapped):
                return {"applied": False, "error": error, "reload_rc": 1}
            manager.apply_profile(root, mapped[8:])
            result = {}
        else:
            from setup_tui import apply_preset_by_name

            result = apply_preset_by_name(root, mapped)
        # Reload must read the new route table, not pre-apply globals.
        rc = router.load_config()
        if rc == 0 and was_running and not (root / "state" / "manual-off").exists():
            rc = (
                router._elevated_reload()
                if router._engine_runs_as_root()
                else router.engine_reload()
            )
        if rc:
            restore()
            return {
                "applied": False,
                "preset": mapped,
                "reload_rc": rc,
                "checked_at": now,
            }
    except (Exception, SystemExit):
        restore()
        raise
    write_json(
        root / "state" / "network-preset.json",
        {"ssid": router.current_ssid(), "preset": mapped, "applied_at": now},
    )
    return {
        "applied": True,
        **result,
        "preset": mapped,
        "reload_rc": 0,
        "checked_at": now,
    }


class Guard:
    def __init__(self):
        self.losses = 0
        self.returns = 0
        self.pending_disconnect = False

    def completed(self, action, rc):
        if action == "network-disconnect":
            self.pending_disconnect = rc != 0

    def action(self, status, *, enabled, manual_off, network_off):
        if manual_off or not status.get("supported"):
            self.losses = self.returns = 0
            self.pending_disconnect = False
            return None
        if status.get("connected"):
            self.pending_disconnect = False
            self.losses = 0
            self.returns += 1
            return (
                "network-reconnect"
                if network_off and self.returns >= RECONNECT_AFTER_RETURNS
                else None
            )
        self.returns = 0
        self.losses += 1
        return (
            "network-disconnect"
            if enabled
            and self.losses >= DISCONNECT_AFTER_LOSSES
            and (not network_off or self.pending_disconnect)
            else None
        )


def worker_log_path(root):
    return Path(root) / "state" / "network-guard.log"


def open_worker_log(path):
    """Open the guard log private from the first byte, never through a link.

    ``O_NOFOLLOW`` closes the symlink race the audit found in the old
    ``open``-then-``chmod`` sequence; ``fchmod`` tightens a pre-existing file
    without touching whatever a link might have pointed at.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except (AttributeError, OSError):
        pass
    return os.fdopen(fd, "a", encoding="utf-8")


def start(root):
    root = Path(root)
    path = root / "state" / "network-guard.lock"
    # Probe the lifetime lock before spawning; children also claim it to
    # close the race between simultaneous Connect commands.
    try:
        with worker_lock.exclusive(path, timeout=0.01):
            pass
    except TimeoutError:
        return
    try:
        output = open_worker_log(worker_log_path(root))
    except OSError:
        output = subprocess.DEVNULL
    try:
        subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "--worker", str(root)],
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=output,
            **engine.win_subprocess_kwargs(detached=True),
        )
    finally:
        if output is not subprocess.DEVNULL:
            output.close()


def worker(root):
    root = Path(root)
    try:
        with worker_lock.exclusive(root / "state" / "network-guard.lock", timeout=0.1):
            guard = Guard()
            preferences_cache = CachedJson()
            last_check = 0
            last_ssid = None
            win_kwargs = engine.win_subprocess_kwargs()
            while not (root / "state" / "manual-off").exists():
                preferences_value = preferences_cache.read(
                    root / "state" / "network-preferences.json"
                )
                status = view(root, probe(root), preferences_value=preferences_value)
                action = guard.action(
                    status,
                    enabled=disconnect_enabled(root, preferences_value),
                    manual_off=False,
                    network_off=(root / "state" / "network-off").exists(),
                )
                try:
                    if action:
                        if action == "network-reconnect":
                            subprocess.run(
                                [
                                    sys.executable,
                                    str(root / "router.py"),
                                    "network-check",
                                ],
                                timeout=45,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                **win_kwargs,
                            )
                        completed = subprocess.run(
                            [sys.executable, str(root / "router.py"), action],
                            timeout=45,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            **win_kwargs,
                        )
                        guard.completed(action, completed.returncode)
                        write_json(
                            root / "state" / "network-guard.json",
                            {
                                "action": action,
                                "returncode": completed.returncode,
                                "checked_at": int(time.time()),
                            },
                        )
                    else:
                        current_ssid = status.get("ssid")
                        ssid_changed = current_ssid != last_ssid and current_ssid is not None
                        if status.get("connected") and (
                            ssid_changed
                            or time.monotonic() - last_check > NETWORK_CHECK_INTERVAL_SECONDS
                        ):
                            last_ssid = current_ssid
                            checked = subprocess.run(
                                [sys.executable, str(root / "router.py"), "network-check"],
                                timeout=45,
                                capture_output=True,
                                text=True,
                                **win_kwargs,
                            )
                            try:
                                result = json.loads(getattr(checked, "stdout", ""))
                            except (ValueError, TypeError):
                                result = {"error": "network-check returned no result"}
                            write_json(root / "state" / "network-auto.json", {
                                "result": result, "returncode": checked.returncode,
                                "checked_at": int(time.time()),
                            })
                            last_check = time.monotonic()
                except (OSError, subprocess.SubprocessError):
                    guard.completed(action, 1)
                    write_json(
                        root / "state" / "network-guard.json",
                        {
                            "action": action,
                            "returncode": 1,
                            "checked_at": int(time.time()),
                        },
                    )
                time.sleep(
                    GUARD_ACTIVE_INTERVAL_SECONDS
                    if guard.losses or guard.pending_disconnect
                    else GUARD_INTERVAL_SECONDS
                )
    except TimeoutError:
        return


if __name__ == "__main__":
    worker(Path(sys.argv[2]))
