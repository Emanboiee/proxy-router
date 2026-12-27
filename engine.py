"""Pure engine-identity helpers extracted from router.py (issue #66 E1).

Leaf module: imports only the standard library. Router-owned values (the
sing-box resolver, config path, and sibling callables) are passed in as
explicit parameters so this module never imports upward. router.py keeps
signature-identical trampolines that read its own globals at call time, which
preserves monkeypatch interception in the existing test suite.

Signatures gained 1-3 typed parameters; bodies are otherwise verbatim from
router.py so behavior is unchanged.
"""
from __future__ import annotations

import os
import shlex
import signal
import subprocess
import time
from pathlib import Path
from typing import Callable


CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)


def win_subprocess_kwargs(*, detached: bool = False) -> dict:
    """Platform-safe subprocess kwargs that suppress console flashes on Windows."""
    if os.name == "nt":
        flags = CREATE_NO_WINDOW
        if detached:
            flags |= CREATE_NEW_PROCESS_GROUP
        return {"creationflags": flags}
    return {"start_new_session": True} if detached else {}


def _split_argv(command: str) -> list[str]:
    """Split a command line preserving Windows backslashes when running on NT."""
    if os.name == "nt":
        tokens = shlex.split(str(command).strip(), posix=False)
        return [
            tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] == '"' else tok
            for tok in tokens
        ]
    return shlex.split(str(command).strip())


def _normalize_argv(argv: list[str]) -> list[str]:
    if os.name != "nt":
        return argv
    import ntpath

    normalized: list[str] = []
    for index, token in enumerate(argv):
        if index == 0 or (index > 0 and argv[index - 1] in ("-c", "--config")):
            normalized.append(ntpath.normcase(ntpath.normpath(token)))
        else:
            normalized.append(token)
    return normalized


def win_pid_alive(pid: int) -> bool:
    """Fast native Win32 liveness check (<0.05ms, no tasklist/PowerShell spawn)."""
    if os.name != "nt" or pid <= 0:
        return False
    import ctypes
    if not hasattr(ctypes, "windll"):
        return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        # ERROR_ACCESS_DENIED (5) proves the process exists under another privilege level.
        return ctypes.get_last_error() == 5 or kernel32.GetLastError() == 5
    try:
        code = ctypes.c_ulong(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def win_process_image_path(pid: int) -> str | None:
    """Read a Windows process executable path via QueryFullProcessImageNameW (<0.1ms)."""
    if os.name != "nt" or pid <= 0:
        return None
    import ctypes
    if not hasattr(ctypes, "windll"):
        return None
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return None
    try:
        size = ctypes.c_ulong(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return None
    finally:
        kernel32.CloseHandle(handle)


def win_process_command_line(pid: int) -> str | None:
    """Read a Windows process CommandLine via NtQueryInformationProcess + PEB (<0.2ms).

    Avoids spawning `powershell.exe Get-CimInstance Win32_Process` (500-2000ms)
    on every status poll. Returns None if the process does not exist or remote
    memory cannot be read (e.g. elevated process queried from standard user).
    """
    if os.name != "nt" or pid <= 0:
        return None
    import ctypes
    if not hasattr(ctypes, "windll"):
        return None
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    kernel32 = ctypes.windll.kernel32
    ntdll = ctypes.windll.ntdll
    handle = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, int(pid)
    )
    if not handle:
        return None
    try:
        ptr_size = ctypes.sizeof(ctypes.c_void_p)

        class _PROCESS_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("Reserved1", ctypes.c_void_p),
                ("PebBaseAddress", ctypes.c_void_p),
                ("Reserved2", ctypes.c_void_p * 2),
                ("UniqueProcessId", ctypes.c_void_p),
                ("Reserved3", ctypes.c_void_p),
            ]

        class _UNICODE_STRING(ctypes.Structure):
            _fields_ = [
                ("Length", ctypes.c_ushort),
                ("MaximumLength", ctypes.c_ushort),
                ("Buffer", ctypes.c_void_p),
            ]

        pbi = _PROCESS_BASIC_INFORMATION()
        ret_len = ctypes.c_ulong(0)
        status = ntdll.NtQueryInformationProcess(
            handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret_len)
        )
        if status != 0 or not pbi.PebBaseAddress:
            return None

        params_offset = 0x20 if ptr_size == 8 else 0x10
        cmdline_offset = 0x70 if ptr_size == 8 else 0x40
        params_ptr = ctypes.c_void_p(0)
        read = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(pbi.PebBaseAddress + params_offset),
            ctypes.byref(params_ptr),
            ptr_size,
            ctypes.byref(read),
        ) or not params_ptr.value:
            return None

        cmd_ustr = _UNICODE_STRING()
        if not kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(params_ptr.value + cmdline_offset),
            ctypes.byref(cmd_ustr),
            ctypes.sizeof(cmd_ustr),
            ctypes.byref(read),
        ):
            return None
        if not cmd_ustr.Length or not cmd_ustr.Buffer or cmd_ustr.Length > 65534:
            return None

        raw = ctypes.create_string_buffer(cmd_ustr.Length)
        if not kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(cmd_ustr.Buffer),
            raw,
            cmd_ustr.Length,
            ctypes.byref(read),
        ):
            return None
        return raw.raw[: read.value].decode("utf-16-le", errors="replace").strip()
    except (OSError, ValueError, AttributeError):
        return None
    finally:
        kernel32.CloseHandle(handle)


def win_find_pids_by_exe(exe_name: str) -> list[int] | None:
    """Enumerate Windows PIDs whose image basename matches ``exe_name`` (<2ms).

    Returns None if Win32 APIs are unavailable (e.g. non-Windows mock test).
    """
    if os.name != "nt" or not exe_name:
        return None
    import ctypes
    if not hasattr(ctypes, "windll"):
        return None
    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    MAX_PATH = 260

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_ulong),
            ("cntUsage", ctypes.c_ulong),
            ("th32ProcessID", ctypes.c_ulong),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", ctypes.c_ulong),
            ("cntThreads", ctypes.c_ulong),
            ("th32ParentProcessID", ctypes.c_ulong),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_ulong),
            ("szExeFile", ctypes.c_wchar * MAX_PATH),
        ]

    kernel32 = ctypes.windll.kernel32
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        return []
    target = exe_name.lower()
    pids: list[int] = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                if entry.szExeFile.lower() == target and entry.th32ProcessID > 0:
                    pids.append(int(entry.th32ProcessID))
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return pids


class EngineIdentityError(RuntimeError):
    """The process table could not prove engine identity safely."""


# Cache keyed by the full command string: relocation or a patched resolver
# changes the key, so no stale argv can be served (design B, arena-verified).
# Stored as ONE atomic tuple so concurrent readers can never observe a new
# argv paired with the old source key (Codex PR2 audit P2).
_argv_cache: tuple[str, tuple[str, ...]] | None = None


def expected_engine_command(resolve: Callable[[], str | None],
                            config_path: Path | str) -> str | None:
    """Return the exact command line emitted by ``engine_start``."""
    binary = resolve()
    if binary is None:
        return None
    if os.name == "nt":
        return subprocess.list2cmdline([str(binary), "run", "-c", str(config_path)])
    return f"{binary} run -c {config_path}"


def expected_engine_argv(command: str | None) -> list[str] | None:
    """``expected_engine_command()`` split once, not per process-table row."""
    global _argv_cache
    if command is None:
        return None
    cached = _argv_cache
    if cached is None or cached[0] != command:
        try:
            argv = tuple(_split_argv(command))
        except ValueError:
            return None
        _argv_cache = (command, argv)  # one atomic assignment
        return list(argv)
    return list(cached[1])


def command_is_our_engine(cmd: str, expected_argv: list[str] | None) -> bool:
    """Return true only for the exact resolved binary/argv command line."""
    if not expected_argv:
        return False
    try:
        return _normalize_argv(_split_argv(str(cmd).strip())) == _normalize_argv(list(expected_argv))
    except ValueError:
        return False


def find_our_engine_pids(expected_argv: list[str] | None,
                         resolve: Callable[[], str | None],
                         command_is_ours: Callable[[str], bool]) -> list[int]:
    """Find exact engine processes, including root-owned orphan candidates.

    The PID file is bookkeeping, not identity.  This scan is deliberately
    fail-closed: an unavailable process table cannot be treated as proof that
    no owned engine exists.
    """
    if not expected_argv:
        raise EngineIdentityError("sing-box binary is unavailable; engine identity is unknown")
    engine_binary = expected_argv[0]
    if os.name == "nt":
        # The privileged helper owns Windows lifecycle in supported installs;
        # retain a conservative no-result path for the cross-platform CLI.
        raise EngineIdentityError("exact orphan scan is unavailable on Windows")
    try:
        result = subprocess.run(
            ["ps", "-axo", "pid=,uid=,command="],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise EngineIdentityError(f"cannot scan engine processes: {exc}") from exc
    if result.returncode != 0:
        raise EngineIdentityError("cannot scan engine processes")
    raw_engine_binary = resolve() or ""
    pids: list[int] = []
    for line in (result.stdout or "").splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) != 3:
            continue
        try:
            pid = int(parts[0])
            int(parts[1])  # Parse UID as part of the authenticated row.
        except ValueError:
            continue
        # Cheap prefilter: only a row carrying the normalized or raw binary
        # can match, so unrelated rows skip shlex entirely.
        if engine_binary not in parts[2] and not (
            raw_engine_binary and raw_engine_binary in parts[2]
        ):
            continue
        if pid > 1 and command_is_ours(parts[2]):
            pids.append(pid)
    return sorted(set(pids))


def pid_matches(pid: int, expected_command: str | None,
                command_is_ours: Callable[[str], bool]) -> bool:
    """True when PID is the exact resolved engine command line."""
    if expected_command is None:
        return False
    try:
        pid = int(pid)  # reject/normalize before any PowerShell interpolation
    except (TypeError, ValueError):
        return False
    try:
        if os.name == "nt":
            # Fast Win32 PEB command-line read (<0.2ms, zero PowerShell/WMI spawns).
            cmdline = win_process_command_line(pid)
            if cmdline:
                return command_is_ours(cmdline)
            # Elevated TUN engine cannot be opened with PROCESS_VM_READ from a
            # standard user; fall back to exact image-path verification (<0.1ms)
            # before ever paying for PowerShell.
            expected_argv = expected_engine_argv(expected_command)
            image = win_process_image_path(pid)
            if image and expected_argv and win_pid_alive(pid):
                return os.path.normcase(os.path.normpath(image)) == os.path.normcase(
                    os.path.normpath(expected_argv[0])
                )
            if not win_pid_alive(pid):
                return False
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"(Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\").CommandLine"],
                capture_output=True, text=True, timeout=5,
                **win_subprocess_kwargs(),
            ).stdout.strip()
            return bool(out) and command_is_ours(out)
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "uid=,command="],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    parts = (result.stdout or "").strip().split(None, 1)
    return len(parts) == 2 and parts[0].isdigit() and command_is_ours(parts[1])


def terminate_pid(pid: int, matches: Callable[[int], bool]) -> bool:
    """Terminate one PID after verifying its exact engine identity."""
    try:
        pid = int(pid)  # normalize before any subprocess/PowerShell use
    except (TypeError, ValueError):
        return False
    if not matches(pid):
        return False
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                **win_subprocess_kwargs(),
            )
            return True
        os.kill(pid, signal.SIGTERM)
        grace_deadline = time.monotonic() + 0.4
        while time.monotonic() < grace_deadline:
            if not matches(pid):
                break
            time.sleep(0.02)
        if matches(pid):
            os.kill(pid, signal.SIGKILL)
            kill_deadline = time.monotonic() + 0.5
            while time.monotonic() < kill_deadline:
                if not matches(pid):
                    break
                time.sleep(0.02)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        raise
