#!/usr/bin/env python3
"""Shared process command-line identity checks for monitor and route_watcher.

Both the monitor worker and the route watcher are detached processes started
with ``--worker --root <root>``.  On Windows liveness comes from the PEB command
line (``os.kill(pid, 0)`` terminates the process), while on POSIX ``ps`` gives
the command line and signal 0 is a safe liveness probe.  This module keeps the
two callers' ownership logic identical so a recycled or foreign PID is never
signalled by either one.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path


def process_command_line(pid: int, *, runner=None) -> str | None:
    """Return the raw command line for *pid*, or None when it cannot be read.

    POSIX reads ``ps -p <pid> -o command=`` and requires a successful exit;
    Windows reads the command line from the engine's native PEB lookup.  Both
    callers previously duplicated the POSIX lookup.
    """
    if pid <= 0:
        return None
    if os.name == "nt":
        import engine

        return (engine.win_process_command_line(pid) or "").strip() or None
    try:
        result = (runner or subprocess.run)(
            ["ps", "-p", str(pid), "-o", "command="],
            capture_output=True, text=True, timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return (result.stdout or "").strip()


def _split_argv(command: str) -> list[str]:
    """Split a command line into argv, tolerating Windows quoting quirks."""
    try:
        raw_argv = shlex.split(command, posix=(os.name != "nt"))
    except ValueError:
        return []
    return [
        tok[1:-1] if os.name == "nt" and len(tok) >= 2 and tok[0] == tok[-1] == '"' else tok
        for tok in raw_argv
    ]


def command_line_matches(
    command: str | None,
    root: Path | str,
    script_path: Path | str = "monitor.py",
    *,
    worker_flag: str = "--worker",
) -> bool:
    """True when *command* names the worker script and owns *root*.

    The primary check parses argv so quoted roots with spaces, quotes and
    Windows paths are matched exactly.  An unquoted quote in a valid filesystem
    path can make shlex reject POSIX ``ps`` output, so the raw-command fallback
    pins exact ``--worker`` / script-name tokens and bounded ``--root``
    boundaries (``--root <root> --interval``, ``--root=<root> --interval``, or a
    trailing ``--root <root>`` / ``--root=<root>``) instead of a loose substring
    match.  ``--root=`` is also recognized in argv.

    On macOS the worker may have been spawned with the symlinked root spelling
    (``/var/folders/...``) while ``Path(root).resolve()`` yields the real path
    (``/private/var/folders/...``); both spellings are accepted.
    """
    if not command:
        return False
    command = command.strip()
    argv = _split_argv(command)
    expected_roots = {str(Path(root).resolve()), str(Path(root))}
    script_name = Path(script_path).resolve().name

    if argv:
        if worker_flag not in argv:
            return False
        if not any(Path(token).name == script_name for token in argv):
            return False
        root_value = None
        for index, token in enumerate(argv):
            if token == "--root" and index + 1 < len(argv):
                root_value = argv[index + 1]
                break
            if token.startswith("--root="):
                root_value = token.split("=", 1)[1]
                break
        if root_value is not None and str(Path(root_value).resolve()) in expected_roots:
            return True
    else:
        # An unquoted quote in a valid filesystem path can make shlex reject
        # macOS ps output. Keep exact raw identity checks available rather than
        # misclassifying the live worker as stale.
        if not re.search(r"(?:^|\s)--worker(?:\s|$)", command):
            return False
        escaped_name = re.escape(script_name)
        # Match a path separator ('/' or '\\') or whitespace before the script
        # name; raw string keeps the backslash literal while \s is whitespace.
        sep = r"[/\\\s]"
        if not re.search(rf"(?:^|{sep}){escaped_name}(?:\s|$)", command):
            return False

    # macOS `ps -o command=` joins argv without shell quoting, so a root with
    # spaces is split by shlex. start() always places --interval immediately
    # after --root, giving us an exact raw-command boundary without accepting
    # prefix impostors such as `<root>-foreign`.
    for expected_root in expected_roots:
        if (
            f"--root {expected_root} --interval " in command
            or f"--root={expected_root} --interval " in command
            or command.endswith(f"--root {expected_root}")
            or command.endswith(f"--root={expected_root}")
        ):
            return True
    return False


def pid_matches(
    pid: int,
    root: Path | str,
    script_path: Path | str = "monitor.py",
    *,
    runner=None,
) -> bool:
    """True when *pid*'s command line identifies it as *root*'s worker."""
    return command_line_matches(
        process_command_line(pid, runner=runner), root, script_path,
    )


if __name__ == "__main__":
    import sys

    print(pid_matches(int(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]))
